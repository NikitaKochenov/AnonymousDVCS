package main

import (
	"bufio"
	"context"
	"encoding/json"
	"fmt"
	"os"
	"strings"
	"sync"
	"time"

	"github.com/libp2p/go-libp2p/core/host"
	"github.com/libp2p/go-libp2p/core/network"
	"github.com/libp2p/go-libp2p/core/peer"
)

// ─── Wire type ────────────────────────────────────────────────────────────────

// CommitPropagation is the message sent between peers when propagating a commit.
// It carries enough context to locate the commit in the DAG and detect duplicates.
type CommitPropagation struct {
	ProjectID string     `json:"project_id"`
	Filename  string     `json:"filename"`
	Commit    CommitData `json:"commit"`
}

// ─── Seen-set ─────────────────────────────────────────────────────────────────
// Tracks commit IDs already processed in this session to prevent re-forwarding.
// Resets on restart — safe because the DAG on disk is the durable source of truth.

type SeenSet struct {
	mu   sync.RWMutex
	seen map[string]bool // commit ID → true
}

func NewSeenSet() *SeenSet {
	return &SeenSet{seen: make(map[string]bool)}
}

func (s *SeenSet) Add(id string) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.seen[id] = true
}

func (s *SeenSet) Has(id string) bool {
	s.mu.RLock()
	defer s.mu.RUnlock()
	return s.seen[id]
}

// ─── Propagation handler (passive side) ──────────────────────────────────────

// handleCommitStream receives a propagated commit, checks if it is new,
// merges it into the local DAG, and forwards it to other connected members.
func handleCommitStream(h host.Host, peers *PeerRegistry, projects *ProjectRegistry, keys *KeyRegistry, seen *SeenSet) network.StreamHandler {
	return func(s network.Stream) {
		defer s.Close()

		senderID := s.Conn().RemotePeer()
		rw := bufio.NewReadWriter(bufio.NewReader(s), bufio.NewWriter(s))

		line, err := rw.ReadString('\n')
		if err != nil {
			return
		}

		var prop CommitPropagation
		if err := json.Unmarshal([]byte(strings.TrimSpace(line)), &prop); err != nil {
			fmt.Printf("\n[gossip] failed to parse commit from %s: %v\n> ", senderID.String(), err)
			return
		}

		// Seen-set check — discard if already processed.
		if seen.Has(prop.Commit.ID) {
			return
		}
		seen.Add(prop.Commit.ID)

		// Find the project and file.
		p, ok := projects.Get(prop.ProjectID)
		if !ok {
			return
		}
		if !p.HasMember(h.ID().String()) {
			return
		}

		var trackedFile *File
		for _, f := range p.Files {
			if f.Name == prop.Filename {
				trackedFile = f
				break
			}
		}

		// Check DAG — if commit already exists, discard.
		if trackedFile != nil {
			for _, c := range trackedFile.Commits {
				if c.ID == prop.Commit.ID {
					return
				}
			}
		}

		ts, _ := time.Parse(time.RFC3339Nano, prop.Commit.Timestamp)
		newCommit := Commit{
			ID:        prop.Commit.ID,
			ParentIDs: prop.Commit.ParentIDs,
			Timestamp: ts,
			Message:   prop.Commit.Message,
			Blobs:     prop.Commit.Blobs,
			Epoch:     prop.Commit.Epoch,
			Signature: prop.Commit.Signature,
		}

		// Verify RST signature before accepting into the DAG.
		// Unsigned commits are rejected with the same policy as commits with
		// a bad signature: a missing signature is not a grace case.
		if len(prop.Commit.Signature) == 0 {
			fmt.Printf("\n[security] REJECTED %s (%q) from %s: unsigned commit — no signature present\n> ",
				shortHash(prop.Commit.ID), prop.Commit.Message, shortID(senderID.String()))
			return
		}

		rv, err := RingVersionForEpoch(p, prop.Commit.Epoch)
		if err != nil {
			fmt.Printf("\n[security] REJECTED %s (%q) from %s: no ring version for epoch %d\n> ",
				shortHash(prop.Commit.ID), prop.Commit.Message, shortID(senderID.String()), prop.Commit.Epoch)
			return
		}
		if err := VerifyCommit(newCommit, *rv); err != nil {
			fmt.Printf("\n[security] REJECTED %s (%q) from %s: invalid signature — %v\n> ",
				shortHash(prop.Commit.ID), prop.Commit.Message, shortID(senderID.String()), err)
			return
		}

		if trackedFile == nil {
			// File doesn't exist locally yet — create it.
			trackedFile = &File{Name: prop.Filename}
			p.Files = append(p.Files, trackedFile)
		}
		trackedFile.Commits = append(trackedFile.Commits, newCommit)

		fmt.Printf("\n[gossip] new commit %s in %q from %s\n> ",
			shortHash(prop.Commit.ID), prop.Filename, shortID(senderID.String()))

		if err := saveState(projects, peers, keys); err != nil {
			fmt.Printf("[gossip] could not persist state: %v\n> ", err)
		}

		// Forward to all other connected members — excluding the sender.
		forwardCommit(context.Background(), h, peers, p, prop, senderID)
	}
}

// ─── Propagation (active side) ────────────────────────────────────────────────

// propagateCommit sends a new commit to all connected members of the project.
// Called immediately after file create or version create.
// It pushes the blob first (fire-and-forget per peer) then floods the commit
// metadata so recipients can request any blob they didn't receive via push.
func propagateCommit(ctx context.Context, h host.Host, peers *PeerRegistry, p *Project, filename string, commit Commit, seen *SeenSet) {
	seen.Add(commit.ID)

	blobHash, ok := commit.Blobs[filename]
	if !ok {
		fmt.Printf("[gossip] no blob hash found for %q in commit\n", filename)
		return
	}

	// FIX: read the blob from its canonical hash-addressed path.
	content, err := os.ReadFile(blobDir + blobHash)
	if err != nil {
		fmt.Printf("[gossip] could not read blob %s for push: %v\n", shortHash(blobHash), err)
		// Don't return — still propagate commit metadata so recipients can pull later.
	}

	for _, info := range peers.List() {
		if info.ID == h.ID() {
			continue
		}
		if h.Network().Connectedness(info.ID) != network.Connected {
			continue
		}
		if !p.HasMember(info.ID.String()) {
			continue
		}
		if content != nil {
			// FIX: pushBlobToPeer no longer takes a filename — the receiver
			// derives the storage key from the content hash, which is the only
			// stable identifier for a blob.
			go pushBlobToPeer(ctx, h, info.ID, content)
		}
	}

	prop := CommitPropagation{
		ProjectID: p.ID,
		Filename:  filename,
		Commit: CommitData{
			ID:        commit.ID,
			ParentIDs: commit.ParentIDs,
			Timestamp: commit.Timestamp.UTC().Format(time.RFC3339Nano),
			Message:   commit.Message,
			Blobs:     commit.Blobs,
			Epoch:     commit.Epoch,
			Signature: commit.Signature,
		},
	}

	sendCommitToMembers(ctx, h, peers, p, prop, h.ID())
}

// forwardCommit re-sends a received commit to all connected members
// except the one who sent it — the core of the flooding algorithm.
func forwardCommit(ctx context.Context, h host.Host, peers *PeerRegistry, p *Project, prop CommitPropagation, exclude peer.ID) {
	sendCommitToMembers(ctx, h, peers, p, prop, exclude)
}

// sendCommitToMembers sends a CommitPropagation to all connected peers
// that are members of the project, excluding one peer (self or sender).
func sendCommitToMembers(ctx context.Context, h host.Host, peers *PeerRegistry, p *Project, prop CommitPropagation, exclude peer.ID) {
	data, err := json.Marshal(prop)
	if err != nil {
		return
	}

	for _, info := range peers.List() {
		if info.ID == exclude {
			continue
		}
		if h.Network().Connectedness(info.ID) != network.Connected {
			continue
		}
		if !p.HasMember(info.ID.String()) {
			continue
		}

		go func(pid peer.ID) {
			s, err := h.NewStream(ctx, pid, commitProtocolID)
			if err != nil {
				return
			}
			defer s.Close()

			rw := bufio.NewReadWriter(bufio.NewReader(s), bufio.NewWriter(s))
			_, _ = rw.WriteString(string(data) + "\n")
			_ = rw.Flush()
		}(info.ID)
	}
}