package main

import (
	"fmt"
	"sync"
	"time"

	"github.com/libp2p/go-libp2p/core/host"
	"github.com/libp2p/go-libp2p/core/peer"
)

// ─── Project Registry ─────────────────────────────────────────────────────────

type ProjectRegistry struct {
	mu       sync.RWMutex
	projects map[string]*Project // keyed by project ID
}

func NewProjectRegistry() *ProjectRegistry {
	return &ProjectRegistry{
		projects: make(map[string]*Project),
	}
}

func (r *ProjectRegistry) Add(p *Project) error {
	r.mu.Lock()
	defer r.mu.Unlock()
	if _, exists := r.projects[p.ID]; exists {
		return fmt.Errorf("project %q already exists", p.Name)
	}
	r.projects[p.ID] = p
	return nil
}

func (r *ProjectRegistry) Get(id string) (*Project, bool) {
	r.mu.RLock()
	defer r.mu.RUnlock()
	p, ok := r.projects[id]
	return p, ok
}

// MemberOf returns all projects where the given peer ID is listed as a member.
func (r *ProjectRegistry) MemberOf(peerID string) []*Project {
	r.mu.RLock()
	defer r.mu.RUnlock()
	var out []*Project
	for _, p := range r.projects {
		if p.HasMember(peerID) {
			out = append(out, p)
		}
	}
	return out
}

// buildSyncMessage serializes all projects where the recipient is a member
// into a SyncMessage ready to be sent over the wire.
func (r *ProjectRegistry) buildSyncMessage(senderID string, recipientID string) SyncMessage {
	r.mu.RLock()
	defer r.mu.RUnlock()

	msg := SyncMessage{SenderID: senderID}

	for _, p := range r.projects {
		if !p.HasMember(recipientID) {
			continue
		}

		pd := ProjectData{
			ID:           p.ID,
			Name:         p.Name,
			Members:      p.Members,
			RingVersions: p.RingVersions,
		}

		for _, f := range p.Files {
			fd := FileData{Name: f.Name}
			for _, c := range f.Commits {
				fd.Commits = append(fd.Commits, CommitData{
					ID:        c.ID,
					ParentIDs: c.ParentIDs,
					Timestamp: c.Timestamp.UTC().Format(time.RFC3339Nano),
					Message:   c.Message,
					Blobs:     c.Blobs,
					Epoch:     c.Epoch,
					Signature: c.Signature,
				})
			}
			pd.Files = append(pd.Files, fd)
		}

		msg.Projects = append(msg.Projects, pd)
	}

	return msg
}

// verifyIncoming checks the RST ring signature on an incoming commit.
// Returns a non-nil error in every case where the commit must be rejected:
//   - Signature is nil or empty  → unsigned commits are never accepted
//   - No RingVersion for the commit's epoch
//   - VerifyCommit fails (bad base64, bad JSON, bad math)
//
// Every rejection is printed immediately with a [security] prefix so it is
// visible in the REPL as it happens, before mergeSyncMessage returns its log.
func verifyIncoming(cd CommitData, candidate Commit, rvs []RingVersion, context string) error {
	if len(cd.Signature) == 0 {
		reason := fmt.Sprintf("[security] REJECTED %s (%q): unsigned commit — no signature present", shortHash(cd.ID), cd.Message)
		fmt.Printf("\n%s\n> ", reason)
		return fmt.Errorf("unsigned commit")
	}

	rv, err := RingVersionForEpoch(&Project{RingVersions: rvs}, cd.Epoch)
	if err != nil {
		reason := fmt.Sprintf("[security] REJECTED %s (%q): no ring version for epoch %d", shortHash(cd.ID), cd.Message, cd.Epoch)
		fmt.Printf("\n%s\n> ", reason)
		return err
	}

	if err := VerifyCommit(candidate, *rv); err != nil {
		reason := fmt.Sprintf("[security] REJECTED %s (%q): invalid signature — %v", shortHash(cd.ID), cd.Message, err)
		fmt.Printf("\n%s\n> ", reason)
		return err
	}

	return nil
}

// mergeSyncMessage integrates a received SyncMessage into the local registry.
// Only adds — never overwrites or deletes existing local data.
// Verifies RST ring signatures on incoming commits and applies cascade
// invalidation: any commit whose parent chain contains an invalid commit
// is also rejected.
// Returns a human-readable log of what changed.
func (r *ProjectRegistry) mergeSyncMessage(msg SyncMessage, localPeerID string) []string {
	r.mu.Lock()
	defer r.mu.Unlock()

	var log []string

	for _, pd := range msg.Projects {
		// Safety guard: reject any project we are not listed as a member of.
		isMember := false
		for _, m := range pd.Members {
			if m == localPeerID {
				isMember = true
				break
			}
		}
		if !isMember {
			continue
		}

		existing, exists := r.projects[pd.ID]
		if !exists {
			// Brand new project — verify and add all commits
			newProject := &Project{
				ID:           pd.ID,
				Name:         pd.Name,
				Members:      pd.Members,
				RingVersions: pd.RingVersions,
			}

			for _, fd := range pd.Files {
				newFile := &File{Name: fd.Name}
				invalidIDs := make(map[string]bool)

				for _, cd := range fd.Commits {
					ts, _ := time.Parse(time.RFC3339Nano, cd.Timestamp)
					candidate := Commit{
						ID:        cd.ID,
						ParentIDs: cd.ParentIDs,
						Timestamp: ts,
						Message:   cd.Message,
						Blobs:     cd.Blobs,
						Epoch:     cd.Epoch,
						Signature: cd.Signature,
					}

					// Verify signature — unsigned commits are rejected just like
					// commits with a bad signature. A missing signature is not
					// a grace case; it is a policy violation.
					if err := verifyIncoming(cd, candidate, newProject.RingVersions, "new-project"); err != nil {
						invalidIDs[cd.ID] = true
						log = append(log, fmt.Sprintf("rejected commit %s: %v", shortHash(cd.ID), err))
						continue
					}

					// Cascade: reject if any parent is invalid
					parentInvalid := false
					var badParent string
					for _, pid := range cd.ParentIDs {
						if invalidIDs[pid] {
							parentInvalid = true
							badParent = pid
							break
						}
					}
					if parentInvalid {
						invalidIDs[cd.ID] = true
						msg := fmt.Sprintf("rejected commit %s (%q): cascade from invalid parent %s", shortHash(cd.ID), cd.Message, shortHash(badParent))
						fmt.Printf("\n[security] %s\n> ", msg)
						log = append(log, msg)
						continue
					}

					newFile.Commits = append(newFile.Commits, candidate)
				}
				newProject.Files = append(newProject.Files, newFile)
			}

			r.projects[pd.ID] = newProject
			log = append(log, fmt.Sprintf("new project %q added", pd.Name))
			continue
		}

		// Project exists — merge files and commits
		for _, fd := range pd.Files {
			var localFile *File
			for _, f := range existing.Files {
				if f.Name == fd.Name {
					localFile = f
					break
				}
			}

			if localFile == nil {
				// New file — verify all its commits before adding
				newFile := &File{Name: fd.Name}
				invalidIDs := make(map[string]bool)

				for _, cd := range fd.Commits {
					ts, _ := time.Parse(time.RFC3339Nano, cd.Timestamp)
					candidate := Commit{
						ID:        cd.ID,
						ParentIDs: cd.ParentIDs,
						Timestamp: ts,
						Message:   cd.Message,
						Blobs:     cd.Blobs,
						Epoch:     cd.Epoch,
						Signature: cd.Signature,
					}

					if err := verifyIncoming(cd, candidate, existing.RingVersions, "new-file"); err != nil {
						invalidIDs[cd.ID] = true
						log = append(log, fmt.Sprintf("rejected commit %s: %v", shortHash(cd.ID), err))
						continue
					}

					parentInvalid := false
					var badParent string
					for _, pid := range cd.ParentIDs {
						if invalidIDs[pid] {
							parentInvalid = true
							badParent = pid
							break
						}
					}
					if parentInvalid {
						invalidIDs[cd.ID] = true
						msg := fmt.Sprintf("rejected commit %s (%q): cascade from invalid parent %s", shortHash(cd.ID), cd.Message, shortHash(badParent))
						fmt.Printf("\n[security] %s\n> ", msg)
						log = append(log, msg)
						continue
					}

					newFile.Commits = append(newFile.Commits, candidate)
				}

				existing.Files = append(existing.Files, newFile)
				log = append(log, fmt.Sprintf("new file %q in project %q", fd.Name, pd.Name))
				continue
			}

			// File exists — merge commits by ID, verifying each new one
			knownCommits := make(map[string]bool)
			for _, c := range localFile.Commits {
				knownCommits[c.ID] = true
			}

			// Build invalid set from existing local commits (paranoia check)
			invalidIDs := make(map[string]bool)

			for _, cd := range fd.Commits {
				if knownCommits[cd.ID] {
					continue // already have it
				}

				ts, _ := time.Parse(time.RFC3339Nano, cd.Timestamp)
				candidate := Commit{
					ID:        cd.ID,
					ParentIDs: cd.ParentIDs,
					Timestamp: ts,
					Message:   cd.Message,
					Blobs:     cd.Blobs,
					Epoch:     cd.Epoch,
					Signature: cd.Signature,
				}

				// Verify RST signature — unsigned commits are rejected.
				if err := verifyIncoming(cd, candidate, existing.RingVersions, "existing-file"); err != nil {
					invalidIDs[cd.ID] = true
					log = append(log, fmt.Sprintf("rejected commit %s: %v", shortHash(cd.ID), err))
					continue
				}

				// Cascade invalidation: reject if any parent is in invalidIDs
				parentInvalid := false
				var badParent string
				for _, pid := range cd.ParentIDs {
					if invalidIDs[pid] {
						parentInvalid = true
						badParent = pid
						break
					}
				}
				if parentInvalid {
					invalidIDs[cd.ID] = true
					msg := fmt.Sprintf("rejected commit %s (%q): cascade from invalid parent %s", shortHash(cd.ID), cd.Message, shortHash(badParent))
					fmt.Printf("\n[security] %s\n> ", msg)
					log = append(log, msg)
					continue
				}

				localFile.Commits = append(localFile.Commits, candidate)
				knownCommits[cd.ID] = true
				log = append(log, fmt.Sprintf("new commit %s in %q", shortHash(cd.ID), fd.Name))
			}
		}
	}

	return log
}

// ─── Cascade invalidation helper ─────────────────────────────────────────────

// invalidateDescendants marks all commits whose ParentIDs contain any ID
// from invalidIDs, recursively. Used for post-hoc invalidation if needed.
func invalidateDescendants(commits []Commit, invalidIDs map[string]bool) map[string]bool {
	changed := true
	for changed {
		changed = false
		for _, c := range commits {
			if invalidIDs[c.ID] {
				continue
			}
			for _, pid := range c.ParentIDs {
				if invalidIDs[pid] {
					invalidIDs[c.ID] = true
					changed = true
					break
				}
			}
		}
	}
	return invalidIDs
}

// ─── Peer Registry ────────────────────────────────────────────────────────────

type PeerRegistry struct {
	mu    sync.RWMutex
	peers []peer.AddrInfo
}

func (r *PeerRegistry) Add(info peer.AddrInfo) {
	r.mu.Lock()
	defer r.mu.Unlock()
	for _, p := range r.peers {
		if p.ID == info.ID {
			return
		}
	}
	r.peers = append(r.peers, info)
	fmt.Printf("\n[discovery] found peer #%d: %s\n> ", len(r.peers)-1, info.ID.String())
}

func (r *PeerRegistry) Get(index int) (peer.AddrInfo, bool) {
	r.mu.RLock()
	defer r.mu.RUnlock()
	if index < 0 || index >= len(r.peers) {
		return peer.AddrInfo{}, false
	}
	return r.peers[index], true
}

func (r *PeerRegistry) List() []peer.AddrInfo {
	r.mu.RLock()
	defer r.mu.RUnlock()
	out := make([]peer.AddrInfo, len(r.peers))
	copy(out, r.peers)
	return out
}

// ─── mDNS Notifee ─────────────────────────────────────────────────────────────

type discoveryNotifee struct {
	h        host.Host
	registry *PeerRegistry
}

func (n *discoveryNotifee) HandlePeerFound(info peer.AddrInfo) {
	if info.ID == n.h.ID() {
		return
	}
	n.registry.Add(info)
}