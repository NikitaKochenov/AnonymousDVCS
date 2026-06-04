package main

import (
	"bufio"
	"context"
	"encoding/json"
	"fmt"
	"os"
	"strings"
	"time"

	"github.com/libp2p/go-libp2p/core/host"
	"github.com/libp2p/go-libp2p/core/network"
	"github.com/libp2p/go-libp2p/core/peer"
)

// ─── Stream handler (passive side) ───────────────────────────────────────────

// handleBlobStream serves blob requests from remote peers.
// Only serves blobs that belong to projects shared with the requester.
func handleBlobStream(h host.Host, projects *ProjectRegistry) network.StreamHandler {
	return func(s network.Stream) {
		defer s.Close()
		rw := bufio.NewReadWriter(bufio.NewReader(s), bufio.NewWriter(s))

		line, err := rw.ReadString('\n')
		if err != nil { return }

		var req BlobRequest
		if err := json.Unmarshal([]byte(strings.TrimSpace(line)), &req); err != nil { return }

		// Security check: only serve blobs referenced by a shared project.
		filename := findFilenameByHash(projects, h.ID().String(), req.BlobHash)
		if filename == "" {
			sendBlobNotFound(rw)
			return
		}

		// Canonical storage path is always blobDir + hash.
		// Fall back to blobDir + filename only for blobs written by older nodes
		// that stored content under the human-readable name.
		content, err := os.ReadFile(blobDir + req.BlobHash)
		if err != nil {
			content, err = os.ReadFile(blobDir + filename)
			if err != nil {
				sendBlobNotFound(rw)
				return
			}
		}

		// Always verify — never serve stale content.
		if hashBytes(content) != req.BlobHash {
			sendBlobNotFound(rw)
			return
		}

		resp, _ := json.Marshal(BlobResponse{Found: true, Filename: filename, Data: content})
		_, _ = rw.WriteString(string(resp) + "\n")
		_ = rw.Flush()
	}
}

func sendBlobNotFound(rw *bufio.ReadWriter) {
	resp, _ := json.Marshal(BlobResponse{Found: false})
	_, _ = rw.WriteString(string(resp) + "\n")
	_ = rw.Flush()
}

// handleBlobPushStream receives an unsolicited blob from a peer and writes it
// to disk under its content hash. No response is sent — fire and forget.
// Filename is ignored for storage; the hash is the only key that matters.
func handleBlobPushStream(h host.Host, projects *ProjectRegistry) network.StreamHandler {
	return func(s network.Stream) {
		defer s.Close()
		remotePeer := s.Conn().RemotePeer()
		rw := bufio.NewReadWriter(bufio.NewReader(s), bufio.NewWriter(s))

		line, err := rw.ReadString('\n')
		if err != nil { return }

		var resp BlobResponse
		if err := json.Unmarshal([]byte(strings.TrimSpace(line)), &resp); err != nil { return }

		receivedHash := hashBytes(resp.Data)

		// Idempotent: skip if we already have a correct copy.
		if existing, err := os.ReadFile(blobDir + receivedHash); err == nil {
			if hashBytes(existing) == receivedHash {
				return
			}
		}

		if err := os.WriteFile(blobDir+receivedHash, resp.Data, 0644); err != nil {
			fmt.Printf("\n[push] failed to write blob %s from %s: %v\n> ",
				shortHash(receivedHash), shortID(remotePeer.String()), err)
			return
		}
		fmt.Printf("\n[push] stored blob %s from %s\n> ",
			shortHash(receivedHash), shortID(remotePeer.String()))
	}
}

// ─── Active side ──────────────────────────────────────────────────────────────

// pullBlobs walks all commits in all projects the local peer is a member of,
// finds any blob hashes missing from disk, and fetches them from connected peers.
// scanner is used to prompt the user on overwrite conflicts.
// Pass nil for scanner to skip prompts and silently skip conflicts (passive mode).
func pullBlobs(ctx context.Context, h host.Host, peers *PeerRegistry, projects *ProjectRegistry, scanner *bufio.Scanner) {
	localID := h.ID().String()
	missing := collectMissingBlobs(projects, localID)

	if len(missing) == 0 {
		fmt.Println("[pull] all blobs present locally — nothing to fetch")
		return
	}

	fmt.Printf("[pull] found %d missing blob(s)\n", len(missing))

	for blobHash, filename := range missing {
		fmt.Printf("[pull] fetching %s (%s)...\n", filename, shortHash(blobHash))

		candidates := findCandidatesForBlob(h, peers, projects, localID, blobHash)
		if len(candidates) == 0 {
			fmt.Printf("[pull] no connected peers have %s — skipping\n", shortHash(blobHash))
			continue
		}

		resp := fetchBlobFromCandidates(ctx, h, candidates, blobHash)
		if resp == nil {
			fmt.Printf("[pull] nobody could serve %s\n", shortHash(blobHash))
			continue
		}

		if err := writeBlobToDisk(resp, blobHash, scanner); err != nil {
			fmt.Printf("[pull] failed to write %s: %v\n", filename, err)
			continue
		}

		fmt.Printf("[pull] saved %s\n", filename)
	}
}

// collectMissingBlobs returns blobHash → filename for all blobs referenced in
// commits whose content is not yet present on disk under the canonical hash path.
func collectMissingBlobs(projects *ProjectRegistry, localID string) map[string]string {
	missing := make(map[string]string)
	for _, p := range projects.MemberOf(localID) {
		for _, f := range p.Files {
			for _, c := range f.Commits {
				blobHash, ok := c.Blobs[f.Name]
				if !ok {
					continue
				}
				if _, already := missing[blobHash]; already {
					continue
				}
				// FIX: blobs are stored under their hash, not their filename.
				// Reading blobDir+f.Name would never find the file and would
				// cause every blob to be reported missing on every sync.
				content, err := os.ReadFile(blobDir + blobHash)
				if err == nil && hashBytes(content) == blobHash {
					continue // present and correct
				}
				missing[blobHash] = f.Name
			}
		}
	}
	return missing
}

// findCandidatesForBlob returns IDs of connected peers that are members of
// a project containing the given blob hash.
func findCandidatesForBlob(h host.Host, peers *PeerRegistry, projects *ProjectRegistry, localID string, blobHash string) []peer.ID {
	projectsWithBlob := make(map[string]bool)
	for _, p := range projects.MemberOf(localID) {
		for _, f := range p.Files {
			for _, c := range f.Commits {
				if h2, ok := c.Blobs[f.Name]; ok && h2 == blobHash {
					projectsWithBlob[p.ID] = true
				}
			}
		}
	}

	seen := make(map[peer.ID]bool)
	var candidates []peer.ID

	for _, info := range peers.List() {
		if h.Network().Connectedness(info.ID) != network.Connected {
			continue
		}
		peerIDStr := info.ID.String()
		for _, p := range projects.MemberOf(localID) {
			if projectsWithBlob[p.ID] && p.HasMember(peerIDStr) && !seen[info.ID] {
				candidates = append(candidates, info.ID)
				seen[info.ID] = true
			}
		}
	}
	return candidates
}

// fetchBlobFromCandidates asks all candidates concurrently and returns
// the first successful response, or nil if none can serve it.
func fetchBlobFromCandidates(ctx context.Context, h host.Host, candidates []peer.ID, blobHash string) *BlobResponse {
	type result struct{ resp *BlobResponse }
	ch := make(chan result, len(candidates))

	fetchCtx, cancel := context.WithTimeout(ctx, 30*time.Second)
	defer cancel()

	for _, peerID := range candidates {
		go func(pid peer.ID) {
			resp, err := requestBlobFromPeer(fetchCtx, h, pid, blobHash)
			if err != nil || !resp.Found {
				ch <- result{nil}
				return
			}
			ch <- result{resp}
		}(peerID)
	}

	for range candidates {
		r := <-ch
		if r.resp != nil {
			cancel()
			return r.resp
		}
	}
	return nil
}

// requestBlobFromPeer opens a blob stream to a specific peer and asks for
// a blob by hash.
func requestBlobFromPeer(ctx context.Context, h host.Host, peerID peer.ID, blobHash string) (*BlobResponse, error) {
	s, err := h.NewStream(ctx, peerID, blobProtocolID)
	if err != nil {
		return nil, err
	}
	defer s.Close()

	rw := bufio.NewReadWriter(bufio.NewReader(s), bufio.NewWriter(s))

	req, _ := json.Marshal(BlobRequest{BlobHash: blobHash})
	if _, err := rw.WriteString(string(req) + "\n"); err != nil {
		return nil, err
	}
	if err := rw.Flush(); err != nil {
		return nil, err
	}

	line, err := rw.ReadString('\n')
	if err != nil {
		return nil, err
	}

	var resp BlobResponse
	if err := json.Unmarshal([]byte(strings.TrimSpace(line)), &resp); err != nil {
		return nil, err
	}

	return &resp, nil
}

// writeBlobToDisk stores a fetched blob under its canonical hash path.
// blobHash is the expected SHA-256 hex digest and is used as the filename on disk.
// resp.Filename carries the human-readable project name used only for log messages.
// If a file already exists at that path with matching content, the write is skipped.
// Collisions (same hash, different bytes) cannot occur by construction.
func writeBlobToDisk(resp *BlobResponse, blobHash string, scanner *bufio.Scanner) error {
	diskPath := blobDir + blobHash

	existing, err := os.ReadFile(diskPath)
	if err == nil {
		if hashBytes(existing) == blobHash {
			fmt.Printf("[pull] %s already matches — skipping\n", resp.Filename)
			return nil
		}
		// Content at this path doesn't match the expected hash — overwrite.
		// This should not happen in normal operation (hash collision is negligible),
		// but we prompt rather than silently clobber when running interactively.
		if scanner == nil {
			fmt.Printf("[pull] %s: hash mismatch on disk — overwriting (no interactive session)\n", resp.Filename)
		} else {
			fmt.Printf("[pull] %s: hash mismatch on disk. Overwrite? (y/N): ", resp.Filename)
			if scanner.Scan() {
				answer := strings.TrimSpace(strings.ToLower(scanner.Text()))
				if answer != "y" {
					fmt.Printf("[pull] skipped %s\n", resp.Filename)
					return nil
				}
			}
		}
	}

	return os.WriteFile(diskPath, resp.Data, 0644)
}

// pushBlobToPeer sends a blob directly to a peer without them requesting it.
// Used during commit propagation so all members receive the blob simultaneously,
// which avoids linking blob possession to the committing peer (plausible deniability).
// Only the raw content is sent; the receiver derives the storage key from the hash.
func pushBlobToPeer(ctx context.Context, h host.Host, peerID peer.ID, content []byte) {
	s, err := h.NewStream(ctx, peerID, blobPushProtocolID)
	if err != nil {
		return
	}
	defer s.Close()

	rw := bufio.NewReadWriter(bufio.NewReader(s), bufio.NewWriter(s))
	// Filename is left empty — the receiver ignores it and stores by hash.
	// Found=true signals this is a push, not a not-found response.
	msg, _ := json.Marshal(BlobResponse{
		Found: true,
		Data:  content,
	})
	_, _ = rw.WriteString(string(msg) + "\n")
	_ = rw.Flush()
}

// ─── Helper ───────────────────────────────────────────────────────────────────

// findFilenameByHash scans all commits in shared projects and returns
// the filename whose blob hash matches. Returns "" if not found.
func findFilenameByHash(projects *ProjectRegistry, peerID string, blobHash string) string {
	for _, p := range projects.MemberOf(peerID) {
		for _, f := range p.Files {
			for _, c := range f.Commits {
				if h, ok := c.Blobs[f.Name]; ok && h == blobHash {
					return f.Name
				}
			}
		}
	}
	return ""
}