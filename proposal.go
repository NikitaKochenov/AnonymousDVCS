package main

import (
	"bufio"
	"context"
	"encoding/json"
	"fmt"
	"os"
	"sort"
	"strings"
	"sync"

	"github.com/libp2p/go-libp2p/core/host"
	"github.com/libp2p/go-libp2p/core/network"
	"github.com/libp2p/go-libp2p/core/peer"
)

const proposalDataDir = "/data/"

// ─── ProposalTracker ──────────────────────────────────────────────────────────
// Tracks proposals that are pending a vote from the local node.
// coreHash is the 16-char hex identifier from ProposalCoreHash.
// path is the full disk path to the proposal JSON file.

type ProposalTracker struct {
	mu      sync.RWMutex
	pending map[string]string // coreHash → disk path
}

func NewProposalTracker() *ProposalTracker {
	return &ProposalTracker{
		pending: make(map[string]string),
	}
}

func (pt *ProposalTracker) Add(hash, path string) {
	pt.mu.Lock()
	defer pt.mu.Unlock()
	pt.pending[hash] = path
}

func (pt *ProposalTracker) Get(hash string) (string, bool) {
	pt.mu.RLock()
	defer pt.mu.RUnlock()
	p, ok := pt.pending[hash]
	return p, ok
}

func (pt *ProposalTracker) Remove(hash string) {
	pt.mu.Lock()
	defer pt.mu.Unlock()
	delete(pt.pending, hash)
}

func (pt *ProposalTracker) All() map[string]string {
	pt.mu.RLock()
	defer pt.mu.RUnlock()
	out := make(map[string]string, len(pt.pending))
	for k, v := range pt.pending {
		out[k] = v
	}
	return out
}

// ─── Disk I/O ─────────────────────────────────────────────────────────────────

func saveProposalToDisk(path string, p *Proposal) error {
	data, err := json.MarshalIndent(p, "", "  ")
	if err != nil {
		return err
	}
	tmp := path + ".tmp"
	if err := os.WriteFile(tmp, data, 0600); err != nil {
		return err
	}
	return os.Rename(tmp, path)
}

func loadProposalFromDisk(path string) (*Proposal, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	var p Proposal
	if err := json.Unmarshal(data, &p); err != nil {
		return nil, err
	}
	return &p, nil
}

// ─── Helpers ──────────────────────────────────────────────────────────────────

// isMemberOfRing returns true if peerID appears in rv.Members.
func isMemberOfRing(rv RingVersion, peerID string) bool {
	for _, m := range rv.Members {
		if m.PeerID == peerID {
			return true
		}
	}
	return false
}

// hasVoted returns true if peerID already appears in p.Signatures.
func hasVoted(p *Proposal, peerID string) bool {
	for _, s := range p.Signatures {
		if s.PeerID == peerID {
			return true
		}
	}
	return false
}

// extractCoreHashFromFilename parses the 16-char hash from a proposal filename.
// Format: PROPOSAL_<project_id>_<epoch>_<coreHash>.json
// Splits from the end so project IDs with underscores are handled correctly.
func extractCoreHashFromFilename(name string) string {
	trimmed := strings.TrimPrefix(name, "PROPOSAL_")
	trimmed = strings.TrimSuffix(trimmed, ".json")
	parts := strings.Split(trimmed, "_")
	if len(parts) < 3 {
		return ""
	}
	return parts[len(parts)-1]
}

// buildCore constructs a ProposalCore from a Proposal (the signable, hashable part).
func buildCore(p *Proposal) ProposalCore {
	return ProposalCore{
		ProjectID:       p.ProjectID,
		ValidVersion:    p.ValidVersion,
		ProposedVersion: p.ProposedVersion,
	}
}

// ─── Validation & sanitization ────────────────────────────────────────────────

// validateAndSanitizeProposal enforces all invariants on an incoming proposal:
//   - Threshold is recomputed from ValidVersion (cannot be spoofed)
//   - ProposedVersion.Members are re-sorted alphabetically by PeerID
//   - Each signature is verified; invalid or duplicate signatures are dropped silently
//   - Signatures are re-sorted alphabetically by PeerID
//
// Returns a sanitized copy ready for local storage and forwarding.
func validateAndSanitizeProposal(incoming Proposal, keys *KeyRegistry) (*Proposal, error) {
	// Enforce threshold — never trust the sender's value
	incoming.Threshold = calcThreshold(len(incoming.ValidVersion.Members))

	// Normalize ProposedVersion member order
	sort.Slice(incoming.ProposedVersion.Members, func(i, j int) bool {
		return incoming.ProposedVersion.Members[i].PeerID < incoming.ProposedVersion.Members[j].PeerID
	})

	// Build the core for signature verification (with normalized member order)
	core := buildCore(&incoming)

	// Build a lookup map: PeerID → RSAPubKey for ValidVersion members
	memberKeys := make(map[string][]byte, len(incoming.ValidVersion.Members))
	for _, m := range incoming.ValidVersion.Members {
		memberKeys[m.PeerID] = m.RSAPubKey
	}

	// Verify each signature; drop invalid and duplicate entries silently
	var validSigs []ProposalSignature
	seen := make(map[string]bool)
	for _, sig := range incoming.Signatures {
		if seen[sig.PeerID] {
			continue // duplicate signer
		}
		pubKeyBytes, ok := memberKeys[sig.PeerID]
		if !ok {
			continue // not a ValidVersion member
		}
		pubKey, err := ExtractRSAPublicKey(pubKeyBytes)
		if err != nil {
			continue
		}
		if err := VerifyProposalSignature(core, sig.Signature, pubKey); err != nil {
			continue // invalid RSA-PSS signature
		}
		validSigs = append(validSigs, sig)
		seen[sig.PeerID] = true
	}

	sort.Slice(validSigs, func(i, j int) bool {
		return validSigs[i].PeerID < validSigs[j].PeerID
	})
	incoming.Signatures = validSigs

	return &incoming, nil
}

// ─── Merge ────────────────────────────────────────────────────────────────────

// mergeSignatures performs an append-only merge of incoming signatures into local.
// Returns the updated proposal and whether any new signatures were added.
// Both proposals must refer to the same core (ensured by identical filenames).
func mergeSignatures(local, incoming *Proposal) (*Proposal, bool) {
	existing := make(map[string]bool, len(local.Signatures))
	for _, s := range local.Signatures {
		existing[s.PeerID] = true
	}

	changed := false
	for _, s := range incoming.Signatures {
		if !existing[s.PeerID] {
			local.Signatures = append(local.Signatures, s)
			existing[s.PeerID] = true
			changed = true
		}
	}

	if changed {
		sort.Slice(local.Signatures, func(i, j int) bool {
			return local.Signatures[i].PeerID < local.Signatures[j].PeerID
		})
	}

	return local, changed
}

// ─── Quorum ───────────────────────────────────────────────────────────────────

// applyQuorum instates a proposal's ProposedVersion as the new active RingVersion.
// First-one-wins: if the proposed epoch already exists in RingVersions, does nothing.
// Updates project.Members to match ProposedVersion.Members.
func applyQuorum(p *Proposal, projects *ProjectRegistry, peers *PeerRegistry, keys *KeyRegistry, coreHash string) {
	proj, ok := projects.Get(p.ProjectID)
	if !ok {
		return
	}

	// First-one-wins: do not apply if the epoch already exists
	for _, rv := range proj.RingVersions {
		if rv.Epoch == p.ProposedVersion.Epoch {
			return
		}
	}

	proj.RingVersions = append(proj.RingVersions, p.ProposedVersion)

	newMembers := make([]string, 0, len(p.ProposedVersion.Members))
	for _, m := range p.ProposedVersion.Members {
		newMembers = append(newMembers, m.PeerID)
	}
	proj.Members = newMembers

	if err := saveState(projects, peers, keys); err != nil {
		fmt.Printf("[proposal] warning: could not persist state after quorum: %v\n> ", err)
	}

	fmt.Printf("\n[proposal] Proposal %s for '%s' has reached quorum.\n", coreHash, p.ProjectID)
	fmt.Printf("           Epoch %d is now active. Ring updated.\n> ", p.ProposedVersion.Epoch)
}

// checkAndApplyQuorum checks whether threshold is met and calls applyQuorum if so.
func checkAndApplyQuorum(p *Proposal, projects *ProjectRegistry, peers *PeerRegistry, keys *KeyRegistry, coreHash string) {
	if len(p.Signatures) >= p.Threshold {
		applyQuorum(p, projects, peers, keys, coreHash)
	}
}

// ─── Gossip handler (passive side) ───────────────────────────────────────────

// handleProposalStream receives a proposal over gossip, validates it, merges
// signatures into the local copy, checks quorum, and forwards to other members.
func handleProposalStream(h host.Host, peers *PeerRegistry, projects *ProjectRegistry, keys *KeyRegistry, proposals *ProposalTracker) network.StreamHandler {
	return func(s network.Stream) {
		defer s.Close()

		senderID := s.Conn().RemotePeer()
		rw := bufio.NewReadWriter(bufio.NewReader(s), bufio.NewWriter(s))

		line, err := rw.ReadString('\n')
		if err != nil {
			return
		}

		var incoming Proposal
		if err := json.Unmarshal([]byte(strings.TrimSpace(line)), &incoming); err != nil {
			fmt.Printf("\n[proposal] failed to parse proposal from %s: %v\n> ", shortID(senderID.String()), err)
			return
		}

		// Only process proposals for projects we are a member of
		proj, ok := projects.Get(incoming.ProjectID)
		if !ok || !proj.HasMember(h.ID().String()) {
			return
		}

		// Validate and sanitize (enforces threshold, verifies signatures, fixes order)
		sanitized, err := validateAndSanitizeProposal(incoming, keys)
		if err != nil {
			fmt.Printf("\n[proposal] rejected invalid proposal from %s: %v\n> ", shortID(senderID.String()), err)
			return
		}

		// Derive canonical filename from core (deterministic, order-independent)
		core := buildCore(sanitized)
		filename, err := ProposalFilename(core)
		if err != nil {
			return
		}
		coreHash, err := ProposalCoreHash(core)
		if err != nil {
			return
		}

		diskPath := proposalDataDir + filename
		localID := h.ID().String()

		existing, loadErr := loadProposalFromDisk(diskPath)

		if loadErr != nil {
			// ── New proposal: not yet on disk ──────────────────────────────
			if err := saveProposalToDisk(diskPath, sanitized); err != nil {
				fmt.Printf("\n[proposal] could not save proposal %s: %v\n> ", coreHash, err)
				return
			}

			// Notify local user if they are eligible to vote and haven't yet
			if isMemberOfRing(sanitized.ValidVersion, localID) && !hasVoted(sanitized, localID) {
				proposals.Add(coreHash, diskPath)
				fmt.Printf("\n[proposal] New proposal for project '%s' has arrived (epoch %d, hash %s).\n",
					sanitized.ProjectID, sanitized.ProposedVersion.Epoch, coreHash)
				fmt.Printf("           You have been temporarily enabled to use the 'vote' command.\n")
				fmt.Printf("           Type 'help' for usage details.\n> ")
			}

			// Check quorum (proposal may already carry enough signatures)
			checkAndApplyQuorum(sanitized, projects, peers, keys, coreHash)

			// Forward to all other connected project members
			propagateProposal(context.Background(), h, peers, projects, sanitized, senderID)

		} else {
			// ── Known proposal: merge incoming signatures into local copy ──
			merged, changed := mergeSignatures(existing, sanitized)
			if !changed {
				return // no new information — stop propagation
			}

			if err := saveProposalToDisk(diskPath, merged); err != nil {
				fmt.Printf("\n[proposal] could not save merged proposal %s: %v\n> ", coreHash, err)
				return
			}

			// Re-arm vote notification if the local peer can now vote
			if isMemberOfRing(merged.ValidVersion, localID) && !hasVoted(merged, localID) {
				if _, exists := proposals.Get(coreHash); !exists {
					proposals.Add(coreHash, diskPath)
				}
			}

			checkAndApplyQuorum(merged, projects, peers, keys, coreHash)

			propagateProposal(context.Background(), h, peers, projects, merged, senderID)
		}
	}
}

// ─── Propagation (active side) ────────────────────────────────────────────────

// propagateProposal sends a proposal to all connected ValidVersion members except exclude.
// Uses ValidVersion.Members (not project.Members) as the target set so that peers
// excluded by the proposal still receive the quorum notification — even after
// applyQuorum has already removed them from project.Members on this node.
func propagateProposal(ctx context.Context, h host.Host, peers *PeerRegistry, projects *ProjectRegistry, p *Proposal, exclude peer.ID) {
	// Build target set from ValidVersion — everyone who had a stake in this vote.
	validMembers := make(map[string]bool, len(p.ValidVersion.Members))
	for _, m := range p.ValidVersion.Members {
		validMembers[m.PeerID] = true
	}

	data, err := json.Marshal(p)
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
		if !validMembers[info.ID.String()] {
			continue
		}

		go func(pid peer.ID) {
			s, err := h.NewStream(ctx, pid, proposalProtocolID)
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

// ─── Startup scan ─────────────────────────────────────────────────────────────

// checkPendingProposals scans the data directory at startup for proposal files
// and notifies the user of any pending votes or in-flight proposals.
func checkPendingProposals(projects *ProjectRegistry, keys *KeyRegistry, localPeerID string, proposals *ProposalTracker) {
	entries, err := os.ReadDir(proposalDataDir)
	if err != nil {
		return
	}

	for _, entry := range entries {
		name := entry.Name()
		if !strings.HasPrefix(name, "PROPOSAL_") || !strings.HasSuffix(name, ".json") {
			continue
		}

		diskPath := proposalDataDir + name
		p, err := loadProposalFromDisk(diskPath)
		if err != nil {
			fmt.Printf("[startup] could not load %s: %v\n", name, err)
			continue
		}

		coreHash := extractCoreHashFromFilename(name)
		if coreHash == "" {
			continue
		}

		// Skip if the proposal has already been approved and applied
		proj, ok := projects.Get(p.ProjectID)
		if !ok {
			continue
		}
		alreadyApplied := false
		for _, rv := range proj.RingVersions {
			if rv.Epoch == p.ProposedVersion.Epoch {
				alreadyApplied = true
				break
			}
		}
		if alreadyApplied {
			continue
		}

		isEligible := isMemberOfRing(p.ValidVersion, localPeerID)
		voted := hasVoted(p, localPeerID)

		if isEligible && !voted {
			proposals.Add(coreHash, diskPath)
			fmt.Printf("[startup] Pending proposal for '%s' (epoch %d, hash %s): %d/%d signatures.\n",
				p.ProjectID, p.ProposedVersion.Epoch, coreHash, len(p.Signatures), p.Threshold)
			fmt.Printf("          Type 'vote %s' to cast your vote.\n", coreHash)
		} else if isEligible && voted {
			fmt.Printf("[startup] Proposal for '%s' (epoch %d, hash %s): %d/%d signatures (already voted).\n",
				p.ProjectID, p.ProposedVersion.Epoch, coreHash, len(p.Signatures), p.Threshold)
		}
	}
}