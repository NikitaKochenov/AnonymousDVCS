package main

import (
	"bufio"
	"context"
	"fmt"
	"os"
	"sort"
	"strings"
	"time"

	libp2pcrypto "github.com/libp2p/go-libp2p/core/crypto"

	"github.com/libp2p/go-libp2p/core/host"
	"github.com/libp2p/go-libp2p/core/network"
)

// ─── Command infrastructure ───────────────────────────────────────────────────

type CommandHandler func(args []string, h host.Host, priv libp2pcrypto.PrivKey, peers *PeerRegistry, projects *ProjectRegistry, keys *KeyRegistry, seen *SeenSet, scanner *bufio.Scanner, proposals *ProposalTracker)

var commands = map[string]CommandHandler{
	"help":              cmdHelp,
	"id":                cmdID,
	"peers":             cmdPeers,
	"connect":           cmdConnect,
	"sync":              cmdSync,
	"pull":              cmdPull,
	"project create":    cmdProjectCreate,
	"project list":      cmdProjectList,
	"project overview":  cmdProjectOverview,
	"file create":       cmdFileCreate,
	"version create":    cmdVersionCreate,
	"file log":          cmdFileLog,
	"create proposal":   cmdCreateProposal,
	"vote":              cmdVote,
}

// resolveCommand tries the two-word key first, then falls back to one word.
func resolveCommand(parts []string) (CommandHandler, []string) {
	if len(parts) >= 2 {
		if h, ok := commands[parts[0]+" "+parts[1]]; ok {
			return h, parts[2:]
		}
	}
	if len(parts) >= 1 {
		if h, ok := commands[parts[0]]; ok {
			return h, parts[1:]
		}
	}
	return nil, nil
}

// ─── REPL ─────────────────────────────────────────────────────────────────────

func runREPL(h host.Host, priv libp2pcrypto.PrivKey, peers *PeerRegistry, projects *ProjectRegistry, keys *KeyRegistry, seen *SeenSet, proposals *ProposalTracker) {
	scanner := bufio.NewScanner(os.Stdin)
	fmt.Println("Peer ready. Type 'help' for available commands.")
	fmt.Print("> ")

	for scanner.Scan() {
		line := strings.TrimSpace(scanner.Text())
		if line == "" {
			fmt.Print("> ")
			continue
		}

		parts := strings.Fields(line)
		handler, args := resolveCommand(parts)
		if handler == nil {
			fmt.Printf("Unknown command: %q  (type 'help')\n", parts[0])
		} else {
			handler(args, h, priv, peers, projects, keys, seen, scanner, proposals)
		}
		fmt.Print("> ")
	}
}

// ─── General commands ─────────────────────────────────────────────────────────

func cmdHelp(_ []string, _ host.Host, _ libp2pcrypto.PrivKey, _ *PeerRegistry, _ *ProjectRegistry, _ *KeyRegistry, _ *SeenSet, _ *bufio.Scanner, _ *ProposalTracker) {
	fmt.Println("Available commands:")
	fmt.Println("  help                                    - show this message")
	fmt.Println("  id                                      - print this node's peer ID and addresses")
	fmt.Println("  peers                                   - list discovered peers by index")
	fmt.Println("  connect <index>                         - connect to a peer by index")
	fmt.Println("  sync <index>                            - manually sync metadata with a peer")
	fmt.Println("  pull                                    - fetch any missing file blobs from peers")
	fmt.Println("  project create <name> <i> [i...]        - create project with peers at given indexes")
	fmt.Println("  project list                            - list projects you are a member of")
	fmt.Println("  project overview <name>                 - show files and their latest blob hash")
	fmt.Println("  file create <proj> <file> \"<msg>\"       - add a file to a project with initial commit")
	fmt.Println("  version create <proj> <project_file> <new_file> <parent1,parent2,...> \"<msg>\"")
	fmt.Println("  file log <proj> <file>                  - show commit DAG for a file")
	fmt.Println("  create proposal <proj> <idx1,idx2,...>  - propose a new ring version for a project")
	fmt.Println("  vote [<hash>]                           - list or cast vote on a pending proposal")
}

func cmdID(_ []string, h host.Host, _ libp2pcrypto.PrivKey, _ *PeerRegistry, _ *ProjectRegistry, _ *KeyRegistry, _ *SeenSet, _ *bufio.Scanner, _ *ProposalTracker) {
	fmt.Println("ID:", h.ID())
	fmt.Println("Addresses:")
	for _, addr := range h.Addrs() {
		fmt.Printf("  %s/p2p/%s\n", addr, h.ID())
	}
}

func cmdPeers(_ []string, h host.Host, _ libp2pcrypto.PrivKey, registry *PeerRegistry, _ *ProjectRegistry, _ *KeyRegistry, _ *SeenSet, _ *bufio.Scanner, _ *ProposalTracker) {
	peers := registry.List()
	if len(peers) == 0 {
		fmt.Println("No peers discovered yet.")
		return
	}
	fmt.Printf("%-5s %-20s %s\n", "INDEX", "STATUS", "PEER ID")
	for i, p := range peers {
		status := "known"
		if h.Network().Connectedness(p.ID) == network.Connected {
			status = "connected"
		}
		fmt.Printf("%-5d %-20s %s\n", i, status, p.ID)
	}
}

func cmdConnect(args []string, h host.Host, _ libp2pcrypto.PrivKey, registry *PeerRegistry, projects *ProjectRegistry, keys *KeyRegistry, seen *SeenSet, scanner *bufio.Scanner, _ *ProposalTracker) {
	if len(args) == 0 {
		fmt.Println("Usage: connect <peer-index>")
		return
	}
	var index int
	if _, err := fmt.Sscanf(args[0], "%d", &index); err != nil {
		fmt.Println("Invalid index:", args[0])
		return
	}
	info, ok := registry.Get(index)
	if !ok {
		fmt.Printf("No peer at index %d.\n", index)
		return
	}
	if h.Network().Connectedness(info.ID) == network.Connected {
		fmt.Println("Already connected to", info.ID)
		return
	}
	fmt.Printf("Connecting to %s ...\n", info.ID)
	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	defer cancel()
	if err := h.Connect(ctx, info); err != nil {
		fmt.Println("Connection failed:", err)
		return
	}
	fmt.Println("Connected!")
	exchangeKeys(context.Background(), h, info.ID, keys)
	syncWithPeer(context.Background(), h, info.ID, registry, projects, keys, scanner)
}

func cmdSync(args []string, h host.Host, _ libp2pcrypto.PrivKey, registry *PeerRegistry, projects *ProjectRegistry, keys *KeyRegistry, _ *SeenSet, scanner *bufio.Scanner, _ *ProposalTracker) {
	if len(args) == 0 {
		fmt.Println("Usage: sync <peer-index>")
		return
	}
	var index int
	if _, err := fmt.Sscanf(args[0], "%d", &index); err != nil {
		fmt.Println("Invalid index:", args[0])
		return
	}
	info, ok := registry.Get(index)
	if !ok {
		fmt.Printf("No peer at index %d.\n", index)
		return
	}
	if h.Network().Connectedness(info.ID) != network.Connected {
		fmt.Printf("Peer %d is not connected. Run 'connect %d' first.\n", index, index)
		return
	}
	syncWithPeer(context.Background(), h, info.ID, registry, projects, keys, scanner)
}

func cmdPull(_ []string, h host.Host, _ libp2pcrypto.PrivKey, peers *PeerRegistry, projects *ProjectRegistry, _ *KeyRegistry, _ *SeenSet, scanner *bufio.Scanner, _ *ProposalTracker) {
	pullBlobs(context.Background(), h, peers, projects, scanner)
}

// ─── Project commands ─────────────────────────────────────────────────────────

func cmdProjectCreate(args []string, h host.Host, _ libp2pcrypto.PrivKey, peers *PeerRegistry, projects *ProjectRegistry, keys *KeyRegistry, _ *SeenSet, _ *bufio.Scanner, _ *ProposalTracker) {
	if len(args) < 2 {
		fmt.Println("Usage: project create <name> <peer-index> [peer-index...]")
		fmt.Println("  Use -1 as your own index to include yourself as a member.")
		return
	}

	name := args[0]
	var members []string
	seenIDs := make(map[string]bool)

	for _, raw := range args[1:] {
		var index int
		if _, err := fmt.Sscanf(raw, "%d", &index); err != nil {
			fmt.Printf("Invalid peer index %q — skipping.\n", raw)
			continue
		}

		var peerID string
		if index == -1 {
			peerID = h.ID().String()
		} else {
			info, ok := peers.Get(index)
			if !ok {
				fmt.Printf("No peer at index %d — skipping.\n", index)
				continue
			}
			peerID = info.ID.String()
		}

		if seenIDs[peerID] {
			continue
		}
		seenIDs[peerID] = true
		members = append(members, peerID)
	}

	if len(members) == 0 {
		fmt.Println("No valid members — project not created.")
		return
	}

	var ringMembers []Member

	for _, peerID := range members {
		var pubKeyBytes []byte

		if peerID == h.ID().String() {
			pub, err := libp2pcrypto.MarshalPublicKey(h.Peerstore().PrivKey(h.ID()).GetPublic())
			if err != nil {
				fmt.Printf("[warn] could not marshal own public key: %v\n", err)
				continue
			}
			pubKeyBytes = pub
		} else {
			b, ok := keys.Get(peerID)
			if !ok {
				fmt.Printf("[warn] no public key known for peer %s - have you connected to them?\n", shortID(peerID))
				continue
			}
			pubKeyBytes = b
		}

		ringMembers = append(ringMembers, Member{
			PeerID:    peerID,
			RSAPubKey: pubKeyBytes,
		})
	}

	if len(ringMembers) != len(members) {
		fmt.Printf("Could not retrieve public keys for all members. Connect to all members to include them in the project.")
		return
	}

	epoch1 := RingVersion{
		Epoch:   1,
		Members: ringMembers,
	}
	p := &Project{
		ID:           name,
		Name:         name,
		Members:      members,
		Files:        []*File{},
		RingVersions: []RingVersion{epoch1},
	}

	if err := projects.Add(p); err != nil {
		fmt.Println("Error:", err)
		return
	}

	fmt.Printf("Project %q created with %d member(s) — Epoch 1 initialized.\n", name, len(members))
	for _, m := range ringMembers {
		fmt.Printf("  %s\n", shortID(m.PeerID))
	}

	if err := saveState(projects, peers, keys); err != nil {
		fmt.Printf("[warn] could not persist state: %v\n", err)
	}
}

func cmdProjectList(_ []string, h host.Host, _ libp2pcrypto.PrivKey, _ *PeerRegistry, projects *ProjectRegistry, _ *KeyRegistry, _ *SeenSet, _ *bufio.Scanner, _ *ProposalTracker) {
	list := projects.MemberOf(h.ID().String())
	if len(list) == 0 {
		fmt.Println("You are not a member of any project.")
		return
	}
	fmt.Printf("%-20s %-8s %s\n", "NAME", "FILES", "MEMBERS")
	for _, p := range list {
		fmt.Printf("%-20s %-8d %d\n", p.Name, len(p.Files), len(p.Members))
	}
}

func cmdProjectOverview(args []string, h host.Host, _ libp2pcrypto.PrivKey, _ *PeerRegistry, projects *ProjectRegistry, _ *KeyRegistry, _ *SeenSet, _ *bufio.Scanner, _ *ProposalTracker) {
	if len(args) == 0 {
		fmt.Println("Usage: project overview <name>")
		return
	}

	p, ok := projects.Get(args[0])
	if !ok {
		fmt.Printf("Project %q not found.\n", args[0])
		return
	}

	if !p.HasMember(h.ID().String()) {
		fmt.Printf("You are not a member of project %q.\n", args[0])
		return
	}

	fmt.Printf("project : %s\n", p.Name)
	fmt.Printf("members : %d\n", len(p.Members))
	fmt.Printf("files   : %d\n", len(p.Files))

	if len(p.Files) == 0 {
		fmt.Println("└── (no files yet)")
		return
	}

	for i, f := range p.Files {
		connector := "├──"
		if i == len(p.Files)-1 {
			connector = "└──"
		}
		hash := f.LatestBlobHash()
		commits := len(f.Commits)
		if hash == "" {
			fmt.Printf("%s %s  (no commits)\n", connector, f.Name)
		} else {
			fmt.Printf("%s %-30s  blob:%s  (%d commit(s))\n",
				connector, f.Name, shortHash(hash), commits)
		}
	}
}

// ─── File commands ────────────────────────────────────────────────────────────

func cmdFileCreate(args []string, h host.Host, priv libp2pcrypto.PrivKey, peers *PeerRegistry, projects *ProjectRegistry, keys *KeyRegistry, seen *SeenSet, _ *bufio.Scanner, _ *ProposalTracker) {
	if len(args) < 3 {
		fmt.Println("Usage: file create <project-name> <filename> \"<message>\"")
		return
	}

	projectName := args[0]
	filename := args[1]
	message := strings.Trim(strings.Join(args[2:], " "), "\"")

	p, ok := projects.Get(projectName)
	if !ok {
		fmt.Printf("Project %q not found.\n", projectName)
		return
	}

	if !p.HasMember(h.ID().String()) {
		fmt.Printf("You are not a member of project %q.\n", projectName)
		return
	}

	for _, f := range p.Files {
		if f.Name == filename {
			fmt.Printf("File %q already exists in project %q.\n", filename, projectName)
			return
		}
	}

	content, err := os.ReadFile(blobDir + filename)
	if err != nil {
		fmt.Printf("Could not read file %q: %v\n", filename, err)
		fmt.Println("Make sure the file exists in /data/blobs/.")
		return
	}

	blobHash := hashBytes(content)
	if err := os.WriteFile(blobDir+blobHash, content, 0644); err != nil {
		fmt.Printf("Could not write blob to store: %v\n", err)
		return
	}

	now := time.Now().UTC()
	epoch := 0
	if len(p.RingVersions) > 0 {
		epoch = p.RingVersions[len(p.RingVersions)-1].Epoch
	}

	commit := Commit{
		ParentIDs: []string{},
		Timestamp: now,
		Message:   message,
		Blobs:     map[string]string{filename: blobHash},
		Signature: []byte{},
		Epoch:     epoch,
	}
	commit.ID = hashCommit(commit)

	privRSA, err := ExtractRSAPrivateKey(priv)
	if err != nil {
		fmt.Printf("[warn] could not extract RSA key: %v\n", err)
	} else {
		rv, err := RingVersionForEpoch(p, epoch)
		if err != nil {
			fmt.Printf("[warn] %v\n", err)
		} else {
			sig, err := SignCommit(commit, *rv, privRSA, h.ID().String())
			if err != nil {
				fmt.Printf("[warn] ring sign failed: %v\n", err)
			} else {
				commit.Signature = sig
			}
		}
	}

	file := &File{
		Name:    filename,
		Commits: []Commit{commit},
	}
	p.Files = append(p.Files, file)

	fmt.Printf("File %q added to project %q.\n", filename, projectName)
	fmt.Printf("  blob hash   : %s\n", blobHash[:16]+"...")
	fmt.Printf("  commit ID   : %s\n", commit.ID[:16]+"...")
	fmt.Printf("  signed      : %v\n", len(commit.Signature) > 0)
	fmt.Printf("  message     : %s\n", message)

	propagateCommit(context.Background(), h, peers, p, filename, commit, seen)

	if err := saveState(projects, peers, keys); err != nil {
		fmt.Printf("[warn] could not persist state: %v\n", err)
	}
}

func cmdVersionCreate(args []string, h host.Host, priv libp2pcrypto.PrivKey, peers *PeerRegistry, projects *ProjectRegistry, keys *KeyRegistry, seen *SeenSet, _ *bufio.Scanner, _ *ProposalTracker) {
	if len(args) < 5 {
		fmt.Println("Usage: version create <proj> <project_file> <new_file> <parent1,parent2,...> \"<msg>\"")
		fmt.Println("  project_file — filename as registered in the project")
		fmt.Println("  new_file     — file on disk whose content becomes the new version")
		fmt.Println("  parent_ids   — comma-separated list of parent commit IDs")
		return
	}

	projectName := args[0]
	projectFile := args[1]
	diskFile := args[2]
	parentIDs := strings.Split(args[3], ",")
	message := strings.Trim(strings.Join(args[4:], " "), "\"")

	p, ok := projects.Get(projectName)
	if !ok {
		fmt.Printf("Project %q not found.\n", projectName)
		return
	}
	if !p.HasMember(h.ID().String()) {
		fmt.Printf("You are not a member of project %q.\n", projectName)
		return
	}

	var trackedFile *File
	for _, f := range p.Files {
		if f.Name == projectFile {
			trackedFile = f
			break
		}
	}
	if trackedFile == nil {
		fmt.Printf("File %q not found in project %q. Use 'file create' first.\n", projectFile, projectName)
		return
	}

	knownCommits := make(map[string]bool)
	for _, c := range trackedFile.Commits {
		knownCommits[c.ID] = true
	}
	for i, pid := range parentIDs {
		pid = strings.TrimSpace(pid)
		parentIDs[i] = pid
		if pid == "" {
			continue
		}
		if !knownCommits[pid] {
			fmt.Printf("Parent commit %q not found in file %q.\n", pid, projectFile)
			return
		}
	}

	content, err := os.ReadFile(blobDir + diskFile)
	if err != nil {
		fmt.Printf("Could not read file %q from disk: %v\n", diskFile, err)
		return
	}

	blobHash := hashBytes(content)

	if err := os.WriteFile(blobDir+blobHash, content, 0644); err != nil {
		fmt.Printf("Could not write blob to store: %v\n", err)
		return
	}

	epoch := 0
	if len(p.RingVersions) > 0 {
		epoch = p.RingVersions[len(p.RingVersions)-1].Epoch
	}

	now := time.Now().UTC()
	commit := Commit{
		ParentIDs: parentIDs,
		Timestamp: now,
		Message:   message,
		Blobs:     map[string]string{projectFile: blobHash},
		Signature: []byte{},
		Epoch:     epoch,
	}
	commit.ID = hashCommit(commit)

	privRSA, err := ExtractRSAPrivateKey(priv)
	if err != nil {
		fmt.Printf("[warn] could not extract RSA key: %v\n", err)
	} else {
		rv, err := RingVersionForEpoch(p, epoch)
		if err != nil {
			fmt.Printf("[warn] %v\n", err)
		} else {
			sig, err := SignCommit(commit, *rv, privRSA, h.ID().String())
			if err != nil {
				fmt.Printf("[warn] ring sign failed: %v\n", err)
			} else {
				commit.Signature = sig
			}
		}
	}

	trackedFile.Commits = append(trackedFile.Commits, commit)

	fmt.Printf("New version added to %q in project %q.\n", projectFile, projectName)
	fmt.Printf("  disk file   : %s\n", diskFile)
	fmt.Printf("  blob hash   : %s\n", blobHash[:16]+"...")
	fmt.Printf("  commit ID   : %s\n", commit.ID[:16]+"...")
	fmt.Printf("  parents     : %s\n", strings.Join(parentIDs, ", "))
	fmt.Printf("  epoch       : %d\n", epoch)
	fmt.Printf("  ring versions: %d\n", len(p.RingVersions))
	fmt.Printf("  signed      : %v\n", len(commit.Signature) > 0)
	fmt.Printf("  message     : %s\n", message)

	propagateCommit(context.Background(), h, peers, p, projectFile, commit, seen)

	if err := saveState(projects, peers, keys); err != nil {
		fmt.Printf("[warn] could not persist state: %v\n", err)
	}
}

func cmdFileLog(args []string, h host.Host, _ libp2pcrypto.PrivKey, _ *PeerRegistry, projects *ProjectRegistry, _ *KeyRegistry, _ *SeenSet, _ *bufio.Scanner, _ *ProposalTracker) {
	if len(args) < 2 {
		fmt.Println("Usage: file log <project> <file>")
		return
	}

	projectName := args[0]
	filename := args[1]

	p, ok := projects.Get(projectName)
	if !ok {
		fmt.Printf("Project %q not found.\n", projectName)
		return
	}
	if !p.HasMember(h.ID().String()) {
		fmt.Printf("You are not a member of project %q.\n", projectName)
		return
	}

	var trackedFile *File
	for _, f := range p.Files {
		if f.Name == filename {
			trackedFile = f
			break
		}
	}
	if trackedFile == nil {
		fmt.Printf("File %q not found in project %q.\n", filename, projectName)
		return
	}

	if len(trackedFile.Commits) == 0 {
		fmt.Println("No commits yet.")
		return
	}

	printCommitDAG(trackedFile.Commits)
}

// ─── Proposal commands ────────────────────────────────────────────────────────

// cmdCreateProposal handles: create proposal <project_id> <idx1,idx2,...>
// Builds a new RingVersion from the given peer indices, signs it as the first
// vote, persists it, syncs all project peers, and propagates via gossip.
func cmdCreateProposal(args []string, h host.Host, priv libp2pcrypto.PrivKey, peers *PeerRegistry, projects *ProjectRegistry, keys *KeyRegistry, _ *SeenSet, _ *bufio.Scanner, proposals *ProposalTracker) {
	if len(args) < 2 {
		fmt.Println("Usage: create proposal <project_id> <idx1,idx2,...>")
		fmt.Println("  Use -1 to include yourself. Example: create proposal myrepo -1,0,2")
		return
	}

	projectID := args[0]
	rawIndices := strings.Split(args[1], ",")

	p, ok := projects.Get(projectID)
	if !ok {
		fmt.Printf("Project %q not found.\n", projectID)
		return
	}
	if !p.HasMember(h.ID().String()) {
		fmt.Printf("You are not a member of project %q.\n", projectID)
		return
	}
	if len(p.RingVersions) == 0 {
		fmt.Println("Project has no ring versions — cannot create proposal.")
		return
	}

	validVersion := p.RingVersions[len(p.RingVersions)-1]

	// Resolve peer indices to Member entries
	var newMembers []Member
	seenPeers := make(map[string]bool)

	for _, raw := range rawIndices {
		raw = strings.TrimSpace(raw)
		var idx int
		if _, err := fmt.Sscanf(raw, "%d", &idx); err != nil {
			fmt.Printf("Invalid peer index %q — skipping.\n", raw)
			continue
		}

		var peerID string
		if idx == -1 {
			peerID = h.ID().String()
		} else {
			info, ok := peers.Get(idx)
			if !ok {
				fmt.Printf("No peer at index %d — skipping.\n", idx)
				continue
			}
			peerID = info.ID.String()
		}

		if seenPeers[peerID] {
			continue
		}
		seenPeers[peerID] = true

		// Resolve public key
		var pubKeyBytes []byte
		if peerID == h.ID().String() {
			pub, err := libp2pcrypto.MarshalPublicKey(h.Peerstore().PrivKey(h.ID()).GetPublic())
			if err != nil {
				fmt.Printf("[warn] could not marshal own public key: %v\n", err)
				continue
			}
			pubKeyBytes = pub
		} else {
			b, ok := keys.Get(peerID)
			if !ok {
				fmt.Printf("No public key known for peer %s — have you connected to them?\n", shortID(peerID))
				continue
			}
			pubKeyBytes = b
		}

		newMembers = append(newMembers, Member{PeerID: peerID, RSAPubKey: pubKeyBytes})
	}

	if len(newMembers) == 0 {
		fmt.Println("No valid members resolved — proposal not created.")
		return
	}

	// Invariant: ProposedVersion.Members sorted alphabetically by PeerID
	sort.Slice(newMembers, func(i, j int) bool {
		return newMembers[i].PeerID < newMembers[j].PeerID
	})

	proposedVersion := RingVersion{
		Epoch:   validVersion.Epoch + 1,
		Members: newMembers,
	}
	threshold := calcThreshold(len(validVersion.Members))

	core := ProposalCore{
		ProjectID:       projectID,
		ValidVersion:    validVersion,
		ProposedVersion: proposedVersion,
	}

	filename, err := ProposalFilename(core)
	if err != nil {
		fmt.Printf("[proposal] could not compute filename: %v\n", err)
		return
	}
	coreHash, err := ProposalCoreHash(core)
	if err != nil {
		fmt.Printf("[proposal] could not compute hash: %v\n", err)
		return
	}

	// Sign — creator votes implicitly
	privRSA, err := ExtractRSAPrivateKey(priv)
	if err != nil {
		fmt.Printf("[proposal] could not extract RSA key: %v\n", err)
		return
	}
	sig, err := SignProposal(core, privRSA)
	if err != nil {
		fmt.Printf("[proposal] signing failed: %v\n", err)
		return
	}

	proposal := &Proposal{
		ProjectID:       projectID,
		ValidVersion:    validVersion,
		ProposedVersion: proposedVersion,
		Signatures: []ProposalSignature{
			{PeerID: h.ID().String(), Signature: sig},
		},
		Threshold: threshold,
	}

	diskPath := proposalDataDir + filename

	// If an identical proposal already exists on disk, merge our signature in
	if existing, loadErr := loadProposalFromDisk(diskPath); loadErr == nil {
		if hasVoted(existing, h.ID().String()) {
			fmt.Printf("[proposal] Identical proposal already exists and you have already voted (hash %s).\n", coreHash)
			return
		}
		existing.Signatures = append(existing.Signatures, ProposalSignature{
			PeerID:    h.ID().String(),
			Signature: sig,
		})
		sort.Slice(existing.Signatures, func(i, j int) bool {
			return existing.Signatures[i].PeerID < existing.Signatures[j].PeerID
		})
		proposal = existing
	}

	if err := saveProposalToDisk(diskPath, proposal); err != nil {
		fmt.Printf("[proposal] could not save proposal: %v\n", err)
		return
	}

	fmt.Printf("[proposal] Created proposal for '%s' → epoch %d (hash %s).\n",
		projectID, proposedVersion.Epoch, coreHash)
	fmt.Printf("           Proposed ring: %d member(s), threshold: %d/%d votes needed.\n",
		len(newMembers), threshold, len(validVersion.Members))

	// Check quorum immediately (covers single-member groups)
	checkAndApplyQuorum(proposal, projects, peers, keys, coreHash)

	// Sync all project peers before propagating
	ctx := context.Background()
	syncAllProjectPeers(ctx, h, peers, projects, keys, projectID)

	// Propagate to all connected project members (excluding self)
	propagateProposal(ctx, h, peers, projects, proposal, h.ID())

	if err := saveState(projects, peers, keys); err != nil {
		fmt.Printf("[warn] could not persist state: %v\n", err)
	}
}

// cmdVote handles: vote [<coreHash>]
// Without arguments: lists all pending proposals.
// With a hash: adds the local node's RSA-PSS signature, persists, syncs, and propagates.
func cmdVote(args []string, h host.Host, priv libp2pcrypto.PrivKey, peers *PeerRegistry, projects *ProjectRegistry, keys *KeyRegistry, _ *SeenSet, _ *bufio.Scanner, proposals *ProposalTracker) {
	// No argument — list pending proposals
	if len(args) == 0 {
		pending := proposals.All()
		if len(pending) == 0 {
			fmt.Println("No pending proposals to vote on.")
			return
		}
		fmt.Println("Pending proposals:")
		for hash, path := range pending {
			p, err := loadProposalFromDisk(path)
			if err != nil {
				fmt.Printf("  %s  (error loading: %v)\n", hash, err)
				continue
			}
			fmt.Printf("  %s  — project '%s', epoch %d  (%d/%d signatures)\n",
				hash, p.ProjectID, p.ProposedVersion.Epoch, len(p.Signatures), p.Threshold)
		}
		return
	}

	coreHash := args[0]
	diskPath, ok := proposals.Get(coreHash)
	if !ok {
		fmt.Printf("No pending proposal with hash %q.\n", coreHash)
		fmt.Println("Type 'vote' without arguments to list pending proposals.")
		return
	}

	proposal, err := loadProposalFromDisk(diskPath)
	if err != nil {
		fmt.Printf("[vote] could not load proposal: %v\n", err)
		return
	}

	localID := h.ID().String()

	if !isMemberOfRing(proposal.ValidVersion, localID) {
		fmt.Println("[vote] You are not a member of the valid ring — cannot vote.")
		return
	}
	if hasVoted(proposal, localID) {
		fmt.Println("[vote] You have already voted on this proposal.")
		proposals.Remove(coreHash)
		return
	}

	privRSA, err := ExtractRSAPrivateKey(priv)
	if err != nil {
		fmt.Printf("[vote] could not extract RSA key: %v\n", err)
		return
	}

	core := buildCore(proposal)
	sig, err := SignProposal(core, privRSA)
	if err != nil {
		fmt.Printf("[vote] signing failed: %v\n", err)
		return
	}

	proposal.Signatures = append(proposal.Signatures, ProposalSignature{
		PeerID:    localID,
		Signature: sig,
	})
	sort.Slice(proposal.Signatures, func(i, j int) bool {
		return proposal.Signatures[i].PeerID < proposal.Signatures[j].PeerID
	})

	if err := saveProposalToDisk(diskPath, proposal); err != nil {
		fmt.Printf("[vote] could not save proposal: %v\n", err)
		return
	}

	fmt.Printf("[vote] Vote cast for proposal %s (epoch %d in project '%s').\n",
		coreHash, proposal.ProposedVersion.Epoch, proposal.ProjectID)
	fmt.Printf("       Signatures: %d/%d\n", len(proposal.Signatures), proposal.Threshold)

	// Remove from pending tracker — this node has now voted
	proposals.Remove(coreHash)

	// Check quorum
	checkAndApplyQuorum(proposal, projects, peers, keys, coreHash)

	// Sync all project peers before propagating
	ctx := context.Background()
	syncAllProjectPeers(ctx, h, peers, projects, keys, proposal.ProjectID)

	// Propagate updated proposal to all connected project members
	propagateProposal(ctx, h, peers, projects, proposal, h.ID())
}

// ─── commit DAG display ───────────────────────────────────────────────────────

// printCommitDAG renders an ASCII commit graph sorted newest-first.
func printCommitDAG(commits []Commit) {
	byID := make(map[string]*Commit)
	children := make(map[string][]string)

	for i := range commits {
		c := &commits[i]
		byID[c.ID] = c
	}
	for _, c := range commits {
		for _, pid := range c.ParentIDs {
			children[pid] = append(children[pid], c.ID)
		}
	}

	var heads []string
	for _, c := range commits {
		if len(children[c.ID]) == 0 {
			heads = append(heads, c.ID)
		}
	}

	visited := make(map[string]bool)
	var sorted []string

	var visit func(id string)
	visit = func(id string) {
		if visited[id] {
			return
		}
		visited[id] = true
		c, ok := byID[id]
		if !ok {
			return
		}
		for _, pid := range c.ParentIDs {
			visit(pid)
		}
		sorted = append([]string{id}, sorted...)
	}
	for _, h := range heads {
		visit(h)
	}

	activeCols := []string{}

	fmt.Println()
	for _, id := range sorted {
		c := byID[id]

		col := -1
		for i, cid := range activeCols {
			if cid == id {
				col = i
				break
			}
		}
		if col == -1 {
			activeCols = append(activeCols, id)
			col = len(activeCols) - 1
		}

		var graphLine strings.Builder
		for i, cid := range activeCols {
			if i == col {
				graphLine.WriteString("* ")
			} else if cid != "" {
				graphLine.WriteString("│ ")
			} else {
				graphLine.WriteString("  ")
			}
		}

		ts := c.Timestamp.Local().Format("2006-01-02 15:04")
		fmt.Printf("%s commit %s\n", graphLine.String(), c.ID)

		prefix := strings.Repeat("│ ", col)
		if len(c.ParentIDs) > 1 {
			fmt.Printf("%s├─┐  epoch:%d\n", prefix, c.Epoch)
		} else {
			fmt.Printf("%s│    epoch:%d\n", prefix, c.Epoch)
		}
		fmt.Printf("%s│    date:  %s\n", prefix, ts)
		fmt.Printf("%s│    msg:   %s\n", prefix, c.Message)

		newCols := []string{}
		replaced := false
		for _, cid := range activeCols {
			if cid == id {
				if !replaced && len(c.ParentIDs) > 0 {
					newCols = append(newCols, c.ParentIDs[0])
					replaced = true
					for _, extraParent := range c.ParentIDs[1:] {
						newCols = append(newCols, extraParent)
					}
				}
			} else {
				newCols = append(newCols, cid)
			}
		}
		activeCols = newCols

		fmt.Printf("%s│\n", prefix)
	}

	fmt.Println("(root)")
	fmt.Println()
}

// ─── Display helpers ──────────────────────────────────────────────────────────

func shortHash(h string) string {
	if len(h) <= 8 {
		return h
	}
	return h[:8] + "..."
}

func shortID(id string) string {
	if len(id) <= 12 {
		return id
	}
	return id[:12] + "..."
}