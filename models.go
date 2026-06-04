package main

import "time"

// Commit represents one version snapshot.
// Blobs maps each filename to the hash of its content at this commit.
// If a file was not changed, its hash will be identical to the previous commit.
// Signature is empty for now — will be replaced with RST ring signature later.
type Commit struct {
	ID        string            // hash of this commit
	ParentIDs []string          // prev_ids — supports multiple parents for future merges
	Timestamp time.Time
	Message   string
	Blobs     map[string]string // filename → blob_hash
	Signature []byte            // placeholder — empty until crypto layer is added
	Epoch	int
}

// File represents a tracked file inside a project.
// Name is fixed — files cannot be renamed across versions.
// Commits is the ordered list of commits that affected this file, oldest first.
type File struct {
	Name    string
	Commits []Commit
}

// LatestBlobHash returns the blob hash from the most recent commit for this file.
// Returns an empty string if there are no commits yet.
func (f *File) LatestBlobHash() string {
	if len(f.Commits) == 0 {
		return ""
	}
	last := f.Commits[len(f.Commits)-1]
	hash, ok := last.Blobs[f.Name]
	if !ok {
		return "(no blob)"
	}
	return hash
}

// Project groups a set of files under a named collaboration space.
// Members is a list of libp2p peer ID strings.
// The creator is not added automatically — they must include themselves explicitly.
type Project struct {
	ID      string   // unique identifier — using name for now, will be a content hash later
	Name    string
	Members []string // peer IDs as strings
	Files   []*File
	RingVersions	[]RingVersion
}

// HasMember returns true if the given peer ID is a member of this project.
func (p *Project) HasMember(peerID string) bool {
	for _, m := range p.Members {
		if m == peerID {
			return true
		}
	}
	return false
}

// ─── Wire types ───────────────────────────────────────────────────────────────
// JSON-serializable versions of the data structures above.
// Kept separate so we control exactly what goes over the wire.
// Signature is excluded from CommitData until the crypto layer is added.

type CommitData struct {
    ID        string            `json:"id"`
    ParentIDs []string          `json:"parent_ids"`
    Timestamp string            `json:"timestamp"`
    Message   string            `json:"message"`
    Blobs     map[string]string `json:"blobs"`
    Epoch     int               `json:"epoch"`
    Signature []byte            `json:"signature,omitempty"` // omitempty — vacío hasta Bloque 4
}

type FileData struct {
	Name    string       `json:"name"`
	Commits []CommitData `json:"commits"`
}

type ProjectData struct {
	ID      string     `json:"id"`
	Name    string     `json:"name"`
	Members []string   `json:"members"`
	Files   []FileData `json:"files"`
	RingVersions []RingVersion `json:"ring_versions"`
}


type SyncMessage struct {
	SenderID string        `json:"sender_id"`
	Projects []ProjectData `json:"projects"`
}

// BlobRequest is sent by a peer that needs a file's content.
type BlobRequest struct {
	BlobHash string `json:"blob_hash"`
}

// BlobResponse is sent back by a peer that received a BlobRequest.
// Data is the raw file bytes — JSON will base64-encode them automatically.
type BlobResponse struct {
	Found    bool   `json:"found"`
	Filename string `json:"filename"`
	Data     []byte `json:"data"`
}

type KeyExchangeMessage struct {
    PeerID    string `json:"peer_id"`
    PublicKey []byte `json:"public_key"` // crypto.MarshalPublicKey
}



type RingVersion struct {
	Epoch   int      `json:"epoch"`
	Members []Member `json:"members"`
}

type Member struct {
	PeerID    string `json:"peer_id"`
	RSAPubKey []byte `json:"rsa_pub_key"`
}

// ─── Proposal types ───────────────────────────────────────────────────────────

// ProposalSignature is a non-anonymous RSA-PSS signature from one ring member.
// The voter's identity is intentionally visible so quorum can be counted.
type ProposalSignature struct {
	PeerID    string `json:"peer_id"`
	Signature []byte `json:"signature"` // RSA-PSS over SHA-256(JSON(ProposalCore))
}

// Proposal represents a governance proposal to replace the active RingVersion.
// Signatures accumulate append-only as the proposal circulates via gossip.
// A proposal is approved when len(Signatures) >= Threshold.
type Proposal struct {
	ProjectID       string              `json:"project_id"`
	ValidVersion    RingVersion         `json:"valid_version"`    // currently active ring
	ProposedVersion RingVersion         `json:"proposed_version"` // Epoch = ValidVersion.Epoch + 1
	Signatures      []ProposalSignature `json:"signatures"`       // ordered by PeerID
	Threshold       int                 `json:"threshold"`        // floor(2n/3), n = len(ValidVersion.Members)
}

// ProposalCore is the canonical signable payload — the full Proposal minus Signatures.
// All voters sign SHA-256(JSON(ProposalCore)); ProposedVersion.Members must be sorted
// by PeerID before marshalling so the hash is identical across all nodes.
type ProposalCore struct {
	ProjectID       string      `json:"project_id"`
	ValidVersion    RingVersion `json:"valid_version"`
	ProposedVersion RingVersion `json:"proposed_version"`
}