package main

import (
	"encoding/base64"
	"encoding/json"
	"fmt"
	"os"
	"time"
)

// base64Decode is a local alias so persistence.go doesn't depend on crypto.go.
func base64Decode(s string) ([]byte, error) {
	return base64.StdEncoding.DecodeString(s)
}

const stateFile = "/data/state.json"


type persistedState struct {
	Projects []ProjectData   `json:"projects"`
	Keys map[string][]byte `json:"keys"`

}

func saveState(projects *ProjectRegistry, peers *PeerRegistry,keys *KeyRegistry) error {
	state := persistedState{}
	state.Keys = keys.All()


	projects.mu.RLock()
	for _, p := range projects.projects {
		pd := ProjectData{	
			ID:      p.ID,
			Name:    p.Name,
			Members: p.Members,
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
					Epoch:	   c.Epoch,
					Signature: c.Signature,
				})
			}
			pd.Files = append(pd.Files, fd)
		}
		state.Projects = append(state.Projects, pd)
	}
	projects.mu.RUnlock()



	data, err := json.MarshalIndent(state, "", "  ")
	if err != nil {
		return err
	}

	tmp := stateFile + ".tmp"
	if err := os.WriteFile(tmp, data, 0600); err != nil {
		return err
	}
	return os.Rename(tmp, stateFile)
}

func loadState(projects *ProjectRegistry, peers *PeerRegistry, keys *KeyRegistry) error {
	data, err := os.ReadFile(stateFile)
	if os.IsNotExist(err) {
		return nil
	}
	if err != nil {
		return err
	}

	// Two-pass unmarshal: first into a raw map so we can inspect the original
	// JSON value of each signature field before Go's []byte decoder silently
	// drops invalid base64 strings (leaving Signature nil with no error).
	var raw struct {
		Projects []struct {
			ID   string `json:"id"`
			Name string `json:"name"`
			Files []struct {
				Name    string `json:"name"`
				Commits []struct {
					ID        string          `json:"id"`
					Message   string          `json:"message"`
					Signature json.RawMessage `json:"signature"`
				} `json:"commits"`
			} `json:"files"`
		} `json:"projects"`
	}
	_ = json.Unmarshal(data, &raw) // best-effort; errors caught in second pass

	corruptCount := 0
	for _, rp := range raw.Projects {
		for _, rf := range rp.Files {
			for _, rc := range rf.Commits {
				// json.RawMessage will be `null` or a JSON string.
				// If it's a non-null string that Go's []byte decoder would drop,
				// it means the on-disk signature is corrupt.
				sigStr := string(rc.Signature)
				if sigStr == "" || sigStr == "null" {
					continue
				}
				// Strip JSON string quotes to get the raw base64 value.
				var sigB64 string
				if err := json.Unmarshal(rc.Signature, &sigB64); err != nil {
					// Not even a valid JSON string — definitely corrupt.
					fmt.Printf("[persistence] WARNING: commit %s (%q) in project %q has a non-string signature field — will be loaded with nil signature\n",
						rc.ID[:16], rc.Message, rp.Name)
					corruptCount++
					continue
				}
				// Try decoding the base64 ourselves.
				if _, err := base64Decode(sigB64); err != nil {
					fmt.Printf("[persistence] WARNING: commit %s (%q) in project %q has invalid base64 signature — will be loaded with nil signature\n",
						rc.ID[:16], rc.Message, rp.Name)
					corruptCount++
				}
			}
		}
	}
	if corruptCount > 0 {
		fmt.Printf("[persistence] WARNING: %d commit(s) have corrupt signatures on disk.\n", corruptCount)
		fmt.Printf("[persistence]          These commits are in your local DAG but will be REJECTED by other peers on sync.\n")
	}

	var state persistedState
	if err := json.Unmarshal(data, &state); err != nil {
		return err
	}

	for _, pd := range state.Projects {
		p := &Project{
			ID:           pd.ID,
			Name:         pd.Name,
			Members:      pd.Members,
			RingVersions: pd.RingVersions,
		}
		for _, fd := range pd.Files {
			f := &File{Name: fd.Name}
			for _, cd := range fd.Commits {
				ts, _ := time.Parse(time.RFC3339Nano, cd.Timestamp)
				f.Commits = append(f.Commits, Commit{
					ID:        cd.ID,
					ParentIDs: cd.ParentIDs,
					Timestamp: ts,
					Message:   cd.Message,
					Blobs:     cd.Blobs,
					Epoch:     cd.Epoch,
					Signature: cd.Signature,
				})
			}
			p.Files = append(p.Files, f)
		}
		if err := projects.Add(p); err != nil {
			fmt.Printf("[persistence] skipping project %q: %v\n", p.Name, err)
		}
	}
	for peerID, pubBytes := range state.Keys {
		keys.Set(peerID, pubBytes)
	}

	return nil
}