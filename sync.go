package main

import (
	"bufio"
	"context"
	"encoding/json"
	"fmt"
	"strings"

	"github.com/libp2p/go-libp2p/core/host"
	"github.com/libp2p/go-libp2p/core/network"
	"github.com/libp2p/go-libp2p/core/peer"
)

// syncWithPeer opens a sync stream to the given peer, sends our full state,
// and reads their state back. Both sides exchange simultaneously via goroutines.
// After metadata sync completes, blob pull is triggered automatically.
func syncWithPeer(ctx context.Context, h host.Host, peerID peer.ID, peers *PeerRegistry, projects *ProjectRegistry,keys *KeyRegistry, scanner *bufio.Scanner) {
	fmt.Printf("[sync] → syncing with %s\n> ", peerID.String())

	s, err := h.NewStream(ctx, peerID, syncProtocolID)
	if err != nil {
		fmt.Printf("[sync] failed to open sync stream to %s: %v\n> ", peerID.String(), err)
		return
	}
	defer s.Close()

	rw := bufio.NewReadWriter(bufio.NewReader(s), bufio.NewWriter(s))

	// Send our state concurrently so we can read simultaneously
	sendDone := make(chan error, 1)
	go func() {
		msg := projects.buildSyncMessage(h.ID().String(), peerID.String())
		data, err := json.Marshal(msg)
		if err != nil {
			sendDone <- err
			return
		}
		_, err = rw.WriteString(string(data) + "\n")
		if err != nil {
			sendDone <- err
			return
		}
		sendDone <- rw.Flush()
	}()

	// Read their state
	line, err := rw.ReadString('\n')
	if err != nil {
		fmt.Printf("[sync] failed to read from %s: %v\n> ", peerID.String(), err)
		return
	}

	if err := <-sendDone; err != nil {
		fmt.Printf("[sync] failed to send to %s: %v\n> ", peerID.String(), err)
		return
	}

	var incoming SyncMessage
	if err := json.Unmarshal([]byte(strings.TrimSpace(line)), &incoming); err != nil {
		fmt.Printf("[sync] failed to parse message from %s: %v\n> ", peerID.String(), err)
		return
	}

	fmt.Printf("[sync] ← received state from %s\n> ", peerID.String())

	changes := projects.mergeSyncMessage(incoming, h.ID().String())
	if len(changes) == 0 {
		fmt.Printf("[sync] nothing new from %s\n> ", shortID(peerID.String()))
	} else {
		for _, entry := range changes {
			fmt.Printf("[sync] %s\n> ", entry)
		}
	}
	if err := saveState(projects, peers,keys); err != nil {
    	fmt.Printf("[warn] could not persist state: %v\n", err)
	}
	// Automatically pull any blobs that are now referenced but missing locally
	pullBlobs(ctx, h, peers, projects, scanner)
}

// syncAllProjectPeers runs a full syncWithPeer against every connected member
// of the given project. Called before propagating a proposal to ensure all
// peers have the latest commit state before a new epoch may be applied.
// Uses nil scanner so no interactive blob prompts are shown.
// Sync failures are silently skipped — a partial sync is better than blocking.
func syncAllProjectPeers(ctx context.Context, h host.Host, peerReg *PeerRegistry, projects *ProjectRegistry, keys *KeyRegistry, projectID string) {
	p, ok := projects.Get(projectID)
	if !ok {
		return
	}
	for _, info := range peerReg.List() {
		if info.ID == h.ID() {
			continue
		}
		if h.Network().Connectedness(info.ID) != network.Connected {
			continue
		}
		if !p.HasMember(info.ID.String()) {
			continue
		}
		syncWithPeer(ctx, h, info.ID, peerReg, projects, keys, nil)
	}
}

// handleSyncStream is the passive side of the sync protocol.
// When a remote peer initiates a sync, we read their state and send ours back.
func handleSyncStream(h host.Host, peers *PeerRegistry, projects *ProjectRegistry, keys *KeyRegistry) network.StreamHandler {
	return func(s network.Stream) {
		defer s.Close()

		remotePeer := s.Conn().RemotePeer()
		fmt.Printf("\n[sync] ← incoming sync from %s\n> ", remotePeer.String())

		rw := bufio.NewReadWriter(bufio.NewReader(s), bufio.NewWriter(s))

		// Read their state first
		line, err := rw.ReadString('\n')
		if err != nil {
			fmt.Printf("[sync] failed to read from %s: %v\n> ", remotePeer.String(), err)
			return
		}

		// Send our state back
		msg := projects.buildSyncMessage(h.ID().String(), remotePeer.String())
		data, err := json.Marshal(msg)
		if err != nil {
			fmt.Printf("[sync] failed to serialize state: %v\n> ", err)
			return
		}
		if _, err := rw.WriteString(string(data) + "\n"); err != nil {
			fmt.Printf("[sync] failed to send state: %v\n> ", err)
			return
		}
		if err := rw.Flush(); err != nil {
			fmt.Printf("[sync] failed to flush: %v\n> ", err)
			return
		}

		var incoming SyncMessage
		if err := json.Unmarshal([]byte(strings.TrimSpace(line)), &incoming); err != nil {
			fmt.Printf("[sync] failed to parse message from %s: %v\n> ", remotePeer.String(), err)
			return
		}

		changes := projects.mergeSyncMessage(incoming, h.ID().String())
		if len(changes) == 0 {
			fmt.Printf("[sync] nothing new from %s\n> ", shortID(remotePeer.String()))
		} else {
			for _, entry := range changes {
				fmt.Printf("[sync] %s\n> ", entry)
			}
		}
		if err := saveState(projects, peers,keys); err != nil {
    		fmt.Printf("[warn] could not persist state: %v\n", err)
		}

		// Passive side: pull blobs silently (nil scanner — skip overwrite prompts)
		pullBlobs(context.Background(), h, peers, projects, nil)
	}
}