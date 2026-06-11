package main

import (
	"context"
	"fmt"
	"os"

	"github.com/libp2p/go-libp2p"
	"github.com/libp2p/go-libp2p/core/protocol"
	"github.com/libp2p/go-libp2p/p2p/discovery/mdns"
)

const (
	protocolID         = protocol.ID("/myapp/1.0.0")
	syncProtocolID     = protocol.ID("/myapp/sync/1.0.0")
	blobProtocolID     = protocol.ID("/myapp/blob/1.0.0")
	keyexProtocolID    = protocol.ID("/myapp/keyex/1.0.0")
	commitProtocolID   = protocol.ID("/myapp/commit/1.0.0")
	blobPushProtocolID = protocol.ID("/myapp/blobpush/1.0.0")
	proposalProtocolID = protocol.ID("/myapp/proposal/1.0.0")

	discoveryNamespace = "myapp-discovery"
	blobDir            = "/data/blobs/"
)

func main() {
	if err := os.MkdirAll(blobDir, 0700); err != nil {
		panic(err)
	}

	hostPriv, err := loadOrCreateHostIdentity()
	if err != nil {
		panic(err)
	}

	rsaPriv, err := loadOrCreateRSAIdentity()
	if err != nil {
		panic(err)
	}

	h, err := libp2p.New(
		libp2p.ListenAddrStrings("/ip4/0.0.0.0/tcp/0"),
		libp2p.Identity(hostPriv),
	)
	if err != nil {
		panic(err)
	}
	defer h.Close()

	fmt.Println("Peer started.")
	fmt.Println("ID:", h.ID())
	for _, addr := range h.Addrs() {
		fmt.Printf("  Listening on %s/p2p/%s\n", addr, h.ID())
	}

	peers := &PeerRegistry{}
	projects := NewProjectRegistry()
	keys := NewKeyRegistry()
	seen := NewSeenSet()
	proposals := NewProposalTracker()

	if err := loadState(projects, peers, keys); err != nil {
		fmt.Println("[warn] could not load state:", err)
	}

	// Notify user of any proposals pending a vote from a previous session
	checkPendingProposals(projects, keys, h.ID().String(), proposals)

	defer func() {
		if err := saveState(projects, peers, keys); err != nil {
			fmt.Println("[warn] could not save state:", err)
		}
	}()

	h.SetStreamHandler(protocolID, handleStream)
	h.SetStreamHandler(syncProtocolID, handleSyncStream(h, peers, projects, keys))
	h.SetStreamHandler(commitProtocolID, handleCommitStream(h, peers, projects, keys, seen))
	h.SetStreamHandler(blobProtocolID, handleBlobStream(h, projects))
	h.SetStreamHandler(keyexProtocolID, handleKeyExStream(h, keys, rsaPriv))
	h.SetStreamHandler(blobPushProtocolID, handleBlobPushStream(h, projects))
	h.SetStreamHandler(proposalProtocolID, handleProposalStream(h, peers, projects, keys, proposals))

	disc := mdns.NewMdnsService(h, discoveryNamespace, &discoveryNotifee{h: h, registry: peers})
	if err := disc.Start(); err != nil {
		panic(err)
	}
	defer disc.Close()

	_ = context.Background()

	runREPL(h, rsaPriv, peers, projects, keys, seen, proposals)
}