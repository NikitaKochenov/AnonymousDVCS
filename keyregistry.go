package main

import (
	"bufio"
	"context"
	"encoding/json"
	"fmt"
	"strings"
	"sync"

	"github.com/libp2p/go-libp2p/core/crypto"
	"github.com/libp2p/go-libp2p/core/host"
	"github.com/libp2p/go-libp2p/core/peer"
	"github.com/libp2p/go-libp2p/core/network"
)

// ─── KeyRegistry ──────────────────────────────────────────────────────────────
// Stores the RSA public keys of known peers, keyed by their libp2p peer ID.
// Always updated on reconnect — a peer may have regenerated their key.

type KeyRegistry struct {
	mu   sync.RWMutex
	keys map[string][]byte // peerID string → marshaled public key bytes
}

func NewKeyRegistry() *KeyRegistry {
	return &KeyRegistry{
		keys: make(map[string][]byte),
	}
}

// Set stores or updates the public key for a peer.
func (r *KeyRegistry) Set(peerID string, pubKeyBytes []byte) {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.keys[peerID] = pubKeyBytes
}

// Get returns the raw public key bytes for a peer.
func (r *KeyRegistry) Get(peerID string) ([]byte, bool) {
	r.mu.RLock()
	defer r.mu.RUnlock()
	b, ok := r.keys[peerID]
	return b, ok
}

// GetKey returns the parsed crypto.PubKey for a peer.
func (r *KeyRegistry) GetKey(peerID string) (crypto.PubKey, error) {
	b, ok := r.Get(peerID)
	if !ok {
		return nil, fmt.Errorf("no public key known for peer %s", peerID)
	}
	return crypto.UnmarshalPublicKey(b)
}

// All returns a snapshot of the full map — used by persistence.
func (r *KeyRegistry) All() map[string][]byte {
	r.mu.RLock()
	defer r.mu.RUnlock()
	out := make(map[string][]byte, len(r.keys))
	for k, v := range r.keys {
		out[k] = v
	}
	return out
}

// ─── Key exchange protocol ────────────────────────────────────────────────────

// exchangeKeys is called by the active side after connect.
// Sends our public key to the peer and stores theirs.
// rsaPriv is this node's RSA-2048 cryptographic identity (independent from
// the libp2p host identity used for h.ID()).
func exchangeKeys(ctx context.Context, h host.Host, peerID peer.ID, keys *KeyRegistry, rsaPriv crypto.PrivKey) {
	s, err := h.NewStream(ctx, peerID, keyexProtocolID)
	if err != nil {
		fmt.Printf("[keyex] failed to open stream to %s: %v\n> ", peerID.String(), err)
		return
	}
	defer s.Close()

	rw := bufio.NewReadWriter(bufio.NewReader(s), bufio.NewWriter(s))

	// Marshal and send our public key (RSA identity, not the host key)
	pubBytes, err := crypto.MarshalPublicKey(rsaPriv.GetPublic())
	if err != nil {
		fmt.Printf("[keyex] failed to marshal our public key: %v\n> ", err)
		return
	}

	out, _ := json.Marshal(KeyExchangeMessage{
		PeerID:    h.ID().String(),
		PublicKey: pubBytes,
	})
	if _, err := rw.WriteString(string(out) + "\n"); err != nil {
		fmt.Printf("[keyex] send error: %v\n> ", err)
		return
	}
	if err := rw.Flush(); err != nil {
		fmt.Printf("[keyex] flush error: %v\n> ", err)
		return
	}

	// Read their public key
	line, err := rw.ReadString('\n')
	if err != nil {
		fmt.Printf("[keyex] read error from %s: %v\n> ", peerID.String(), err)
		return
	}

	var incoming KeyExchangeMessage
	if err := json.Unmarshal([]byte(strings.TrimSpace(line)), &incoming); err != nil {
		fmt.Printf("[keyex] parse error from %s: %v\n> ", peerID.String(), err)
		return
	}

	keys.Set(incoming.PeerID, incoming.PublicKey)
	fmt.Printf("[keyex] stored public key for %s\n> ", shortID(incoming.PeerID))
}

// handleKeyExStream is the passive side of the key exchange protocol.
// Reads the initiator's public key, stores it, sends ours back.
// rsaPriv is this node's RSA-2048 cryptographic identity (independent from
// the libp2p host identity used for h.ID()).
func handleKeyExStream(h host.Host, keys *KeyRegistry, rsaPriv crypto.PrivKey) network.StreamHandler {
	return func(s network.Stream) {
		defer s.Close()

		rw := bufio.NewReadWriter(bufio.NewReader(s), bufio.NewWriter(s))

		// Read their key first
		line, err := rw.ReadString('\n')
		if err != nil {
			return
		}

		var incoming KeyExchangeMessage
		if err := json.Unmarshal([]byte(strings.TrimSpace(line)), &incoming); err != nil {
			return
		}

		keys.Set(incoming.PeerID, incoming.PublicKey)
		fmt.Printf("\n[keyex] stored public key for %s\n> ", shortID(incoming.PeerID))

		// Send our public key back (RSA identity, not the host key)
		pubBytes, err := crypto.MarshalPublicKey(rsaPriv.GetPublic())
		if err != nil {
			return
		}

		out, _ := json.Marshal(KeyExchangeMessage{
			PeerID:    h.ID().String(),
			PublicKey: pubBytes,
		})
		_, _ = rw.WriteString(string(out) + "\n")
		_ = rw.Flush()
	}
}