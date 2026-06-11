package main

import (
	"crypto/rand"
	"encoding/base64"
	"os"

	"github.com/libp2p/go-libp2p/core/crypto"
)

// ─── Identity files ────────────────────────────────────────────────────────
//
// The node keeps two independent, persistent key pairs:
//
//   - hostIdentityFile (/data/host_identity.key, Ed25519): used exclusively
//     as the libp2p host identity (peer.ID, transport security / Noise).
//   - identityFile (/data/identity.key, RSA-2048): used exclusively as the
//     cryptographic identity for RST ring signatures (commits) and RSA-PSS
//     signatures (governance proposals/votes).
//
// Decoupling these two keys means a compromise of one does not directly
// affect the other, and the RSA identity can rely on the RSA trapdoor
// permutation required by the RST scheme regardless of which key type
// libp2p uses for transport.

const (
	hostIdentityFile = "/data/host_identity.key"
	identityFile     = "/data/identity.key"
)

// loadOrCreateKey loads a marshaled private key from path, or generates a
// new key pair of the given type/bits, persists it, and returns it.
func loadOrCreateKey(path string, keyType, bits int) (crypto.PrivKey, error) {
	data, err := os.ReadFile(path)
	if err == nil {
		raw, err := base64.StdEncoding.DecodeString(string(data))
		if err != nil {
			return nil, err
		}
		return crypto.UnmarshalPrivateKey(raw)
	}

	priv, _, err := crypto.GenerateKeyPairWithReader(keyType, bits, rand.Reader)
	if err != nil {
		return nil, err
	}

	raw, err := crypto.MarshalPrivateKey(priv)
	if err != nil {
		return nil, err
	}

	if err := os.MkdirAll("/data", 0700); err != nil {
		return nil, err
	}
	return priv, os.WriteFile(path, []byte(base64.StdEncoding.EncodeToString(raw)), 0600)
}

// loadOrCreateHostIdentity loads or generates the Ed25519 key pair used as
// the libp2p host identity (determines peer.ID and secures the transport).
// Bits is ignored by libp2p for Ed25519 (fixed key size), -1 is the
// conventional value.
func loadOrCreateHostIdentity() (crypto.PrivKey, error) {
	return loadOrCreateKey(hostIdentityFile, crypto.Ed25519, -1)
}

// loadOrCreateRSAIdentity loads or generates the RSA-2048 key pair used as
// this node's cryptographic identity for RST ring signatures and RSA-PSS
// proposal/vote signatures. Independent from the libp2p host identity.
func loadOrCreateRSAIdentity() (crypto.PrivKey, error) {
	return loadOrCreateKey(identityFile, crypto.RSA, 2048)
}