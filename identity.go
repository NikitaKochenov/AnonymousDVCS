package main

import (
	"crypto/rand"
	"encoding/base64"
	"os"

	"github.com/libp2p/go-libp2p/core/crypto"
)

const identityFile = "/data/identity.key"

func loadOrCreateIdentity() (crypto.PrivKey, error) {
	data, err := os.ReadFile(identityFile)
	if err == nil {
		raw, err := base64.StdEncoding.DecodeString(string(data))
		if err != nil {
			return nil, err
		}
		return crypto.UnmarshalPrivateKey(raw)
	}

	priv, _, err := crypto.GenerateKeyPairWithReader(crypto.RSA, 2048, rand.Reader)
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
	return priv, os.WriteFile(identityFile, []byte(base64.StdEncoding.EncodeToString(raw)), 0600)
}