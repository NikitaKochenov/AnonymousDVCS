package main

import (
	gocrypto "crypto"
	"crypto/aes"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/x509"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"math/big"
	"sort"
	"strings"
	"time"

	libp2pcrypto "github.com/libp2p/go-libp2p/core/crypto"
)

// ─── Hash utilities ───────────────────────────────────────────────────────────

// hashBytes returns the SHA-256 hex string of the given data.
// Used for both blob hashes (file content) and commit IDs.
func hashBytes(data []byte) string {
	sum := sha256.Sum256(data)
	return hex.EncodeToString(sum[:])
}

// hashCommit produces a deterministic ID for a commit by hashing its core fields.
// Signature is excluded — the ID is computed before signing, same as Git.
func hashCommit(c Commit) string {
	raw := strings.Join(c.ParentIDs, ",") +
		c.Timestamp.UTC().Format(time.RFC3339Nano) +
		c.Message

	keys := make([]string, 0, len(c.Blobs))
	for k := range c.Blobs {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	for _, k := range keys {
		raw += k + c.Blobs[k]
	}

	return hashBytes([]byte(raw))
}

// ─── Key conversion ───────────────────────────────────────────────────────────

// ExtractRSAPrivateKey converts a libp2p PrivKey to a stdlib *rsa.PrivateKey.
func ExtractRSAPrivateKey(priv libp2pcrypto.PrivKey) (*rsa.PrivateKey, error) {
	raw, err := priv.Raw()
	if err != nil {
		return nil, fmt.Errorf("extracting raw key bytes: %w", err)
	}
	key, err := x509.ParsePKCS1PrivateKey(raw)
	if err != nil {
		return nil, fmt.Errorf("parsing PKCS1 private key: %w", err)
	}
	return key, nil
}

// ExtractRSAPublicKey converts raw marshaled libp2p public key bytes to *rsa.PublicKey.
func ExtractRSAPublicKey(pubKeyBytes []byte) (*rsa.PublicKey, error) {
	pub, err := libp2pcrypto.UnmarshalPublicKey(pubKeyBytes)
	if err != nil {
		return nil, fmt.Errorf("unmarshaling libp2p public key: %w", err)
	}
	raw, err := pub.Raw()
	if err != nil {
		return nil, fmt.Errorf("extracting raw public key bytes: %w", err)
	}
	key, err := x509.ParsePKCS1PublicKey(raw)
	if err != nil {
		keyIface, err2 := x509.ParsePKIXPublicKey(raw)
		if err2 != nil {
			return nil, fmt.Errorf("parsing public key (PKCS1: %v, PKIX: %v)", err, err2)
		}
		rsaKey, ok := keyIface.(*rsa.PublicKey)
		if !ok {
			return nil, fmt.Errorf("key is not RSA")
		}
		return rsaKey, nil
	}
	return key, nil
}

// ─── RST Ring Signature ───────────────────────────────────────────────────────
//
// Implementation of the ring signature scheme by Rivest, Shamir, and Tauman:
// "How to Leak a Secret", ASIACRYPT 2001.
//
// Domain: all RSA moduli are 2048 bits. The common domain size b is set to
// 2208 bits (2048 + 160) to make the probability of the extended permutation
// leaving an input unchanged negligible.
//
// Symmetric function E_k: AES-256-CTR used as a PRF over b-bit blocks.
// Key k: SHA-256(message) — 32 bytes, suitable for AES-256.

const domainBits = 2208                  // b — common domain size in bits
const domainBytes = (domainBits + 7) / 8 // 276 bytes

// RingSignature holds the full RST signature tuple:
// (public keys P_1..P_r ; glue value v ; x_1..x_r)
// encoded for wire transport.
type RingSignature struct {
	// Ring is the ordered list of member public keys used to produce this signature.
	// The verifier reconstructs the same ring to verify.
	Ring [][]byte `json:"ring"` // marshaled libp2p public key bytes

	// V is the random glue value v ∈ {0,1}^b, encoded as big-endian bytes.
	V []byte `json:"v"`

	// Xs holds x_1..x_r, each encoded as big-endian bytes of length domainBytes.
	Xs [][]byte `json:"xs"`
}

// commitMessage serializes the signable fields of a commit into a canonical byte slice.
// Signature is excluded — this is what gets signed.
func commitMessage(c Commit) []byte {
	type signable struct {
		ID        string            `json:"id"`
		ParentIDs []string          `json:"parent_ids"`
		Timestamp string            `json:"timestamp"`
		Message   string            `json:"message"`
		Blobs     map[string]string `json:"blobs"`
		Epoch     int               `json:"epoch"`
	}
	s := signable{
		ID:        c.ID,
		ParentIDs: c.ParentIDs,
		Timestamp: c.Timestamp.UTC().Format(time.RFC3339Nano),
		Message:   c.Message,
		Blobs:     c.Blobs,
		Epoch:     c.Epoch,
	}
	b, _ := json.Marshal(s)
	return b
}

// ek applies AES-256-CTR to produce a b-bit block from a b-bit input.
// k is a 32-byte AES key (SHA-256 of the message).
// This serves as the symmetric permutation E_k in the RST combining function.
//
// Fix: domainBytes (276) is not a multiple of aes.BlockSize (16).
// The last iteration would cover bytes 272..287, overflowing the 276-byte slice.
// We encrypt into a temporary 16-byte buffer and use copy() to write only the
// bytes that fit, so the final partial block (4 bytes) is handled safely.
func ek(k []byte, input []byte) []byte {
	// Pad input to domainBytes
	padded := make([]byte, domainBytes)
	copy(padded[domainBytes-len(input):], input)

	block, err := aes.NewCipher(k[:32])
	if err != nil {
		panic(err)
	}

	// AES-CTR with zero IV — deterministic PRF over the input block
	iv := make([]byte, aes.BlockSize)
	stream := make([]byte, domainBytes)
	out := make([]byte, domainBytes)

	// Process domainBytes in AES block-sized chunks.
	// Use a fixed-size buffer so block.Encrypt always receives exactly 16 bytes,
	// then copy() truncates safely when writing the last partial block.
	for i := 0; i < domainBytes; i += aes.BlockSize {
		var buf [aes.BlockSize]byte
		block.Encrypt(buf[:], iv)
		copy(stream[i:], buf[:])
		for j := aes.BlockSize - 1; j >= 0; j-- {
			iv[j]++
			if iv[j] != 0 {
				break
			}
		}
	}

	for i := range out {
		out[i] = padded[i] ^ stream[i]
	}
	return out
}

// xorBytes XORs two equal-length byte slices in place into dst.
func xorBytes(dst, a, b []byte) {
	for i := range dst {
		dst[i] = a[i] ^ b[i]
	}
}

// extendedPermutation computes g_i(x) as defined in RST section 3.1.
// It applies the RSA trapdoor permutation f_i to the low-order digit of x
// in the n_i-ary representation, leaving higher digits unchanged.
// If applying f_i would exceed the domain 2^b, x is returned unchanged.
func extendedPermutation(pub *rsa.PublicKey, x *big.Int) *big.Int {
	n := pub.N
	e := big.NewInt(int64(pub.E))
	domainMax := new(big.Int).Lsh(big.NewInt(1), domainBits) // 2^b

	// q = x / n, r = x mod n
	q := new(big.Int).Div(x, n)
	r := new(big.Int).Mod(x, n)

	// f_i(r) = r^e mod n
	fr := new(big.Int).Exp(r, e, n)

	// result = q*n + f_i(r)
	result := new(big.Int).Add(new(big.Int).Mul(q, n), fr)

	// If result >= 2^b, return x unchanged (negligible probability with b = 2208)
	if result.Cmp(domainMax) >= 0 {
		return x
	}
	return result
}

// invertExtendedPermutation computes g_i^{-1}(y) using the RSA private key.
func invertExtendedPermutation(priv *rsa.PrivateKey, y *big.Int) *big.Int {
	n := priv.PublicKey.N
	domainMax := new(big.Int).Lsh(big.NewInt(1), domainBits)

	q := new(big.Int).Div(y, n)
	r := new(big.Int).Mod(y, n)

	// f_i^{-1}(r) = r^d mod n
	d := priv.D
	fr := new(big.Int).Exp(r, d, n)

	result := new(big.Int).Add(new(big.Int).Mul(q, n), fr)
	if result.Cmp(domainMax) >= 0 {
		return y
	}
	return result
}

// combiningFunction computes C_{k,v}(y_1, y_2, ..., y_r) = v.
// The chain is: z_0 = v, z_i = E_k(y_i XOR z_{i-1}), output = z_r.
func combiningFunction(k []byte, v []byte, ys [][]byte) []byte {
	z := make([]byte, domainBytes)
	copy(z, v)
	for _, y := range ys {
		xored := make([]byte, domainBytes)
		yPadded := make([]byte, domainBytes)
		copy(yPadded[domainBytes-len(y):], y)
		xorBytes(xored, yPadded, z)
		z = ek(k, xored)
	}
	return z
}

// RingSign produces an RST ring signature for the given message.
// pubKeys is the ordered list of all ring members' RSA public keys.
// privKey is the signer's RSA private key.
// signerIndex is the position of the signer in pubKeys (0-based).
// ring is the ordered list of raw libp2p-marshaled public keys (for the wire struct).
func RingSign(msg []byte, pubKeys []*rsa.PublicKey, privKey *rsa.PrivateKey, signerIndex int, ring [][]byte) (*RingSignature, error) {
	r := len(pubKeys)
	if r == 0 {
		return nil, errors.New("ring must have at least one member")
	}
	if signerIndex < 0 || signerIndex >= r {
		return nil, fmt.Errorf("signerIndex %d out of range [0,%d)", signerIndex, r)
	}

	// Step 1: k = SHA-256(msg)
	kArr := sha256.Sum256(msg)
	k := kArr[:]

	// Step 2: pick random glue value v ∈ {0,1}^b
	v := make([]byte, domainBytes)
	if _, err := rand.Read(v); err != nil {
		return nil, fmt.Errorf("generating glue value: %w", err)
	}

	// Step 3: pick random x_i for all non-signers and compute y_i = g_i(x_i)
	xs := make([]*big.Int, r)
	ys := make([]*big.Int, r)
	domainMax := new(big.Int).Lsh(big.NewInt(1), domainBits)

	for i := 0; i < r; i++ {
		if i == signerIndex {
			continue
		}
		xi, err := rand.Int(rand.Reader, domainMax)
		if err != nil {
			return nil, fmt.Errorf("generating random x_%d: %w", i, err)
		}
		xs[i] = xi
		ys[i] = extendedPermutation(pubKeys[i], xi)
	}

	// Step 4: solve the ring equation for y_s.
	// We need C_{k,v}(y_0, ..., y_{s-1}, y_s, y_{s+1}, ..., y_{r-1}) = v
	// Run the chain forward from v up to position s, then backward from v
	// down to position s+1, and solve for y_s.

	// Forward: compute z after processing y_0..y_{s-1}
	zFwd := make([]byte, domainBytes)
	copy(zFwd, v)
	for i := 0; i < signerIndex; i++ {
		yPadded := make([]byte, domainBytes)
		yi := ys[i].Bytes()
		copy(yPadded[domainBytes-len(yi):], yi)
		xored := make([]byte, domainBytes)
		xorBytes(xored, yPadded, zFwd)
		zFwd = ek(k, xored)
	}

	// Backward: compute what z must be just before position s,
	// working backwards from the requirement that z_r = v.
	// z_r = v, and z_i = E_k(y_i XOR z_{i-1}), so z_{i-1} = E_k^{-1}(z_i) XOR y_i
	// We need E_k to be invertible. With CTR mode, E_k^{-1} = E_k (XOR-based stream cipher).
	zBwd := make([]byte, domainBytes)
	copy(zBwd, v)
	for i := r - 1; i > signerIndex; i-- {
		// z_{i-1} = E_k^{-1}(z_i) XOR y_i
		// Since CTR is its own inverse:
		ekInv := ek(k, zBwd)
		yPadded := make([]byte, domainBytes)
		yi := ys[i].Bytes()
		copy(yPadded[domainBytes-len(yi):], yi)
		xorBytes(zBwd, ekInv, yPadded)
	}

	// Now zFwd = z_{s-1} and zBwd = the value that y_s XOR zFwd must ek to give zBwd.
	// y_s = E_k^{-1}(zBwd) XOR zFwd
	ekZBwd := ek(k, zBwd)
	ysBytes := make([]byte, domainBytes)
	xorBytes(ysBytes, ekZBwd, zFwd)
	ys[signerIndex] = new(big.Int).SetBytes(ysBytes)

	// Step 5: x_s = g_s^{-1}(y_s)
	xs[signerIndex] = invertExtendedPermutation(privKey, ys[signerIndex])

	// Encode xs as fixed-length big-endian byte slices
	xsBytes := make([][]byte, r)
	for i, x := range xs {
		b := x.Bytes()
		padded := make([]byte, domainBytes)
		copy(padded[domainBytes-len(b):], b)
		xsBytes[i] = padded
	}

	return &RingSignature{
		Ring: ring,
		V:    v,
		Xs:   xsBytes,
	}, nil
}

// RingVerify verifies an RST ring signature.
// pubKeys must be in the same order as when signing.
// Returns nil if valid.
func RingVerify(msg []byte, sig *RingSignature, pubKeys []*rsa.PublicKey) error {
	r := len(pubKeys)
	if r == 0 {
		return errors.New("empty ring")
	}
	if len(sig.Xs) != r {
		return fmt.Errorf("signature has %d x values, ring has %d members", len(sig.Xs), r)
	}

	// Step 1: k = SHA-256(msg)
	kArr := sha256.Sum256(msg)
	k := kArr[:]

	// Step 2: compute y_i = g_i(x_i) for all i
	ys := make([][]byte, r)
	for i, xBytes := range sig.Xs {
		x := new(big.Int).SetBytes(xBytes)
		y := extendedPermutation(pubKeys[i], x)
		yb := y.Bytes()
		padded := make([]byte, domainBytes)
		copy(padded[domainBytes-len(yb):], yb)
		ys[i] = padded
	}

	// Step 3: verify C_{k,v}(y_1,...,y_r) = v
	result := combiningFunction(k, sig.V, ys)

	vPadded := make([]byte, domainBytes)
	copy(vPadded[domainBytes-len(sig.V):], sig.V)

	for i := range result {
		if result[i] != vPadded[i] {
			return errors.New("ring signature verification failed: combining function output does not equal v")
		}
	}
	return nil
}

// ─── Integration helpers ──────────────────────────────────────────────────────

// SignCommit produces a RingSignature for a commit using the project's current RingVersion.
// privKey is the signing node's RSA private key.
// signerPeerID is used to find the signer's position in the ring.
func SignCommit(c Commit, rv RingVersion, privKey *rsa.PrivateKey, signerPeerID string) ([]byte, error) {
	msg := commitMessage(c)

	// Convert ring members to *rsa.PublicKey
	pubKeys := make([]*rsa.PublicKey, len(rv.Members))
	signerIndex := -1
	for i, m := range rv.Members {
		pk, err := ExtractRSAPublicKey(m.RSAPubKey)
		if err != nil {
			return nil, fmt.Errorf("extracting public key for member %s: %w", m.PeerID, err)
		}
		pubKeys[i] = pk
		if m.PeerID == signerPeerID {
			signerIndex = i
		}
	}
	if signerIndex == -1 {
		return nil, fmt.Errorf("signer %s not found in ring", signerPeerID)
	}

	// Collect raw libp2p key bytes for the wire struct
	ring := make([][]byte, len(rv.Members))
	for i, m := range rv.Members {
		ring[i] = m.RSAPubKey
	}

	sig, err := RingSign(msg, pubKeys, privKey, signerIndex, ring)
	if err != nil {
		return nil, err
	}

	return json.Marshal(sig)
}

// VerifyCommit verifies the ring signature on a commit against a RingVersion.
// Returns nil if the signature is valid.
func VerifyCommit(c Commit, rv RingVersion) error {
	if len(c.Signature) == 0 {
		return errors.New("commit has no signature")
	}

	var sig RingSignature
	if err := json.Unmarshal(c.Signature, &sig); err != nil {
		return fmt.Errorf("unmarshaling ring signature: %w", err)
	}

	// Verify ring in signature matches the expected RingVersion: size and content.
	// Checking only size would allow a valid signature built with a different ring
	// of the same cardinality to pass verification.
	if len(sig.Ring) != len(rv.Members) {
		return fmt.Errorf("ring size mismatch: signature has %d, epoch has %d", len(sig.Ring), len(rv.Members))
	}
	for i, m := range rv.Members {
		if len(sig.Ring[i]) != len(m.RSAPubKey) {
			return fmt.Errorf("ring key mismatch at position %d: key lengths differ", i)
		}
		for j := range sig.Ring[i] {
			if sig.Ring[i][j] != m.RSAPubKey[j] {
				return fmt.Errorf("ring key mismatch at position %d: key does not match epoch member %s", i, m.PeerID)
			}
		}
	}

	// Convert ring members to *rsa.PublicKey in epoch order.
	// We use rv.Members (the trusted epoch) as the source of public keys,
	// not sig.Ring, so the attacker cannot influence which keys are used.
	pubKeys := make([]*rsa.PublicKey, len(rv.Members))
	for i, m := range rv.Members {
		pk, err := ExtractRSAPublicKey(m.RSAPubKey)
		if err != nil {
			return fmt.Errorf("extracting public key for member %s: %w", m.PeerID, err)
		}
		pubKeys[i] = pk
	}

	msg := commitMessage(c)
	return RingVerify(msg, &sig, pubKeys)
}

// RingVersionForEpoch returns the RingVersion matching the commit's epoch.
// Returns an error if the epoch is not found.
func RingVersionForEpoch(p *Project, epoch int) (*RingVersion, error) {
	for i := range p.RingVersions {
		if p.RingVersions[i].Epoch == epoch {
			return &p.RingVersions[i], nil
		}
	}
	return nil, fmt.Errorf("no RingVersion found for epoch %d in project %q", epoch, p.Name)
}
// ─── Proposal crypto ──────────────────────────────────────────────────────────

// HashProposalCore serializes a ProposalCore to canonical JSON and returns its SHA-256 digest.
// This is the exact bytes that each voter signs with RSA-PSS.
// ProposedVersion.Members must already be sorted by PeerID before calling this function.
func HashProposalCore(core ProposalCore) ([]byte, error) {
	data, err := json.Marshal(core)
	if err != nil {
		return nil, fmt.Errorf("marshaling proposal core: %w", err)
	}
	sum := sha256.Sum256(data)
	return sum[:], nil
}

// SignProposal produces an RSA-PSS signature over SHA-256(JSON(ProposalCore)).
// Used for non-anonymous governance votes where voter identity must be verifiable.
func SignProposal(core ProposalCore, privKey *rsa.PrivateKey) ([]byte, error) {
	digest, err := HashProposalCore(core)
	if err != nil {
		return nil, err
	}
	return rsa.SignPSS(rand.Reader, privKey, gocrypto.SHA256, digest, nil)
}

// VerifyProposalSignature checks an RSA-PSS signature against a ProposalCore.
// Returns nil if the signature is valid.
func VerifyProposalSignature(core ProposalCore, sig []byte, pubKey *rsa.PublicKey) error {
	digest, err := HashProposalCore(core)
	if err != nil {
		return err
	}
	return rsa.VerifyPSS(pubKey, gocrypto.SHA256, digest, sig, nil)
}

// ProposalCoreHash returns the first 8 bytes of SHA-256(JSON(core)) as a 16-char hex string.
// Used as the unique fingerprint of a proposal variant in filenames and user-facing output.
// Two nodes that independently propose the same ring change will produce the same hash.
func ProposalCoreHash(core ProposalCore) (string, error) {
	full, err := HashProposalCore(core)
	if err != nil {
		return "", err
	}
	return hex.EncodeToString(full[:8]), nil
}

// ProposalFilename returns the canonical on-disk filename for a proposal.
// Format: PROPOSAL_<project_id>_<proposed_epoch>_<coreHash>.json
func ProposalFilename(core ProposalCore) (string, error) {
	h, err := ProposalCoreHash(core)
	if err != nil {
		return "", err
	}
	return fmt.Sprintf("PROPOSAL_%s_%d_%s.json", core.ProjectID, core.ProposedVersion.Epoch, h), nil
}

// calcThreshold returns floor(2n/3) with a minimum of 1.
// n is the number of members in the current ValidVersion ring.
func calcThreshold(n int) int {
	t := (2 * n) / 3
	if t < 1 {
		t = 1
	}
	return t
}