package updater

import (
	"bytes"
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"fmt"
	"log"
	"strings"
	"unicode"
)

// Offline release signature.
//
// SHA256SUMS.txt.sig is made on the maintainer's machine, never in CI, so a
// compromised repository or build runner cannot forge it. It covers the exact
// bytes of SHA256SUMS.txt together with the repository and the version: a
// signature of one release does not fit another.

const (
	// SignatureAssetName is the release asset holding the signature.
	SignatureAssetName = "SHA256SUMS.txt.sig"

	releaseSigContext = "wdtt-release-sig-v1\n"
	releaseSigScheme  = "wdtt-ed25519-v1"
	maxSignatureBytes = 4 << 10
)

// ReleasePubKeysHex lists the pinned Ed25519 release keys (64 hex digits each).
// List the next key before signing with it. While the list is empty signatures
// are ignored.
var ReleasePubKeysHex = []string{
	"e5947fc274e783c2d341508db0bad62923fa9f677560853e08a1a523f0f1277e", // keyID aaad8af84e9fa9b7
}

// ErrSignatureInvalid means the release signature is malformed, made by an
// unknown key or does not match this very release. No setting overrides it.
var ErrSignatureInvalid = errors.New("release signature is invalid")

// KeyID is the short name of a public key: the first 8 bytes of its SHA-256.
func KeyID(pub ed25519.PublicKey) string {
	sum := sha256.Sum256(pub)
	return hex.EncodeToString(sum[:8])
}

// ParseReleasePubKeys decodes hex public keys. The valid ones are returned even
// if there is an error.
func ParseReleasePubKeys(list []string) ([]ed25519.PublicKey, error) {
	var keys []ed25519.PublicKey
	var errs []error
	for _, s := range list {
		raw, err := hex.DecodeString(strings.TrimSpace(s))
		if err != nil || len(raw) != ed25519.PublicKeySize {
			errs = append(errs, fmt.Errorf("malformed release public key %q", s))
			continue
		}
		keys = append(keys, raw)
	}
	return keys, errors.Join(errs...)
}

// releasePubKeys returns the trusted keys: nil ReleasePubKeys means the pinned
// ones, an empty non-nil slice means none.
func (c Config) releasePubKeys() []ed25519.PublicKey {
	if c.ReleasePubKeys != nil {
		return c.ReleasePubKeys
	}
	keys, err := ParseReleasePubKeys(ReleasePubKeysHex)
	if err != nil {
		log.Printf("[Update] %v", err)
	}
	return keys
}

// releaseSigPayload never repairs its input: a repository or version with
// spaces or control characters is refused, not trimmed.
func releaseSigPayload(repo, version string, sums []byte) ([]byte, error) {
	repo = strings.ToLower(repo)
	for _, s := range []string{repo, version} {
		if s == "" || strings.ContainsFunc(s, func(r rune) bool { return unicode.IsSpace(r) || unicode.IsControl(r) }) {
			return nil, fmt.Errorf("invalid repository or version %q", s)
		}
	}
	return append([]byte(releaseSigContext+repo+"\n"+version+"\n"), sums...), nil
}

// SignReleaseSums returns the content of SHA256SUMS.txt.sig.
func SignReleaseSums(priv ed25519.PrivateKey, repo, version string, sumsBytes []byte) ([]byte, error) {
	if len(priv) != ed25519.PrivateKeySize {
		return nil, errors.New("invalid Ed25519 private key")
	}
	payload, err := releaseSigPayload(repo, version, sumsBytes)
	if err != nil {
		return nil, err
	}
	return fmt.Appendf(nil, "%s %s %s\n", releaseSigScheme, KeyID(priv.Public().(ed25519.PublicKey)),
		base64.StdEncoding.EncodeToString(ed25519.Sign(priv, payload))), nil
}

// VerifyReleaseSums checks SHA256SUMS.txt.sig against the trusted keys and
// returns the ID of the key that made it. Every failure is ErrSignatureInvalid.
func VerifyReleaseSums(pubs []ed25519.PublicKey, repo, version string, sumsBytes, sigBytes []byte) (keyID string, err error) {
	bad := func(format string, args ...any) (string, error) {
		return "", fmt.Errorf("%w: %s", ErrSignatureInvalid, fmt.Sprintf(format, args...))
	}
	if len(sigBytes) > maxSignatureBytes {
		return bad("file exceeds %d bytes", maxSignatureBytes)
	}
	fields := strings.Split(string(bytes.TrimSpace(sigBytes)), " ")
	if len(fields) != 3 || fields[0] != releaseSigScheme {
		return bad("malformed file")
	}
	sig, err := base64.StdEncoding.Strict().DecodeString(fields[2])
	if err != nil || len(sig) != ed25519.SignatureSize || strings.ContainsAny(fields[2], "\r\n") {
		return bad("malformed signature")
	}
	payload, err := releaseSigPayload(repo, version, sumsBytes)
	if err != nil {
		return bad("%v", err)
	}
	for _, pub := range pubs {
		if len(pub) != ed25519.PublicKeySize || KeyID(pub) != fields[1] {
			continue
		}
		if !ed25519.Verify(pub, payload, sig) {
			return bad("does not match %s %s", repo, version)
		}
		return fields[1], nil
	}
	return bad("unknown key %q", fields[1])
}

// VerifyPendingRelease checks the signature stored with a staged release again:
// it must match the trusted keys, the configured repository and the version, and
// the signed list must contain the archive the files came from. What pending.json
// says about the signature is never taken on trust.
func VerifyPendingRelease(cfg Config, p *PendingUpdate) error {
	if !strings.EqualFold(p.Repo, cfg.repo()) {
		return fmt.Errorf("%w: staged from repository %q", ErrSignatureInvalid, p.Repo)
	}
	if _, err := VerifyReleaseSums(cfg.releasePubKeys(), p.Repo, p.Version, p.ReleaseSums, []byte(p.ReleaseSig)); err != nil {
		return err
	}
	want, err := ParseSHA256Sums(string(p.ReleaseSums), UpdateAssetName())
	if err != nil {
		return fmt.Errorf("%w: %w", ErrSignatureInvalid, err)
	}
	if want != p.ArchiveSHA256 {
		return fmt.Errorf("%w: archive digest is not the signed one", ErrSignatureInvalid)
	}
	return nil
}

// reusable tells whether an already staged release may be used again: a signed
// one if its signature still holds, an unsigned one only while the release has
// no signature that could be checked.
func (p *PendingUpdate) reusable(cfg Config, info ReleaseInfo) bool {
	if p.ReleaseSig != "" {
		return VerifyPendingRelease(cfg, p) == nil
	}
	return info.SignatureURL == "" || len(cfg.releasePubKeys()) == 0
}
