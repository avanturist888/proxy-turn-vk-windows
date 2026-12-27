package updater

import (
	"crypto/sha256"
	"crypto/x509"
	"encoding/hex"
	"errors"
	"fmt"
	"strings"
)

// ErrPublisher means the signature is valid but belongs to another publisher.
var ErrPublisher = errors.New("signed by another publisher")

// AuthenticodeVerifier checks Authenticode signatures. The zero value accepts any
// signature with a valid chain to a trusted root; the fields narrow it down to
// one publisher, and every field that is set must match.
type AuthenticodeVerifier struct {
	// AllowedCertSHA256 lists accepted signing certificates by the SHA-256 of
	// their DER form (hex; colons and spaces are ignored). List the next
	// certificate before the publisher switches to it.
	AllowedCertSHA256 []string
	// AllowedSubjectCN is the exact common name of the signing certificate.
	AllowedSubjectCN string
}

// Pinned reports whether the verifier restricts accepted certificates to a
// specific publisher (by SHA-256 pin or Subject CN).
func (v AuthenticodeVerifier) Pinned() bool { return v.pinned() }

func (v AuthenticodeVerifier) pinned() bool {
	return len(v.AllowedCertSHA256) > 0 || v.AllowedSubjectCN != ""
}

func certSHA256(cert *x509.Certificate) string {
	sum := sha256.Sum256(cert.Raw)
	return hex.EncodeToString(sum[:])
}

// checkPublisher compares the signer with the pins. A malformed pin matches
// nothing, so a typo rejects updates instead of accepting any.
func (v AuthenticodeVerifier) checkPublisher(cert *x509.Certificate) error {
	got := certSHA256(cert)
	match := len(v.AllowedCertSHA256) == 0
	for _, pin := range v.AllowedCertSHA256 {
		match = match || strings.NewReplacer(":", "", " ", "").Replace(strings.ToLower(pin)) == got
	}
	if !match || (v.AllowedSubjectCN != "" && v.AllowedSubjectCN != cert.Subject.CommonName) {
		return fmt.Errorf("%w: %q, certificate SHA-256 %s", ErrPublisher, cert.Subject.CommonName, got)
	}
	return nil
}
