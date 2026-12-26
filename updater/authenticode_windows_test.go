//go:build windows

package updater

import (
	"crypto/x509"
	"encoding/base64"
	"errors"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
)

// signerOf reads the signer independently of the code under test.
func signerOf(t *testing.T, path string) *x509.Certificate {
	t.Helper()
	// Not Get-AuthenticodeSignature: for system files it prefers the catalog.
	script := `[Convert]::ToBase64String([Security.Cryptography.X509Certificates.X509Certificate]::CreateFromSignedFile($env:WDTT_TEST_FILE).GetRawCertData())`
	cmd := exec.Command("powershell.exe", "-NoProfile", "-NonInteractive", "-Command", script)
	cmd.Env = append(os.Environ(), "WDTT_TEST_FILE="+path)
	out, err := cmd.Output()
	if err != nil {
		t.Skipf("cannot read the sample signature: %v", err)
	}
	der, err := base64.StdEncoding.DecodeString(strings.TrimSpace(string(out)))
	if err != nil {
		t.Fatal(err)
	}
	cert, err := x509.ParseCertificate(der)
	if err != nil {
		t.Fatal(err)
	}
	return cert
}

func colons(hash string) string {
	var parts []string
	for i := 0; i < len(hash); i += 2 {
		parts = append(parts, strings.ToUpper(hash[i:i+2]))
	}
	return strings.Join(parts, ":")
}

func TestVerifyAuthenticode(t *testing.T) {
	var anyPublisher AuthenticodeVerifier
	dir := t.TempDir()
	unsigned, err := os.Executable() // the test binary itself
	if err != nil {
		t.Fatal(err)
	}
	if err := anyPublisher.Verify(unsigned); !errors.Is(err, ErrUnsigned) {
		t.Errorf("unsigned binary: %v, want ErrUnsigned", err)
	}
	if err := anyPublisher.Verify(filepath.Join(dir, "missing.exe")); err == nil || errors.Is(err, ErrUnsigned) {
		t.Errorf("missing file: %v", err)
	}

	signed := filepath.Join(os.Getenv("SystemRoot"), "explorer.exe") // embedded signature
	data, err := os.ReadFile(signed)
	if err != nil {
		t.Skipf("no signed sample: %v", err)
	}
	if err := anyPublisher.Verify(signed); err != nil {
		t.Skipf("the sample is not usable on this machine: %v", err)
	}

	// Pinning the publisher of an otherwise valid signature.
	cert := signerOf(t, signed)
	pin := certSHA256(cert)
	for name, tc := range map[string]struct {
		v  AuthenticodeVerifier
		ok bool
	}{
		"certificate":         {AuthenticodeVerifier{AllowedCertSHA256: []string{strings.Repeat("0", 64), pin}}, true},
		"other certificate":   {AuthenticodeVerifier{AllowedCertSHA256: []string{strings.Repeat("0", 64)}}, false},
		"subject":             {AuthenticodeVerifier{AllowedSubjectCN: cert.Subject.CommonName}, true},
		"other subject":       {AuthenticodeVerifier{AllowedSubjectCN: "Example Publisher"}, false},
		"certificate only":    {AuthenticodeVerifier{AllowedCertSHA256: []string{pin}, AllowedSubjectCN: "Example Publisher"}, false},
		"unusable pin":        {AuthenticodeVerifier{AllowedCertSHA256: []string{""}}, false},
		"certificate, colons": {AuthenticodeVerifier{AllowedCertSHA256: []string{colons(pin)}}, true},
	} {
		err := tc.v.Verify(signed)
		if tc.ok && err != nil {
			t.Errorf("%s: %v", name, err)
		}
		if !tc.ok && !errors.Is(err, ErrPublisher) {
			t.Errorf("%s: %v, want ErrPublisher", name, err)
		}
	}
	if err := (AuthenticodeVerifier{AllowedCertSHA256: []string{pin}}).Verify(unsigned); !errors.Is(err, ErrUnsigned) {
		t.Errorf("unsigned binary with a pin: %v, want ErrUnsigned", err)
	}

	data[len(data)/2] ^= 0xFF
	tampered := filepath.Join(dir, "tampered.exe")
	if err := os.WriteFile(tampered, data, 0o600); err != nil {
		t.Fatal(err)
	}
	if err := anyPublisher.Verify(tampered); err == nil || errors.Is(err, ErrUnsigned) {
		t.Errorf("tampered binary: %v, want an invalid signature", err)
	}
}
