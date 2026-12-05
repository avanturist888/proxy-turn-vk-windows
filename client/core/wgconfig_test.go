package core

import (
	"strings"
	"testing"
)

func TestRedactWGConfig(t *testing.T) {
	raw := strings.Join([]string{
		"[Interface]",
		"MTU = 1280",
		"PrivateKey = SUPER_SECRET_PRIV_KEY_BASE64==",
		"Address = 10.66.0.2/32",
		"",
		"[Peer]",
		"PublicKey = PUBLIC_KEY_OK_BASE64==",
		"PresharedKey = SUPER_SECRET_PSK_BASE64==",
		"AllowedIPs = 0.0.0.0/0",
		"Endpoint = 127.0.0.1:9000",
	}, "\n")

	got := redactWGConfig(raw)
	if strings.Contains(got, "SUPER_SECRET_PRIV_KEY_BASE64==") {
		t.Fatalf("PrivateKey leaked in redacted config:\n%s", got)
	}
	if strings.Contains(got, "SUPER_SECRET_PSK_BASE64==") {
		t.Fatalf("PresharedKey leaked in redacted config:\n%s", got)
	}
	if !strings.Contains(got, "PrivateKey = <redacted>") {
		t.Fatalf("expected PrivateKey redaction marker:\n%s", got)
	}
	if !strings.Contains(got, "PresharedKey = <redacted>") {
		t.Fatalf("expected PresharedKey redaction marker:\n%s", got)
	}
	if !strings.Contains(got, "PublicKey = PUBLIC_KEY_OK_BASE64==") {
		t.Fatalf("PublicKey must remain visible for diagnostics:\n%s", got)
	}
	if !strings.Contains(got, "Endpoint = 127.0.0.1:9000") {
		t.Fatalf("non-secret fields must remain intact:\n%s", got)
	}

	// Case-insensitive, compact '=', snake_case, and CRLF line endings.
	crlf := "privatekey=abc123\r\npreshared_key = def456\r\n"
	gotCRLF := redactWGConfig(crlf)
	if strings.Contains(gotCRLF, "abc123") || strings.Contains(gotCRLF, "def456") {
		t.Fatalf("secret leaked in CRLF variant: %q", gotCRLF)
	}
	if gotCRLF != "privatekey = <redacted>\r\npreshared_key = <redacted>\r\n" {
		t.Fatalf("unexpected CRLF redaction: %q", gotCRLF)
	}
}
