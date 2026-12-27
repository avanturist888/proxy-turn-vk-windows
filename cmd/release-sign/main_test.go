package main

import (
	"bytes"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"wdtt-desktop/updater"
)

func call(t *testing.T, args ...string) (string, error) {
	t.Helper()
	var out bytes.Buffer
	err := run(args, &out)
	return out.String(), err
}

func field(t *testing.T, out, name string) string {
	t.Helper()
	for _, line := range strings.Split(out, "\n") {
		if v, ok := strings.CutPrefix(line, name+"="); ok {
			return v
		}
	}
	t.Fatalf("no %s in %q", name, out)
	return ""
}

func TestKeygenSignVerify(t *testing.T) {
	dir := t.TempDir()
	key, sums, sig := filepath.Join(dir, "keys", "release.key"), filepath.Join(dir, "SHA256SUMS.txt"), filepath.Join(dir, "SHA256SUMS.txt.sig")
	writeSums := func(content string) {
		t.Helper()
		if err := os.WriteFile(sums, []byte(content), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	writeSums("abc  file.zip\n")
	out, err := call(t, "keygen", "-out", key)
	if err != nil {
		t.Fatal(err)
	}
	pub := field(t, out, "PUBLIC_KEY_HEX")
	if len(pub) != 64 || len(field(t, out, "KEY_ID")) != 16 {
		t.Fatalf("keygen output: %q", out)
	}
	seed, err := os.ReadFile(key)
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(out, strings.TrimSpace(string(seed))) {
		t.Fatal("the private key was printed")
	}

	signArgs := []string{"sign", "-key", key, "-repo", "Example/wdtt", "-version", "2.0.0.1", "-in", sums, "-out", sig}
	signed, err := call(t, signArgs...)
	if err != nil {
		t.Fatal(err)
	}
	if field(t, signed, "PUBLIC_KEY_HEX") != pub {
		t.Fatalf("sign output: %q", signed)
	}
	check := func(pub, repo, version string) error {
		args := []string{"verify", "-repo", repo, "-version", version, "-in", sums, "-sig", sig}
		if pub != "" {
			args = append(args, "-pub", pub)
		}
		_, err := call(t, args...)
		return err
	}
	if err := check(pub, "example/wdtt", "2.0.0.1"); err != nil {
		t.Fatal(err)
	}
	if check(pub, "example/wdtt", "2.0.0.2") == nil || check(pub, "example/other", "2.0.0.1") == nil {
		t.Fatal("signature accepted for another release")
	}
	writeSums("abc  file.zip\r\n")
	if err := check(pub, "example/wdtt", "2.0.0.1"); err == nil || !strings.Contains(err.Error(), "does not match") {
		t.Fatalf("changed line ending: %v", err)
	}
	writeSums("abc  file.zip\n")
	if err := check(pub, "example/wdtt", "2.0.0.1"); err != nil {
		t.Fatal(err)
	}

	// Without -pub only the pinned keys count.
	old := updater.ReleasePubKeysHex
	defer func() { updater.ReleasePubKeysHex = old }()
	updater.ReleasePubKeysHex = nil
	if check("", "example/wdtt", "2.0.0.1") == nil {
		t.Fatal("verified without any key")
	}
	updater.ReleasePubKeysHex = []string{pub}
	if err := check("", "example/wdtt", "2.0.0.1"); err != nil {
		t.Fatal(err)
	}

	// An existing key survives unless -force is given.
	if _, err := call(t, "keygen", "-out", key); err == nil {
		t.Fatal("existing key replaced")
	}
	if now, _ := os.ReadFile(key); !bytes.Equal(now, seed) {
		t.Fatal("existing key changed")
	}
	if _, err := call(t, "keygen", "-out", key, "-force"); err != nil {
		t.Fatal(err)
	}
	if now, _ := os.ReadFile(key); bytes.Equal(now, seed) || len(now) != len(seed) {
		t.Fatal("-force did not replace the key")
	}
	if _, err := call(t, signArgs...); err != nil {
		t.Fatal(err)
	}
	if check(pub, "example/wdtt", "2.0.0.1") == nil {
		t.Fatal("signature of the new key accepted by the old one")
	}
}

func TestBadArguments(t *testing.T) {
	bad := filepath.Join(t.TempDir(), "bad.key")
	if err := os.WriteFile(bad, []byte("0011"), 0o600); err != nil {
		t.Fatal(err)
	}
	for _, args := range [][]string{
		nil,
		{"nope"},
		{"keygen"},
		{"sign", "-key", bad},
		{"sign", "-key", bad, "-repo", "a/b", "-version", "v2.0.0.1", "-in", bad, "-out", bad + ".sig"},
		{"sign", "-key", bad, "-repo", "a", "-version", "2.0.0.1", "-in", bad, "-out", bad + ".sig"},
		{"sign", "-key", bad, "-repo", "a/b", "-version", "2.0.0.1", "-in", bad, "-out", bad + ".sig"},
		{"verify", "-pub", "00", "-repo", "a/b", "-version", "2.0.0.1", "-in", bad, "-sig", bad},
	} {
		if _, err := call(t, args...); err == nil {
			t.Errorf("%v accepted", args)
		}
	}
	if _, err := os.Stat(bad + ".sig"); err == nil {
		t.Error("signature written despite the error")
	}
}
