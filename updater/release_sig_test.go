package updater

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"encoding/hex"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"os"
	"strconv"
	"strings"
	"sync/atomic"
	"testing"
)

const sigRepo = "example/wdtt"

func newKey(t *testing.T) (ed25519.PublicKey, ed25519.PrivateKey) {
	t.Helper()
	pub, priv, err := ed25519.GenerateKey(nil)
	if err != nil {
		t.Fatal(err)
	}
	return pub, priv
}

func mustSign(t *testing.T, priv ed25519.PrivateKey, repo, version string, sums []byte) []byte {
	t.Helper()
	sig, err := SignReleaseSums(priv, repo, version, sums)
	if err != nil {
		t.Fatal(err)
	}
	return sig
}

func TestPinnedReleaseKeysAreValid(t *testing.T) {
	keys, err := ParseReleasePubKeys(ReleasePubKeysHex)
	if err != nil || len(keys) != len(ReleasePubKeysHex) {
		t.Fatalf("%d keys, %v", len(keys), err)
	}
}

func TestReleasePubKeysConfig(t *testing.T) {
	old := ReleasePubKeysHex
	defer func() { ReleasePubKeysHex = old }()
	pub, _ := newKey(t)
	other, _ := newKey(t)
	ReleasePubKeysHex = []string{"not a key", hex.EncodeToString(pub)}
	if keys := (Config{}).releasePubKeys(); len(keys) != 1 || !keys[0].Equal(pub) {
		t.Fatalf("pinned keys: %v", keys)
	}
	if keys := (Config{ReleasePubKeys: []ed25519.PublicKey{}}).releasePubKeys(); len(keys) != 0 {
		t.Fatalf("empty slice does not turn the keys off: %v", keys)
	}
	if keys := (Config{ReleasePubKeys: []ed25519.PublicKey{other}}).releasePubKeys(); len(keys) != 1 || !keys[0].Equal(other) {
		t.Fatalf("injected keys: %v", keys)
	}
}

func TestVerifyReleaseSums(t *testing.T) {
	pub, priv := newKey(t)
	next, nextPriv := newKey(t)
	sums := []byte("aa  one.zip\r\nbb  two.exe\n")
	sig := mustSign(t, priv, "Example/WDTT", "2.0.0.1", sums)
	pubs := []ed25519.PublicKey{next, pub}

	if f := strings.Fields(string(sig)); len(f) != 3 || f[0] != "wdtt-ed25519-v1" || f[1] != KeyID(pub) || len(f[1]) != 16 || !bytes.HasSuffix(sig, []byte("\n")) {
		t.Fatalf("file format: %q", sig)
	}
	if id, err := VerifyReleaseSums(pubs, sigRepo, "2.0.0.1", sums, sig); err != nil || id != KeyID(pub) {
		t.Fatalf("valid signature: %q, %v", id, err)
	}
	if id, err := VerifyReleaseSums(pubs, sigRepo, "2.0.0.1", sums, mustSign(t, nextPriv, sigRepo, "2.0.0.1", sums)); err != nil || id != KeyID(next) {
		t.Fatalf("second pinned key: %q, %v", id, err)
	}

	forged := strings.Replace(string(mustSign(t, nextPriv, sigRepo, "2.0.0.1", sums)), KeyID(next), KeyID(pub), 1)
	changed := bytes.Clone(sums)
	changed[0] = 'b'
	for name, c := range map[string]struct {
		pubs          []ed25519.PublicKey
		repo, version string
		sums, sig     []byte
	}{
		"no keys":           {nil, sigRepo, "2.0.0.1", sums, sig},
		"unknown key":       {[]ed25519.PublicKey{next}, sigRepo, "2.0.0.1", sums, sig},
		"borrowed key ID":   {pubs, sigRepo, "2.0.0.1", sums, []byte(forged)},
		"broken public key": {[]ed25519.PublicKey{pub[:5]}, sigRepo, "2.0.0.1", sums, sig},
		"changed byte":      {pubs, sigRepo, "2.0.0.1", changed, sig},
		"trimmed sums":      {pubs, sigRepo, "2.0.0.1", bytes.TrimSpace(sums), sig},
		"another version":   {pubs, sigRepo, "2.0.0.2", sums, sig},
		"another repo":      {pubs, "example/other", "2.0.0.1", sums, sig},
		"shifted fields":    {pubs, sigRepo, "2.0.0.1\n", append([]byte("\n"), sums...), sig},
		"leading space":     {pubs, sigRepo, " 2.0.0.1", sums, sig},
		"trailing space":    {pubs, sigRepo, "2.0.0.1 ", sums, sig},
		"control character": {pubs, sigRepo, "2.0.0.1\x00", sums, sig},
		"space in repo":     {pubs, " " + sigRepo, "2.0.0.1", sums, sig},
		"empty":             {pubs, sigRepo, "2.0.0.1", sums, nil},
		"two lines":         {pubs, sigRepo, "2.0.0.1", sums, append(bytes.Clone(sig), sig...)},
		"another scheme":    {pubs, sigRepo, "2.0.0.1", sums, bytes.Replace(sig, []byte("-v1"), []byte("-v2"), 1)},
		"cut signature":     {pubs, sigRepo, "2.0.0.1", sums, sig[:len(sig)-6]},
		"too long":          {pubs, sigRepo, "2.0.0.1", sums, append(bytes.Clone(sig), bytes.Repeat([]byte("\n"), maxSignatureBytes)...)},
	} {
		if id, err := VerifyReleaseSums(c.pubs, c.repo, c.version, c.sums, c.sig); !errors.Is(err, ErrSignatureInvalid) || id != "" {
			t.Errorf("%s: %q, %v", name, id, err)
		}
	}

	for _, bad := range [][2]string{{"", "2.0.0.1"}, {sigRepo, ""}, {sigRepo + "\n2.0.0.1", "2.0.0.1"},
		{sigRepo, " 2.3.0.4"}, {sigRepo, "2.3.0.4 "}, {sigRepo, "2.3.0.4\x00"}, {sigRepo + " ", "2.3.0.4"}} {
		if _, err := SignReleaseSums(priv, bad[0], bad[1], sums); err == nil {
			t.Errorf("signed for %q", bad)
		}
	}
	if _, err := SignReleaseSums(priv[:10], sigRepo, "2.0.0.1", sums); err == nil {
		t.Error("signed with a broken key")
	}
}

// signedServer serves one release; the fields may be changed between requests.
type signedServer struct {
	*httptest.Server
	zip, sums, sig []byte
	sigLength      int // Content-Length of the signature, if not the real one
	zipHits        atomic.Int32
}

func newSignedServer(t *testing.T) *signedServer {
	t.Helper()
	raw, sum := buildTestZip(t, map[string][]byte{"wdtt.exe": []byte("MZ-gui"), "cli/wdtt.exe": []byte("MZ-cli"), ServiceExe: []byte("MZ-svc")})
	s := &signedServer{zip: raw, sums: []byte(sum + "  " + UpdateAssetName() + "\r\n")}
	s.Server = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/repos/" + sigRepo + "/releases/latest":
			assets := []map[string]string{
				{"name": UpdateAssetName(), "browser_download_url": s.URL + "/zip"},
				{"name": "SHA256SUMS.txt", "browser_download_url": s.URL + "/sums"},
			}
			if s.sig != nil {
				assets = append(assets, map[string]string{"name": "SHA256SUMS.txt.sig", "browser_download_url": s.URL + "/sig"})
			}
			_ = json.NewEncoder(w).Encode(map[string]any{"tag_name": "v2.0.0.1", "assets": assets})
		case "/zip":
			s.zipHits.Add(1)
			_, _ = w.Write(s.zip)
		case "/sums":
			_, _ = w.Write(s.sums)
		case "/sig":
			if s.sigLength > 0 {
				w.Header().Set("Content-Length", strconv.Itoa(s.sigLength))
			}
			_, _ = w.Write(s.sig)
		default:
			http.NotFound(w, r)
		}
	}))
	t.Cleanup(s.Close)
	return s
}

func (s *signedServer) config(t *testing.T, pubs ...ed25519.PublicKey) Config {
	if pubs == nil {
		pubs = []ed25519.PublicKey{}
	}
	return Config{Repo: sigRepo, APIBase: s.URL, StageRoot: t.TempDir(), ReleasePubKeys: pubs}
}

// stage runs the whole path from the release API to pending.json.
func (s *signedServer) stage(t *testing.T, cfg Config) (*PendingUpdate, error) {
	t.Helper()
	info, err := CheckRelease(context.Background(), cfg, "1.0.0.0", false)
	if err != nil {
		t.Fatal(err)
	}
	if (info.SignatureURL != "") != (s.sig != nil) {
		t.Fatalf("SignatureURL = %q", info.SignatureURL)
	}
	return StageRelease(context.Background(), cfg, info, nil)
}

func TestStageReleaseRefusesBadSignatureBeforeDownload(t *testing.T) {
	pub, priv := newKey(t)
	_, stranger := newKey(t)
	for name, spoil := range map[string]func(s *signedServer){
		"unknown key":     func(s *signedServer) { s.sig = mustSign(t, stranger, sigRepo, "2.0.0.1", s.sums) },
		"garbage":         func(s *signedServer) { s.sig = []byte("<html>") },
		"oversized":       func(s *signedServer) { s.sig = append(s.sig, bytes.Repeat([]byte("\n"), maxSignatureBytes)...) },
		"cut off":         func(s *signedServer) { s.sigLength = len(s.sig) + 1 },
		"changed sums":    func(s *signedServer) { s.sums = append(s.sums, '\n') },
		"another version": func(s *signedServer) { s.sig = mustSign(t, priv, sigRepo, "2.0.0.0", s.sums) },
		"another repo":    func(s *signedServer) { s.sig = mustSign(t, priv, "example/other", "2.0.0.1", s.sums) },
	} {
		t.Run(name, func(t *testing.T) {
			s := newSignedServer(t)
			s.sig = mustSign(t, priv, sigRepo, "2.0.0.1", s.sums)
			spoil(s)
			cfg := s.config(t, pub)
			if _, err := s.stage(t, cfg); !errors.Is(err, ErrSignatureInvalid) {
				t.Fatalf("StageRelease = %v", err)
			}
			if s.zipHits.Load() != 0 {
				t.Fatal("archive downloaded despite the bad signature")
			}
			if _, err := LoadPending(cfg); !errors.Is(err, os.ErrNotExist) {
				t.Fatalf("pending.json: %v", err)
			}
		})
	}

	t.Run("signed sums, another archive", func(t *testing.T) {
		s := newSignedServer(t)
		s.sig = mustSign(t, priv, sigRepo, "2.0.0.1", s.sums)
		s.zip, _ = buildTestZip(t, map[string][]byte{"wdtt.exe": []byte("MZ-evil"), ServiceExe: []byte("MZ-evil")})
		if _, err := s.stage(t, s.config(t, pub)); !errors.Is(err, ErrChecksum) {
			t.Fatalf("StageRelease = %v", err)
		}
	})
	t.Run("unsafe signature URL", func(t *testing.T) {
		s := newSignedServer(t)
		_, err := StageRelease(context.Background(), s.config(t, pub), ReleaseInfo{Version: "2.0.0.1", AssetName: UpdateAssetName(),
			AssetURL: s.URL + "/zip", ChecksumsURL: s.URL + "/sums", SignatureURL: "http://192.0.2.1/sig"}, nil)
		if err == nil || !strings.Contains(err.Error(), "signature URL") {
			t.Fatalf("StageRelease = %v", err)
		}
	})
	t.Run("signature not downloadable", func(t *testing.T) {
		s := newSignedServer(t)
		_, err := StageRelease(context.Background(), s.config(t, pub), ReleaseInfo{Version: "2.0.0.1", AssetName: UpdateAssetName(),
			AssetURL: s.URL + "/zip", ChecksumsURL: s.URL + "/sums", SignatureURL: s.URL + "/missing"}, nil)
		if err == nil || s.zipHits.Load() != 0 {
			t.Fatalf("StageRelease = %v, archive downloads: %d", err, s.zipHits.Load())
		}
	})
}

func TestStagedReleaseReuse(t *testing.T) {
	pub, priv := newKey(t)
	next, nextPriv := newKey(t)
	s := newSignedServer(t)
	cfg := s.config(t, pub)
	stage := func(wantHits int32, signedBy string) *PendingUpdate {
		t.Helper()
		p, err := s.stage(t, cfg)
		if err != nil {
			t.Fatal(err)
		}
		if n := s.zipHits.Load(); n != wantHits || p.ReleaseSignedBy != signedBy || (p.ReleaseSig != "") != (signedBy != "") {
			t.Fatalf("downloads %d (want %d), signed by %q (want %q)", n, wantHits, p.ReleaseSignedBy, signedBy)
		}
		return p
	}
	stage(1, "")
	stage(1, "") // still no signature: reused

	s.sig = mustSign(t, priv, sigRepo, "2.0.0.1", s.sums)
	p := stage(2, KeyID(pub)) // the signature has appeared
	if !bytes.Equal(p.ReleaseSums, s.sums) {
		t.Fatalf("stored sums: %q", p.ReleaseSums)
	}
	stage(2, KeyID(pub))
	cfg.SkipCache = true
	stage(3, KeyID(pub)) // the good copy is ignored
	cfg.SkipCache = false
	if p, err := LoadPending(cfg); err != nil || VerifyPendingRelease(cfg, p) != nil {
		t.Fatalf("signature does not survive pending.json: %v", err)
	}

	// The key was replaced: the old signature is no longer accepted.
	s.sig = mustSign(t, nextPriv, sigRepo, "2.0.0.1", s.sums)
	cfg.ReleasePubKeys = []ed25519.PublicKey{next}
	stage(4, KeyID(next))

	// A flag in pending.json proves nothing.
	p, err := LoadPending(cfg)
	if err != nil {
		t.Fatal(err)
	}
	p.ReleaseSums = append(p.ReleaseSums, '\n')
	b, err := json.Marshal(p)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(pendingPath(cfg), b, 0o600); err != nil {
		t.Fatal(err)
	}
	stage(5, KeyID(next))
}
