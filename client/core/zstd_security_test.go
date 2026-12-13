package core

import (
	"bytes"
	"io"
	"os"
	"path/filepath"
	"runtime/debug"
	"slices"
	"strconv"
	"strings"
	"testing"

	"github.com/klauspost/compress/zstd"
)

// TestZstdPatchedAgainstGHSAFpmhFrq87rj8 verifies that the linked
// github.com/klauspost/compress dependency is >= v1.20.2 and rejects the
// malformed two-block FSE tableLog=15 frame (GHSA-fpmh-frq8-7rj8 /
// CVE-2026-116591) with an error instead of panicking in DecodeAll or streaming
// Reader mode.
func TestZstdPatchedAgainstGHSAFpmhFrq87rj8(t *testing.T) {
	if bi, ok := debug.ReadBuildInfo(); ok && len(bi.Deps) > 0 {
		found := ""
		for _, dep := range bi.Deps {
			if dep.Path == "github.com/klauspost/compress" {
				found = dep.Version
				break
			}
		}
		if found == "" {
			t.Fatal("github.com/klauspost/compress not found in build info")
		}
		if !semverAtLeast(found, 1, 20, 2) {
			t.Fatalf("vulnerable github.com/klauspost/compress %s (need >= v1.20.2)", found)
		}
	} else {
		// Go < 1.27 omits bi.Deps in `go test` binaries; verify declared version in module go.mod.
		found := readGoModVersion(t, filepath.Join("..", "go.mod"), "github.com/klauspost/compress")
		if found == "" {
			t.Fatal("github.com/klauspost/compress not found in go.mod")
		}
		if !semverAtLeast(found, 1, 20, 2) {
			t.Fatalf("vulnerable github.com/klauspost/compress %s in go.mod (need >= v1.20.2)", found)
		}
	}

	oneFrame := slices.Concat(
		[]byte{0x28, 0xb5, 0x2f, 0xfd, 0x00, 0x38, 0x74, 0x06, 0x00, 0x42, 0xb8, 0x32, 0x0d, 0x1a, 0x00, 0x00, 0x00, 0x90, 0xaf, 0xfa, 0xff, 0x03, 0x00, 0x80, 0xff, 0x7f},
		bytes.Repeat([]byte{0xa5, 0x94, 0x52, 0x4a, 0x29}, 37),
		[]byte{0xa5, 0x94, 0x12, 0x00, 0xad, 0x56, 0x03, 0xee, 0xff, 0xdf, 0xb3, 0x1a, 0x1c, 0x1a, 0x00, 0xe0, 0xff, 0x1f, 0x0f, 0xb1, 0x9c, 0x5a, 0xcf, 0x4d, 0xe4, 0x1d, 0x7b, 0xab, 0x99, 0x5e, 0x01, 0x51, 0xa4, 0x73, 0xd8, 0xb1, 0xf3, 0x39, 0x4b, 0x67, 0xf6, 0xab, 0x1a, 0xab, 0x1a, 0xab, 0x1a},
		bytes.Repeat([]byte{0x8c, 0x31, 0xc6, 0x18, 0x63}, 1365),
		[]byte{0x8c, 0x31},
		bytes.Repeat([]byte{0x63, 0x8c, 0x31, 0xc6, 0x18}, 1365),
		[]byte{0x63, 0x2c},
		bytes.Repeat([]byte{0x31, 0xc6, 0x18, 0x63, 0x8c}, 1365),
		[]byte{0x31, 0x46},
		bytes.Repeat([]byte{0x31, 0xc6, 0x18, 0x63, 0x8c}, 1365),
		[]byte{0x31, 0x06, 0x00},
	)
	twoFrames := slices.Concat(oneFrame[:6], []byte{0x75, 0x06, 0x00}, oneFrame[9:215], oneFrame[:6], oneFrame[215:])

	dec, err := zstd.NewReader(nil)
	if err != nil {
		t.Fatalf("zstd.NewReader: %v", err)
	}
	defer dec.Close()

	for name, payload := range map[string][]byte{
		"oneFrame":  oneFrame,
		"twoFrames": twoFrames,
	} {
		t.Run(name, func(t *testing.T) {
			if _, err := dec.DecodeAll(payload, nil); err == nil {
				t.Fatal("DecodeAll: expected decode error, got nil")
			}
			if err := dec.Reset(bytes.NewReader(payload)); err != nil {
				t.Fatalf("Reset: %v", err)
			}
			if _, err := io.ReadAll(dec); err == nil {
				t.Fatal("streaming Reader: expected decode error, got nil")
			}
		})
	}

	// Sanity check: valid zstd round-trip still works.
	enc, err := zstd.NewWriter(nil)
	if err != nil {
		t.Fatalf("zstd.NewWriter: %v", err)
	}
	defer enc.Close()
	want := []byte("wdtt-zstd-roundtrip-check")
	compressed := enc.EncodeAll(want, nil)
	got, err := dec.DecodeAll(compressed, nil)
	if err != nil || !bytes.Equal(got, want) {
		t.Fatalf("valid round-trip failed: got=%q err=%v", got, err)
	}
}

func semverAtLeast(v string, minMaj, minMin, minPat int) bool {
	v = strings.TrimPrefix(v, "v")
	if i := strings.IndexAny(v, "-+"); i >= 0 {
		v = v[:i]
	}
	parts := strings.Split(v, ".")
	if len(parts) < 3 {
		return false
	}
	maj, err1 := strconv.Atoi(parts[0])
	min, err2 := strconv.Atoi(parts[1])
	pat, err3 := strconv.Atoi(parts[2])
	if err1 != nil || err2 != nil || err3 != nil {
		return false
	}
	if maj != minMaj {
		return maj > minMaj
	}
	if min != minMin {
		return min > minMin
	}
	return pat >= minPat
}

func readGoModVersion(t *testing.T, goModPath, modPath string) string {
	t.Helper()
	b, err := os.ReadFile(goModPath)
	if err != nil {
		t.Fatalf("read %s: %v", goModPath, err)
	}
	for _, line := range strings.Split(string(b), "\n") {
		fields := strings.Fields(line)
		if len(fields) >= 2 && fields[0] == modPath {
			return fields[1]
		}
	}
	return ""
}
