// Command release-sign makes and checks the offline Ed25519 signature of a
// release (SHA256SUMS.txt.sig). It runs on the maintainer's machine, never in CI.
package main

import (
	"crypto/ed25519"
	"encoding/hex"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"regexp"
	"strings"

	"wdtt-desktop/updater"
)

const usage = `usage:
  release-sign keygen -out <priv.key> [-force]
  release-sign sign   -key <priv.key> -repo <owner/repo> -version <A.B.C.N> -in <SHA256SUMS.txt> -out <SHA256SUMS.txt.sig>
  release-sign verify [-pub <hex64>] -repo <owner/repo> -version <A.B.C.N> -in <SHA256SUMS.txt> -sig <SHA256SUMS.txt.sig>

verify without -pub uses the keys pinned in updater/release_sig.go.`

var (
	versionRe = regexp.MustCompile(`^\d+\.\d+\.\d+\.\d+$`)
	repoRe    = regexp.MustCompile(`^[\w.-]+/[\w.-]+$`)
)

func main() {
	if err := run(os.Args[1:], os.Stdout); err != nil {
		fmt.Fprintln(os.Stderr, "release-sign:", err)
		os.Exit(1)
	}
}

func run(args []string, out io.Writer) error {
	if len(args) == 0 {
		return errors.New(usage)
	}
	fs := flag.NewFlagSet(args[0], flag.ContinueOnError)
	fs.SetOutput(io.Discard)
	opt := map[string]*string{}
	need := func(names ...string) {
		for _, n := range names {
			opt[n] = fs.String(n, "", "")
		}
	}
	force, pub := new(bool), new(string)
	switch args[0] {
	case "keygen":
		need("out")
		fs.BoolVar(force, "force", false, "")
	case "sign":
		need("key", "repo", "version", "in", "out")
	case "verify":
		need("repo", "version", "in", "sig")
		fs.StringVar(pub, "pub", "", "")
	default:
		return fmt.Errorf("unknown command %q\n%s", args[0], usage)
	}
	if err := fs.Parse(args[1:]); err != nil {
		return fmt.Errorf("%w\n%s", err, usage)
	}
	if fs.NArg() > 0 {
		return fmt.Errorf("unexpected argument %q\n%s", fs.Arg(0), usage)
	}
	for name, v := range opt {
		if *v == "" {
			return fmt.Errorf("-%s is required\n%s", name, usage)
		}
	}
	if args[0] == "keygen" {
		return keygen(*opt["out"], *force, out)
	}

	repo, version := *opt["repo"], *opt["version"]
	if !repoRe.MatchString(repo) {
		return fmt.Errorf("-repo must be owner/repo, got %q", repo)
	}
	if !versionRe.MatchString(version) {
		return fmt.Errorf("-version must be A.B.C.N, got %q", version)
	}
	sums, err := os.ReadFile(*opt["in"])
	if err != nil {
		return err
	}
	if args[0] == "sign" {
		return sign(*opt["key"], repo, version, sums, *opt["out"], out)
	}
	return verify(*pub, repo, version, sums, *opt["sig"], out)
}

func printKey(out io.Writer, pub ed25519.PublicKey) {
	fmt.Fprintf(out, "KEY_ID=%s\nPUBLIC_KEY_HEX=%x\n", updater.KeyID(pub), []byte(pub))
}

// keygen writes the 32-byte seed as hex. An existing key is not replaced
// without -force: releases signed by a lost key can no longer be continued.
func keygen(path string, force bool, out io.Writer) error {
	pub, priv, err := ed25519.GenerateKey(nil)
	if err != nil {
		return err
	}
	if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
		return err
	}
	mode := os.O_CREATE | os.O_WRONLY | os.O_EXCL
	if force {
		mode = os.O_CREATE | os.O_WRONLY | os.O_TRUNC
	}
	f, err := os.OpenFile(path, mode, 0o600)
	if errors.Is(err, os.ErrExist) {
		return fmt.Errorf("%s already exists; use -force to replace the key", path)
	}
	if err != nil {
		return err
	}
	_, err = fmt.Fprintf(f, "%x\n", priv.Seed())
	if err := errors.Join(err, f.Sync(), f.Close()); err != nil {
		return err
	}
	printKey(out, pub)
	return nil
}

func sign(keyPath, repo, version string, sums []byte, sigPath string, out io.Writer) error {
	b, err := os.ReadFile(keyPath)
	if err != nil {
		return err
	}
	seed, err := hex.DecodeString(strings.TrimSpace(string(b)))
	if err != nil || len(seed) != ed25519.SeedSize {
		return fmt.Errorf("%s is not a release key", keyPath) // never print its content
	}
	priv := ed25519.NewKeyFromSeed(seed)
	sig, err := updater.SignReleaseSums(priv, repo, version, sums)
	if err != nil {
		return err
	}
	if err := os.WriteFile(sigPath, sig, 0o644); err != nil {
		return err
	}
	printKey(out, priv.Public().(ed25519.PublicKey))
	return nil
}

func verify(pubHex, repo, version string, sums []byte, sigPath string, out io.Writer) error {
	list := updater.ReleasePubKeysHex
	if pubHex != "" {
		list = []string{pubHex}
	}
	pubs, err := updater.ParseReleasePubKeys(list)
	if err != nil {
		return err
	}
	if len(pubs) == 0 {
		return errors.New("no release keys are pinned in updater/release_sig.go; use -pub")
	}
	sig, err := os.ReadFile(sigPath)
	if err != nil {
		return err
	}
	keyID, err := updater.VerifyReleaseSums(pubs, repo, version, sums, sig)
	if err != nil {
		return err
	}
	fmt.Fprintf(out, "OK: %s %s signed by key %s\n", repo, version, keyID)
	return nil
}
