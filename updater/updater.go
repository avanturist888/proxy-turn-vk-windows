// Package updater implements verified background staging, atomic binary swap
// with rollback, and crash-loop protection for Windows WDTT releases.
package updater

import (
	"archive/zip"
	"context"
	"crypto/ed25519"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log"
	"net"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"runtime"
	"slices"
	"strconv"
	"strings"
	"time"

	"wdtt-desktop/control"
)

const (
	// DefaultRepo is the GitHub repository serving release binaries and checksums.
	DefaultRepo = "avanturist888/proxy-turn-vk-windows"
	// DefaultAPIBase is the GitHub REST API origin.
	DefaultAPIBase = "https://api.github.com"
	// WaitPIDFlag tells a newly launched binary to wait for the previous process PID to exit.
	WaitPIDFlag = "--wait-pid"

	maxMetadataBytes   = 2 << 20   // 2 MiB for GitHub API JSON
	maxChecksumsBytes  = 64 << 10  // 64 KiB for SHA256SUMS.txt
	maxArchiveBytes    = 150 << 20 // 150 MiB for release zip
	maxSingleFileBytes = 150 << 20 // 150 MiB per extracted file
	maxGuardAttempts   = 2
)

var (
	ErrNoAsset       = errors.New("release does not contain a matching archive or SHA256SUMS.txt")
	ErrChecksum      = errors.New("SHA-256 verification failed")
	ErrCrashLoop     = errors.New("update skipped after repeated failed attempts")
	ErrVersionFailed = errors.New("update version previously failed to start")

	errTooLarge = errors.New("response is too large")
)

// Config configures repository, staging root, and HTTP clients.
// Zero values use safe production defaults.
type Config struct {
	Repo           string
	APIBase        string
	StageRoot      string
	MetaClient     *http.Client
	DownloadClient *http.Client
	UserAgent      string
	// ReleasePubKeys verify SHA256SUMS.txt.sig; nil means ReleasePubKeysHex,
	// an empty slice turns signature checks off.
	ReleasePubKeys []ed25519.PublicKey
	// SkipCache makes StageRelease always download, verify and unpack the
	// release again, whatever pending.json says.
	SkipCache bool
}

func (c Config) repo() string {
	if c.Repo != "" {
		return c.Repo
	}
	return DefaultRepo
}

func (c Config) apiBase() string {
	if c.APIBase != "" {
		return strings.TrimRight(c.APIBase, "/")
	}
	return DefaultAPIBase
}

func (c Config) stageRoot() string {
	if c.StageRoot != "" {
		return c.StageRoot
	}
	return DefaultStageRoot()
}

func (c Config) userAgent() string {
	if c.UserAgent != "" {
		return c.UserAgent
	}
	return "WDTT-Updater"
}

func (c Config) metaClient() *http.Client {
	if c.MetaClient != nil {
		return c.MetaClient
	}
	return &http.Client{
		Timeout:       15 * time.Second,
		CheckRedirect: checkSafeRedirect,
	}
}

func (c Config) downloadClient() *http.Client {
	if c.DownloadClient != nil {
		return c.DownloadClient
	}
	return &http.Client{
		Timeout:       5 * time.Minute,
		CheckRedirect: checkSafeRedirect,
	}
}

// DefaultStageRoot returns %LOCALAPPDATA%\wdtt\update (falling back to configDir).
func DefaultStageRoot() string {
	if base, err := os.UserCacheDir(); err == nil && base != "" {
		return filepath.Join(base, "wdtt", "update")
	}
	return filepath.Join(control.ConfigDir(), "update")
}

// ReleaseInfo describes a release discovered from GitHub Releases.
type ReleaseInfo struct {
	Available    bool   `json:"available"`
	Version      string `json:"version"`
	URL          string `json:"url"`
	Body         string `json:"body"`
	AssetName    string `json:"assetName,omitempty"`
	AssetURL     string `json:"assetUrl,omitempty"`
	ChecksumsURL string `json:"checksumsUrl,omitempty"`
	SignatureURL string `json:"signatureUrl,omitempty"`
	Prerelease   bool   `json:"prerelease,omitempty"`
}

// PendingUpdate is persisted in pending.json after full archive verification and extraction.
type PendingUpdate struct {
	Version      string            `json:"version"`
	StageDir     string            `json:"stageDir"`
	Files        map[string]string `json:"files"` // slash-separated relpath -> lowercase sha256
	ReleaseURL   string            `json:"releaseUrl,omitempty"`
	ReleaseNotes string            `json:"releaseNotes,omitempty"`
	Prerelease   bool              `json:"prerelease,omitempty"`
	StagedAt     string            `json:"stagedAt"`

	// Evidence of the release signature, set only if it was verified; see
	// VerifyPendingRelease. ReleaseSignedBy is informational.
	Repo            string `json:"repo,omitempty"`
	ArchiveSHA256   string `json:"archiveSha256,omitempty"`
	ReleaseSums     []byte `json:"releaseSums,omitempty"` // exact bytes, base64 in JSON
	ReleaseSig      string `json:"releaseSig,omitempty"`
	ReleaseSignedBy string `json:"releaseSignedBy,omitempty"`
}

// GuardState tracks in-flight update attempts to prevent crash loops.
type GuardState struct {
	ApplyingVersion string            `json:"applyingVersion,omitempty"`
	Attempts        int               `json:"attempts,omitempty"`
	FailedVersions  map[string]string `json:"failedVersions,omitempty"`
}

// SwapBackup records swapped files so a failed relaunch can be rolled back cleanly.
type SwapBackup struct {
	entries []swapEntry
}

type swapEntry struct {
	dst  string
	prev string
}

// UpdateAssetName returns the expected zip archive filename for this architecture.
func UpdateAssetName() string {
	if runtime.GOARCH == "arm64" {
		return "wdtt-windows-arm64.zip"
	}
	return "wdtt-windows-amd64.zip"
}

// IsNewerVersion reports whether latest is semantically newer than current.
func IsNewerVersion(current, latest string) bool {
	cur := ParseVersion(current)
	lat := ParseVersion(latest)
	for i := 0; i < len(cur); i++ {
		if lat[i] > cur[i] {
			return true
		}
		if lat[i] < cur[i] {
			return false
		}
	}
	return false
}

// ParseVersion parses up to 4 numeric components:
//   - 2.1.6 (upstream) -> [2, 1, 6, 0]
//   - 2.1.6.1 (fork release) -> [2, 1, 6, 1]
//   - 2.1.6.0-dev -> [2, 1, 6, 0]
//   - 2.2.0-fork.captive.20 -> [2, 2, 0, 20]
func ParseVersion(v string) [4]int {
	v = strings.TrimPrefix(strings.TrimSpace(v), "v")
	v = strings.TrimPrefix(v, "V")
	parts := strings.SplitN(v, "-", 2)
	nums := strings.Split(parts[0], ".")
	var out [4]int
	for i := 0; i < len(nums) && i < len(out); i++ {
		n, err := strconv.Atoi(nums[i])
		if err != nil {
			log.Printf("[Update] failed to parse version component %q: %v", nums[i], err)
			continue
		}
		out[i] = n
	}
	// Support 3-part versions with numeric build suffix such as "2.2.0-fork.captive.20".
	if len(nums) < 4 && len(parts) == 2 {
		tailParts := strings.Split(parts[1], ".")
		if last := tailParts[len(tailParts)-1]; last != "" {
			if n, err := strconv.Atoi(last); err == nil && n > 0 {
				out[3] = n
			}
		}
	}
	return out
}

func validateDownloadURL(raw string) error {
	u, err := url.Parse(strings.TrimSpace(raw))
	if err != nil {
		return fmt.Errorf("invalid URL: %w", err)
	}
	if u.User != nil {
		return errors.New("URL must not contain credentials")
	}
	switch strings.ToLower(u.Scheme) {
	case "https":
		if u.Host == "" {
			return errors.New("missing host in URL")
		}
		return nil
	case "http":
		host := u.Hostname()
		if host == "localhost" {
			return nil
		}
		if ip := net.ParseIP(host); ip != nil && ip.IsLoopback() {
			return nil
		}
		return fmt.Errorf("refusing non-HTTPS URL: %s", u.Scheme)
	default:
		return fmt.Errorf("unsupported URL scheme: %s", u.Scheme)
	}
}

func checkSafeRedirect(req *http.Request, via []*http.Request) error {
	if len(via) >= 10 {
		return errors.New("stopped after 10 redirects")
	}
	return validateDownloadURL(req.URL.String())
}

type githubRelease struct {
	TagName    string `json:"tag_name"`
	HTMLURL    string `json:"html_url"`
	Body       string `json:"body"`
	Draft      bool   `json:"draft"`
	Prerelease bool   `json:"prerelease"`
	Assets     []struct {
		Name string `json:"name"`
		URL  string `json:"browser_download_url"`
	} `json:"assets"`
}

// CheckRelease queries GitHub Releases and returns a ReleaseInfo if a newer version exists.
func CheckRelease(ctx context.Context, cfg Config, currentVersion string, includePrerelease bool) (ReleaseInfo, error) {
	assetName := UpdateAssetName()
	if !includePrerelease {
		endpoint := cfg.apiBase() + "/repos/" + cfg.repo() + "/releases/latest"
		data, err := fetchJSON(ctx, cfg, endpoint)
		if err != nil {
			return ReleaseInfo{}, err
		}
		var rel githubRelease
		if err := json.Unmarshal(data, &rel); err != nil {
			return ReleaseInfo{}, fmt.Errorf("decode latest release: %w", err)
		}
		if rel.Draft || rel.Prerelease || strings.TrimSpace(rel.TagName) == "" {
			return ReleaseInfo{}, nil
		}
		return buildReleaseInfo(cfg.repo(), currentVersion, assetName, rel), nil
	}

	endpoint := cfg.apiBase() + "/repos/" + cfg.repo() + "/releases?per_page=15"
	data, err := fetchJSON(ctx, cfg, endpoint)
	if err != nil {
		return ReleaseInfo{}, err
	}
	var releases []githubRelease
	if err := json.Unmarshal(data, &releases); err != nil {
		return ReleaseInfo{}, fmt.Errorf("decode releases list: %w", err)
	}

	var best ReleaseInfo
	for _, rel := range releases {
		if rel.Draft || strings.TrimSpace(rel.TagName) == "" {
			continue
		}
		info := buildReleaseInfo(cfg.repo(), currentVersion, assetName, rel)
		if !info.Available {
			continue
		}
		if info.AssetURL == "" || info.ChecksumsURL == "" {
			continue
		}
		if !best.Available || IsNewerVersion(best.Version, info.Version) {
			best = info
		}
	}
	return best, nil
}

func fetchJSON(ctx context.Context, cfg Config, endpoint string) ([]byte, error) {
	if err := validateDownloadURL(endpoint); err != nil {
		return nil, err
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, endpoint, nil)
	if err != nil {
		return nil, err
	}
	req.Header.Set("Accept", "application/vnd.github+json")
	req.Header.Set("User-Agent", cfg.userAgent())
	resp, err := cfg.metaClient().Do(req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		return nil, fmt.Errorf("release API HTTP %d", resp.StatusCode)
	}
	return io.ReadAll(io.LimitReader(resp.Body, maxMetadataBytes))
}

func buildReleaseInfo(repo, currentVersion, assetName string, rel githubRelease) ReleaseInfo {
	ver := strings.TrimPrefix(strings.TrimPrefix(strings.TrimSpace(rel.TagName), "v"), "V")
	if ver == "" || !IsNewerVersion(currentVersion, ver) {
		return ReleaseInfo{}
	}
	var assetURL, checksumsURL, signatureURL string
	for _, a := range rel.Assets {
		switch {
		case strings.EqualFold(a.Name, assetName):
			assetURL = strings.TrimSpace(a.URL)
		case strings.EqualFold(a.Name, "SHA256SUMS.txt"):
			checksumsURL = strings.TrimSpace(a.URL)
		case strings.EqualFold(a.Name, SignatureAssetName):
			signatureURL = strings.TrimSpace(a.URL)
		}
	}
	pageURL := strings.TrimSpace(rel.HTMLURL)
	if pageURL == "" {
		pageURL = "https://github.com/" + repo + "/releases/tag/v" + ver
	}
	return ReleaseInfo{
		Available:    true,
		Version:      ver,
		URL:          pageURL,
		Body:         rel.Body,
		AssetName:    assetName,
		AssetURL:     assetURL,
		ChecksumsURL: checksumsURL,
		SignatureURL: signatureURL,
		Prerelease:   rel.Prerelease,
	}
}

// ParseSHA256Sums extracts the expected lowercase 64-hex SHA-256 digest for assetName.
func ParseSHA256Sums(content, assetName string) (string, error) {
	target := strings.ToLower(strings.TrimSpace(assetName))
	if target == "" {
		return "", errors.New("empty asset name")
	}
	for _, rawLine := range strings.Split(content, "\n") {
		line := strings.TrimSpace(rawLine)
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		fields := strings.Fields(line)
		if len(fields) < 2 {
			continue
		}
		hash := strings.ToLower(fields[0])
		name := strings.TrimPrefix(fields[1], "*")
		name = strings.TrimPrefix(name, "./")
		name = strings.TrimPrefix(name, `.\\`)
		if strings.ToLower(filepath.Base(strings.ReplaceAll(name, `\`, "/"))) != target {
			continue
		}
		if !isHexSHA256(hash) {
			return "", fmt.Errorf("%w: malformed hash for %s", ErrChecksum, assetName)
		}
		return hash, nil
	}
	return "", fmt.Errorf("%w: entry for %s not found in SHA256SUMS.txt", ErrChecksum, assetName)
}

func isHexSHA256(s string) bool {
	if len(s) != 64 {
		return false
	}
	_, err := hex.DecodeString(s)
	return err == nil
}

func sanitizeVersionDir(ver string) (string, error) {
	v := strings.TrimSpace(ver)
	if v == "" || strings.Contains(v, "..") || strings.ContainsAny(v, `/\:`) {
		return "", fmt.Errorf("invalid version string %q", ver)
	}
	for _, r := range v {
		if !((r >= '0' && r <= '9') || (r >= 'a' && r <= 'z') || (r >= 'A' && r <= 'Z') || r == '.' || r == '-' || r == '_') {
			return "", fmt.Errorf("unsafe character in version %q", ver)
		}
	}
	return v, nil
}

func pendingPath(cfg Config) string { return filepath.Join(cfg.stageRoot(), "pending.json") }
func statePath(cfg Config) string   { return filepath.Join(cfg.stageRoot(), "state.json") }
func stageBase(cfg Config) string   { return filepath.Join(cfg.stageRoot(), "stage") }

// LoadGuardState reads the crash-loop guard state from disk.
func LoadGuardState(cfg Config) GuardState {
	var st GuardState
	b, err := os.ReadFile(statePath(cfg))
	if err != nil {
		return st
	}
	_ = json.Unmarshal(b, &st)
	return st
}

// SaveGuardState persists the crash-loop guard state atomically.
func SaveGuardState(cfg Config, st GuardState) error {
	if err := os.MkdirAll(cfg.stageRoot(), 0755); err != nil {
		return err
	}
	b, err := json.MarshalIndent(st, "", "  ")
	if err != nil {
		return err
	}
	return control.WriteFileAtomic(statePath(cfg), b)
}

// IsVersionBlocked reports whether a version previously failed to start cleanly.
func IsVersionBlocked(cfg Config, version string) bool {
	st := LoadGuardState(cfg)
	if st.FailedVersions != nil && st.FailedVersions[version] != "" {
		return true
	}
	return st.ApplyingVersion == version && st.Attempts >= maxGuardAttempts
}

// ClearVersionBlock removes a crash-loop block for version (e.g. on explicit user retry).
func ClearVersionBlock(cfg Config, version string) {
	st := LoadGuardState(cfg)
	changed := false
	if st.FailedVersions != nil && st.FailedVersions[version] != "" {
		delete(st.FailedVersions, version)
		changed = true
	}
	if st.ApplyingVersion == version {
		st.ApplyingVersion = ""
		st.Attempts = 0
		changed = true
	}
	if changed {
		_ = SaveGuardState(cfg, st)
	}
}

// ClearApplyingState clears an in-flight ApplyingVersion without modifying FailedVersions.
func ClearApplyingState(cfg Config) {
	st := LoadGuardState(cfg)
	if st.ApplyingVersion == "" && st.Attempts == 0 {
		return
	}
	st.ApplyingVersion = ""
	st.Attempts = 0
	_ = SaveGuardState(cfg, st)
}

// LoadPending loads pending.json if present.
func LoadPending(cfg Config) (*PendingUpdate, error) {
	b, err := os.ReadFile(pendingPath(cfg))
	if err != nil {
		return nil, err
	}
	var p PendingUpdate
	if err := json.Unmarshal(b, &p); err != nil {
		return nil, err
	}
	return &p, nil
}

// VerifyPending validates that all staged files exist inside the stage root and match expected SHA-256.
func VerifyPending(cfg Config, p *PendingUpdate) error {
	if p == nil {
		return errors.New("nil pending update")
	}
	if _, err := sanitizeVersionDir(p.Version); err != nil {
		return err
	}
	if p.Files["wdtt.exe"] == "" {
		return errors.New("pending update missing wdtt.exe")
	}
	rootClean := filepath.Clean(stageBase(cfg))
	stageClean := filepath.Clean(p.StageDir)
	relToRoot, err := filepath.Rel(rootClean, stageClean)
	if err != nil || relToRoot == "." || relToRoot == ".." || strings.HasPrefix(relToRoot, ".."+string(filepath.Separator)) || filepath.IsAbs(relToRoot) {
		return fmt.Errorf("pending stageDir outside stage root: %s", p.StageDir)
	}

	for rel, expectedHash := range p.Files {
		if !isAllowlistedRelPath(rel) {
			return fmt.Errorf("unexpected file in pending update: %s", rel)
		}
		if !isHexSHA256(expectedHash) {
			return fmt.Errorf("invalid hash for %s", rel)
		}
		full := filepath.Join(stageClean, filepath.FromSlash(rel))
		actual, err := hashFileSHA256(full)
		if err != nil {
			return fmt.Errorf("staged file %s: %w", rel, err)
		}
		if subtle.ConstantTimeCompare([]byte(actual), []byte(strings.ToLower(expectedHash))) != 1 {
			return fmt.Errorf("%w: staged %s mismatch", ErrChecksum, rel)
		}
		if strings.HasSuffix(strings.ToLower(rel), ".exe") {
			if err := verifyPEHeader(full); err != nil {
				return fmt.Errorf("staged %s invalid PE: %w", rel, err)
			}
		}
	}
	return nil
}

// StageRelease downloads, verifies SHA-256 fail-closed, extracts allowlisted files,
// and atomically writes pending.json. Already-verified staged versions are reused
// unless cfg.SkipCache is set.
// If the release has SHA256SUMS.txt.sig and there are keys to check it with, a bad
// signature stops the update before the archive is downloaded.
func StageRelease(ctx context.Context, cfg Config, info ReleaseInfo, onProgress func(int)) (*PendingUpdate, error) {
	safeVer, err := sanitizeVersionDir(info.Version)
	if err != nil {
		return nil, err
	}
	if info.AssetURL == "" || info.ChecksumsURL == "" || info.AssetName == "" {
		return nil, ErrNoAsset
	}
	if err := validateDownloadURL(info.AssetURL); err != nil {
		return nil, fmt.Errorf("asset URL: %w", err)
	}
	if err := validateDownloadURL(info.ChecksumsURL); err != nil {
		return nil, fmt.Errorf("checksums URL: %w", err)
	}
	if info.SignatureURL != "" {
		if err := validateDownloadURL(info.SignatureURL); err != nil {
			return nil, fmt.Errorf("signature URL: %w", err)
		}
	}

	// Reuse already-staged and verified files for this version.
	if !cfg.SkipCache {
		if existing, err := LoadPending(cfg); err == nil && existing.Version == info.Version {
			if existing.reusable(cfg, info) && VerifyPending(cfg, existing) == nil {
				if onProgress != nil {
					onProgress(100)
				}
				return existing, nil
			}
		}
	}

	if onProgress != nil {
		onProgress(0)
	}

	// 1. Download and parse SHA256SUMS.txt first (fail-closed).
	sumsBytes, err := downloadSmallBytes(ctx, cfg, info.ChecksumsURL, maxChecksumsBytes)
	if err != nil {
		return nil, fmt.Errorf("download SHA256SUMS.txt: %w", err)
	}
	var sigBytes []byte
	var signedBy string
	if pubs := cfg.releasePubKeys(); info.SignatureURL != "" && len(pubs) > 0 {
		sigBytes, err = downloadSmallBytes(ctx, cfg, info.SignatureURL, maxSignatureBytes)
		if errors.Is(err, errTooLarge) || errors.Is(err, io.ErrUnexpectedEOF) {
			return nil, fmt.Errorf("%w: %s: %w", ErrSignatureInvalid, SignatureAssetName, err)
		}
		if err != nil {
			return nil, fmt.Errorf("download %s: %w", SignatureAssetName, err)
		}
		signedBy, err = VerifyReleaseSums(pubs, cfg.repo(), info.Version, sumsBytes, sigBytes)
		if err != nil {
			return nil, err
		}
		log.Printf("[Update] release %s is signed by key %s", info.Version, signedBy)
	}
	expectedZipHash, err := ParseSHA256Sums(string(sumsBytes), info.AssetName)
	if err != nil {
		return nil, err
	}

	// 2. Prepare temporary workspace under stageRoot.
	if err := os.MkdirAll(stageBase(cfg), 0755); err != nil {
		return nil, err
	}
	pruneStaleTempDirs(cfg, time.Hour)
	tmpDir, err := os.MkdirTemp(cfg.stageRoot(), "tmp-"+safeVer+"-*")
	if err != nil {
		return nil, err
	}
	defer os.RemoveAll(tmpDir)

	zipPath := filepath.Join(tmpDir, "archive.zip")
	actualZipHash, err := downloadAndHash(ctx, cfg, info.AssetURL, zipPath, maxArchiveBytes, onProgress)
	if err != nil {
		return nil, fmt.Errorf("download archive: %w", err)
	}
	if subtle.ConstantTimeCompare([]byte(actualZipHash), []byte(expectedZipHash)) != 1 {
		return nil, fmt.Errorf("%w: archive digest mismatch", ErrChecksum)
	}

	// 3. Extract allowlisted files into temp extract dir.
	extractDir := filepath.Join(tmpDir, "files")
	files, err := extractAllowlistedZip(zipPath, extractDir)
	if err != nil {
		return nil, err
	}

	// 4. Move extracted files into final versioned stage dir.
	finalDir := filepath.Join(stageBase(cfg), safeVer)
	_ = os.RemoveAll(finalDir)
	if err := os.Rename(extractDir, finalDir); err != nil {
		return nil, fmt.Errorf("commit stage dir: %w", err)
	}

	pending := &PendingUpdate{
		Version:      info.Version,
		StageDir:     finalDir,
		Files:        files,
		ReleaseURL:   info.URL,
		ReleaseNotes: info.Body,
		Prerelease:   info.Prerelease,
		StagedAt:     time.Now().UTC().Format(time.RFC3339),
	}
	if signedBy != "" {
		pending.Repo = cfg.repo()
		pending.ArchiveSHA256 = actualZipHash
		pending.ReleaseSums = sumsBytes
		pending.ReleaseSig = string(sigBytes)
		pending.ReleaseSignedBy = signedBy
	}
	if err := VerifyPending(cfg, pending); err != nil {
		_ = os.RemoveAll(finalDir)
		return nil, err
	}
	b, err := json.MarshalIndent(pending, "", "  ")
	if err != nil {
		return nil, err
	}
	if err := control.WriteFileAtomic(pendingPath(cfg), b); err != nil {
		return nil, err
	}

	// Best-effort cleanup of older stage directories.
	pruneStageDirs(cfg, safeVer)

	if onProgress != nil {
		onProgress(100)
	}
	return pending, nil
}

func pruneStageDirs(cfg Config, keepName string) {
	entries, err := os.ReadDir(stageBase(cfg))
	if err != nil {
		return
	}
	for _, e := range entries {
		if e.Name() == keepName {
			continue
		}
		_ = os.RemoveAll(filepath.Join(stageBase(cfg), e.Name()))
	}
}

func pruneStaleTempDirs(cfg Config, minAge time.Duration) {
	entries, err := os.ReadDir(cfg.stageRoot())
	if err != nil {
		return
	}
	cutoff := time.Now().Add(-minAge)
	for _, e := range entries {
		if !e.IsDir() || !strings.HasPrefix(e.Name(), "tmp-") {
			continue
		}
		if minAge > 0 {
			if fi, err := e.Info(); err == nil && fi.ModTime().After(cutoff) {
				continue
			}
		}
		_ = os.RemoveAll(filepath.Join(cfg.stageRoot(), e.Name()))
	}
}

func downloadSmallBytes(ctx context.Context, cfg Config, rawURL string, limit int64) ([]byte, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, rawURL, nil)
	if err != nil {
		return nil, err
	}
	req.Header.Set("User-Agent", cfg.userAgent())
	resp, err := cfg.metaClient().Do(req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		return nil, fmt.Errorf("HTTP %d", resp.StatusCode)
	}
	data, err := io.ReadAll(io.LimitReader(resp.Body, limit+1))
	if err != nil {
		return nil, err
	}
	if int64(len(data)) > limit {
		return nil, fmt.Errorf("%w: more than %d bytes", errTooLarge, limit)
	}
	return data, nil
}

func downloadAndHash(ctx context.Context, cfg Config, rawURL, dstPath string, limit int64, onProgress func(int)) (string, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, rawURL, nil)
	if err != nil {
		return "", err
	}
	req.Header.Set("User-Agent", cfg.userAgent())
	resp, err := cfg.downloadClient().Do(req)
	if err != nil {
		return "", err
	}
	defer resp.Body.Close()
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		return "", fmt.Errorf("HTTP %d", resp.StatusCode)
	}
	if resp.ContentLength > limit {
		return "", fmt.Errorf("archive size %d exceeds limit %d", resp.ContentLength, limit)
	}

	f, err := os.OpenFile(dstPath, os.O_CREATE|os.O_WRONLY|os.O_TRUNC, 0600)
	if err != nil {
		return "", err
	}
	defer func() {
		if f != nil {
			_ = f.Close()
		}
	}()

	h := sha256.New()
	buf := make([]byte, 32*1024)
	var written int64
	lastPct := -1
	lastEmit := time.Time{}

	for {
		if err := ctx.Err(); err != nil {
			return "", err
		}
		n, rerr := resp.Body.Read(buf)
		if n > 0 {
			written += int64(n)
			if written > limit {
				return "", fmt.Errorf("archive exceeds limit %d bytes", limit)
			}
			if _, werr := f.Write(buf[:n]); werr != nil {
				return "", werr
			}
			_, _ = h.Write(buf[:n])

			if onProgress != nil && resp.ContentLength > 0 {
				pct := int(written * 99 / resp.ContentLength)
				if pct > 99 {
					pct = 99
				}
				if pct != lastPct && time.Since(lastEmit) >= 120*time.Millisecond {
					lastPct = pct
					lastEmit = time.Now()
					onProgress(pct)
				}
			}
		}
		if rerr == io.EOF {
			break
		}
		if rerr != nil {
			return "", rerr
		}
	}
	if err := f.Close(); err != nil {
		f = nil
		return "", err
	}
	f = nil
	return hex.EncodeToString(h.Sum(nil)), nil
}

// companionFiles are installed next to wdtt.exe and are updated together with it
// wherever they are present, so an installation never mixes versions.
var companionFiles = []string{"cli/wdtt.exe", "install.ps1", ServiceExe, "install-svc.ps1"}

func isAllowlistedRelPath(rel string) bool {
	return rel == "wdtt.exe" || slices.Contains(companionFiles, rel)
}

func normalizeZipEntry(name string) (string, bool) {
	s := strings.ReplaceAll(name, `\`, "/")
	s = strings.TrimPrefix(s, "./")
	if strings.HasPrefix(s, "/") || strings.Contains(s, ":") {
		return "", false
	}
	for _, seg := range strings.Split(s, "/") {
		if seg == ".." {
			return "", false
		}
	}
	lower := strings.ToLower(s)
	if isAllowlistedRelPath(lower) {
		return lower, true
	}
	return "", false
}

func extractAllowlistedZip(zipPath, dstDir string) (map[string]string, error) {
	zr, err := zip.OpenReader(zipPath)
	if err != nil {
		return nil, fmt.Errorf("open archive: %w", err)
	}
	defer zr.Close()

	if err := os.MkdirAll(dstDir, 0755); err != nil {
		return nil, err
	}

	files := make(map[string]string)
	for _, f := range zr.File {
		if f.FileInfo().IsDir() {
			continue
		}
		if f.Mode()&os.ModeSymlink != 0 {
			return nil, fmt.Errorf("archive contains symlink %q", f.Name)
		}
		rel, ok := normalizeZipEntry(f.Name)
		if !ok {
			// Reject path traversal entries anywhere in archive.
			clean := strings.ReplaceAll(f.Name, `\`, "/")
			if strings.HasPrefix(clean, "/") || strings.Contains(clean, "..") {
				return nil, fmt.Errorf("archive contains unsafe path %q", f.Name)
			}
			continue
		}
		if _, dup := files[rel]; dup {
			return nil, fmt.Errorf("archive contains duplicate entry %q", rel)
		}
		dst := filepath.Join(dstDir, filepath.FromSlash(rel))
		if err := os.MkdirAll(filepath.Dir(dst), 0755); err != nil {
			return nil, err
		}
		hash, err := extractOneZipFile(f, dst, maxSingleFileBytes)
		if err != nil {
			return nil, fmt.Errorf("extract %s: %w", rel, err)
		}
		if strings.HasSuffix(rel, ".exe") {
			if err := verifyPEHeader(dst); err != nil {
				return nil, fmt.Errorf("%s is not a valid PE executable: %w", rel, err)
			}
		}
		files[rel] = hash
	}

	if files["wdtt.exe"] == "" {
		return nil, errors.New("archive does not contain wdtt.exe")
	}
	return files, nil
}

func extractOneZipFile(zf *zip.File, dst string, limit int64) (string, error) {
	rc, err := zf.Open()
	if err != nil {
		return "", err
	}
	defer rc.Close()

	out, err := os.OpenFile(dst, os.O_CREATE|os.O_WRONLY|os.O_TRUNC, 0755)
	if err != nil {
		return "", err
	}
	defer func() {
		if out != nil {
			_ = out.Close()
		}
	}()

	h := sha256.New()
	n, err := io.Copy(io.MultiWriter(out, h), io.LimitReader(rc, limit+1))
	if err != nil {
		return "", err
	}
	if n == 0 {
		return "", errors.New("empty file")
	}
	if n > limit {
		return "", fmt.Errorf("file exceeds %d bytes", limit)
	}
	if err := out.Sync(); err != nil {
		return "", err
	}
	if err := out.Close(); err != nil {
		out = nil
		return "", err
	}
	out = nil
	return hex.EncodeToString(h.Sum(nil)), nil
}

func verifyPEHeader(path string) error {
	f, err := os.Open(path)
	if err != nil {
		return err
	}
	defer f.Close()
	var hdr [2]byte
	if _, err := io.ReadFull(f, hdr[:]); err != nil {
		return err
	}
	if hdr[0] != 'M' || hdr[1] != 'Z' {
		return errors.New("missing MZ header")
	}
	return nil
}

func hashFileSHA256(path string) (string, error) {
	f, err := os.Open(path)
	if err != nil {
		return "", err
	}
	defer f.Close()
	h := sha256.New()
	if _, err := io.Copy(h, f); err != nil {
		return "", err
	}
	return hex.EncodeToString(h.Sum(nil)), nil
}

// ApplyPending atomically replaces targetExe (and the companion files that already
// exist in an installed layout) with verified staged files.
// On any error, all swapped files are rolled back before returning.
func ApplyPending(cfg Config, targetExe string, p *PendingUpdate) (*SwapBackup, error) {
	if err := VerifyPending(cfg, p); err != nil {
		return nil, err
	}
	targetExe = filepath.Clean(targetExe)
	targetDir := filepath.Dir(targetExe)

	// 1. Check crash-loop guard before touching files.
	prevState := LoadGuardState(cfg)
	if prevState.FailedVersions != nil && prevState.FailedVersions[p.Version] != "" {
		_ = os.Remove(pendingPath(cfg))
		return nil, ErrVersionFailed
	}

	// 2. Build file plan: always targetExe; companion files only if already present.
	type filePlan struct {
		src          string
		dst          string
		expectedHash string
		tmp          string
	}
	plans := []filePlan{
		{
			src:          filepath.Join(p.StageDir, "wdtt.exe"),
			dst:          targetExe,
			expectedHash: p.Files["wdtt.exe"],
		},
	}
	for _, opt := range companionFiles {
		hash := p.Files[opt]
		if hash == "" {
			continue
		}
		dst := filepath.Join(targetDir, filepath.FromSlash(opt))
		if _, err := os.Stat(dst); err == nil {
			plans = append(plans, filePlan{
				src:          filepath.Join(p.StageDir, filepath.FromSlash(opt)),
				dst:          dst,
				expectedHash: hash,
			})
		}
	}

	// 3. Copy and verify every temp file in its destination directory first.
	// This checks write permissions on target directories before renaming anything.
	cleanupTemps := func() {
		for _, pl := range plans {
			if pl.tmp != "" {
				_ = os.Remove(pl.tmp)
			}
		}
	}
	for i := range plans {
		tmpPath, err := copyVerifiedTemp(plans[i].src, filepath.Dir(plans[i].dst), plans[i].expectedHash)
		if err != nil {
			cleanupTemps()
			return nil, fmt.Errorf("prepare %s: %w", filepath.Base(plans[i].dst), err)
		}
		plans[i].tmp = tmpPath
	}

	// 4. Record ApplyingVersion (Attempts=0; each real boot of the new binary increments Attempts
	// before Startup() confirms health). Restore prevState if any rename fails so transient AV locks
	// never poison the crash-loop counter.
	nextState := prevState
	nextState.ApplyingVersion = p.Version
	nextState.Attempts = 0
	if err := SaveGuardState(cfg, nextState); err != nil {
		cleanupTemps()
		return nil, fmt.Errorf("save guard state: %w", err)
	}

	// 5. Perform atomic renames with rollback on any error.
	backup := &SwapBackup{}
	for i := range plans {
		prev := chooseBackupPath(plans[i].dst)
		if err := renameWithRetry(plans[i].dst, prev); err != nil {
			cleanupTemps()
			_ = RollbackSwap(backup)
			_ = SaveGuardState(cfg, prevState)
			return nil, fmt.Errorf("backup %s: %w", filepath.Base(plans[i].dst), err)
		}
		if err := renameWithRetry(plans[i].tmp, plans[i].dst); err != nil {
			// Restore current file first, then previous swapped files.
			_ = renameWithRetry(prev, plans[i].dst)
			cleanupTemps()
			_ = RollbackSwap(backup)
			_ = SaveGuardState(cfg, prevState)
			return nil, fmt.Errorf("install %s: %w", filepath.Base(plans[i].dst), err)
		}
		plans[i].tmp = ""
		backup.entries = append(backup.entries, swapEntry{dst: plans[i].dst, prev: prev})
	}
	return backup, nil
}

// CheckBootHealthAndRollback must be called by the newly launched binary in main()
// before Init()/wails.Run(). It tracks startup attempts of ApplyingVersion and, after
// maxGuardAttempts crashes prior to Startup(), restores the .prev backup, marks the
// version failed, and returns rolledBack=true so the caller can relaunch the old binary.
func CheckBootHealthAndRollback(cfg Config, currentVersion, targetExe string) (bool, error) {
	st := LoadGuardState(cfg)
	if st.ApplyingVersion == "" || IsNewerVersion(currentVersion, st.ApplyingVersion) {
		return false, nil
	}
	if st.Attempts < maxGuardAttempts {
		st.Attempts++
		if err := SaveGuardState(cfg, st); err != nil {
			return false, err
		}
		return false, nil
	}

	failedVer := st.ApplyingVersion
	rbErr := RestoreBackupFiles(targetExe)
	if st.FailedVersions == nil {
		st.FailedVersions = make(map[string]string)
	}
	st.FailedVersions[failedVer] = "crash_loop"
	st.ApplyingVersion = ""
	st.Attempts = 0
	_ = SaveGuardState(cfg, st)
	_ = os.Remove(pendingPath(cfg))
	if rbErr != nil {
		return false, fmt.Errorf("rollback %s: %w", failedVer, rbErr)
	}
	return true, nil
}

// RestoreBackupFiles restores .prev backups onto targetExe (and its companion files).
func RestoreBackupFiles(targetExe string) error {
	targetExe = filepath.Clean(targetExe)
	dir := filepath.Dir(targetExe)
	targets := []string{targetExe}
	for _, rel := range companionFiles {
		targets = append(targets, filepath.Join(dir, filepath.FromSlash(rel)))
	}
	restoredPrimary := false
	var firstErr error
	for idx, dst := range targets {
		prev := findLatestBackup(dst)
		if prev == "" {
			continue
		}
		failed := fmt.Sprintf("%s.failed.%d", dst, os.Getpid())
		_ = os.Remove(failed)
		if err := renameWithRetry(dst, failed); err != nil {
			if firstErr == nil {
				firstErr = err
			}
			continue
		}
		if err := renameWithRetry(prev, dst); err != nil {
			_ = renameWithRetry(failed, dst)
			if firstErr == nil {
				firstErr = err
			}
			continue
		}
		_ = os.Remove(failed)
		if idx == 0 {
			restoredPrimary = true
		}
	}
	if !restoredPrimary {
		if firstErr != nil {
			return firstErr
		}
		return errors.New("no .prev backup available for rollback")
	}
	if firstErr != nil {
		log.Printf("[Update] primary exe rolled back, auxiliary restore warning: %v", firstErr)
	}
	return nil
}

func findLatestBackup(dst string) string {
	dir := filepath.Dir(dst)
	base := filepath.Base(dst)
	entries, err := os.ReadDir(dir)
	if err != nil {
		return ""
	}
	prefix := strings.ToLower(base + ".prev")
	best := ""
	var bestMod time.Time
	for _, e := range entries {
		if e.IsDir() {
			continue
		}
		name := strings.ToLower(e.Name())
		if name != prefix && !strings.HasPrefix(name, prefix+".") {
			continue
		}
		full := filepath.Join(dir, e.Name())
		if fi, err := e.Info(); err == nil {
			if best == "" || fi.ModTime().After(bestMod) {
				best = full
				bestMod = fi.ModTime()
			}
		} else if best == "" {
			best = full
		}
	}
	return best
}

// RollbackSwap restores files moved to .prev during ApplyPending.
func RollbackSwap(b *SwapBackup) error {
	if b == nil {
		return nil
	}
	var firstErr error
	for i := len(b.entries) - 1; i >= 0; i-- {
		e := b.entries[i]
		failed := e.dst + ".rollback-tmp"
		_ = os.Remove(failed)
		if err := renameWithRetry(e.dst, failed); err != nil && firstErr == nil {
			firstErr = err
		}
		if err := renameWithRetry(e.prev, e.dst); err != nil && firstErr == nil {
			firstErr = err
		}
		_ = os.Remove(failed)
	}
	return firstErr
}

func chooseBackupPath(dst string) string {
	prev := dst + ".prev"
	if err := os.Remove(prev); err == nil || os.IsNotExist(err) {
		return prev
	}
	// If an older .prev is still mapped by an exiting process, use a unique backup name.
	return fmt.Sprintf("%s.prev.%d", dst, os.Getpid())
}

func copyVerifiedTemp(src, dstDir, expectedHash string) (string, error) {
	in, err := os.Open(src)
	if err != nil {
		return "", err
	}
	defer in.Close()

	tmp, err := os.CreateTemp(dstDir, ".wdtt-upd-*.tmp")
	if err != nil {
		return "", err
	}
	tmpPath := tmp.Name()
	success := false
	defer func() {
		if tmp != nil {
			_ = tmp.Close()
		}
		if !success {
			_ = os.Remove(tmpPath)
		}
	}()

	h := sha256.New()
	if _, err := io.Copy(io.MultiWriter(tmp, h), in); err != nil {
		return "", err
	}
	if err := tmp.Sync(); err != nil {
		return "", err
	}
	if err := tmp.Close(); err != nil {
		tmp = nil
		return "", err
	}
	tmp = nil

	actual := hex.EncodeToString(h.Sum(nil))
	if subtle.ConstantTimeCompare([]byte(actual), []byte(strings.ToLower(expectedHash))) != 1 {
		return "", fmt.Errorf("%w: copied file digest mismatch", ErrChecksum)
	}
	success = true
	return tmpPath, nil
}

func renameWithRetry(oldPath, newPath string) error {
	var lastErr error
	for attempt := 0; attempt < 5; attempt++ {
		if err := os.Rename(oldPath, newPath); err == nil {
			return nil
		} else {
			lastErr = err
		}
		time.Sleep(150 * time.Millisecond)
	}
	return lastErr
}

// ConfirmHealth marks a running updated version as healthy and cleans up stale
// backup files (.prev* / .failed*) and completed staging directories.
func ConfirmHealth(cfg Config, currentVersion, targetExe string) {
	st := LoadGuardState(cfg)
	if st.ApplyingVersion != "" && !IsNewerVersion(currentVersion, st.ApplyingVersion) {
		st.ApplyingVersion = ""
		st.Attempts = 0
		_ = SaveGuardState(cfg, st)
	}
	if p, err := LoadPending(cfg); err == nil {
		if !IsNewerVersion(currentVersion, p.Version) {
			_ = os.Remove(pendingPath(cfg))
			_ = os.RemoveAll(stageBase(cfg))
		}
	}
	pruneStaleTempDirs(cfg, 0)
	CleanupBackupFiles(targetExe)
}

// ClearPending removes pending.json, stage directories, and guard apply state.
// Used by standalone CLI updates when the GUI is not launched afterwards.
func ClearPending(cfg Config, installedVersion string) {
	st := LoadGuardState(cfg)
	if st.ApplyingVersion == installedVersion {
		st.ApplyingVersion = ""
		st.Attempts = 0
		_ = SaveGuardState(cfg, st)
	}
	_ = os.Remove(pendingPath(cfg))
	_ = os.RemoveAll(stageBase(cfg))
}

// CleanupBackupFiles removes leftover .prev / .prev.<pid> files created during swaps.
func CleanupBackupFiles(targetExe string) {
	if targetExe == "" {
		return
	}
	dir := filepath.Dir(targetExe)
	base := filepath.Base(targetExe)
	removeMatchingBackups(dir, base)
	for _, rel := range companionFiles {
		path := filepath.Join(dir, filepath.FromSlash(rel))
		removeMatchingBackups(filepath.Dir(path), filepath.Base(path))
	}
}

func removeMatchingBackups(dir, base string) {
	entries, err := os.ReadDir(dir)
	if err != nil {
		return
	}
	prevPrefix := strings.ToLower(base + ".prev")
	failPrefix := strings.ToLower(base + ".failed")
	for _, e := range entries {
		if e.IsDir() {
			continue
		}
		name := strings.ToLower(e.Name())
		if name == prevPrefix || strings.HasPrefix(name, prevPrefix+".") ||
			name == failPrefix || strings.HasPrefix(name, failPrefix+".") {
			_ = os.Remove(filepath.Join(dir, e.Name()))
		}
	}
}

// StripWaitPIDArgs extracts --wait-pid <pid> (or --wait-pid=<pid>) from args
// and returns the PID along with the remaining arguments.
func StripWaitPIDArgs(args []string) (uint32, []string) {
	var pid uint32
	out := make([]string, 0, len(args))
	for i := 0; i < len(args); i++ {
		a := args[i]
		if a == WaitPIDFlag && i+1 < len(args) {
			if v, err := strconv.ParseUint(args[i+1], 10, 32); err == nil {
				pid = uint32(v)
			}
			i++
			continue
		}
		if strings.HasPrefix(a, WaitPIDFlag+"=") {
			raw := strings.TrimPrefix(a, WaitPIDFlag+"=")
			if v, err := strconv.ParseUint(raw, 10, 32); err == nil {
				pid = uint32(v)
			}
			continue
		}
		out = append(out, a)
	}
	return pid, out
}

// CanWriteDir checks whether the current process can create and remove a file in dir.
func CanWriteDir(dir string) bool {
	f, err := os.CreateTemp(dir, ".wdtt-perm-*.tmp")
	if err != nil {
		return false
	}
	name := f.Name()
	_ = f.Close()
	_ = os.Remove(name)
	return true
}
