package singbox

import (
	"archive/tar"
	"archive/zip"
	"bytes"
	"compress/gzip"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/AdguardTeam/golibs/logutil/slogutil"
)

const (
	// DefaultGitHubAPI lists releases instead of /latest: the updater is
	// pinned to a specific major series and /latest ignores pre-releases.
	DefaultGitHubAPI   = "https://api.github.com/repos/SagerNet/sing-box/releases?per_page=100"
	DefaultHTTPTimeout = 60 * time.Second
	// SingboxPinnedMajor is the sing-box series the generated config
	// syntax targets. Updates outside this series are never offered.
	SingboxPinnedMajor = "v1.15"
)

// ReleaseAsset represents a single asset inside a GitHub release.
type ReleaseAsset struct {
	Name        string `json:"name"`
	DownloadURL string `json:"browser_download_url"`
}

// GitHubRelease represents the GitHub API response for a release.
type GitHubRelease struct {
	TagName    string         `json:"tag_name"`
	Name       string         `json:"name"`
	Prerelease bool           `json:"prerelease"`
	Draft      bool           `json:"draft"`
	Assets     []ReleaseAsset `json:"assets"`
}

// ReleaseInfo holds the discovered update information.
type ReleaseInfo struct {
	CurrentVersion  string `json:"current_version"`
	LatestVersion   string `json:"latest_version"`
	UpdateAvailable bool   `json:"update_available"`
	AssetURL        string `json:"asset_url,omitempty"`
	AssetName       string `json:"asset_name,omitempty"`
}

// Updater handles querying GitHub, downloading sing-box assets, pre-checking,
// and atomically updating the executable.
type Updater struct {
	mu              sync.Mutex
	mgr             *Manager
	logger          *slog.Logger
	client          *http.Client
	apiURL          string
	lastChecked     time.Time
	latestVersion   string
	latestAssetURL  string
	latestAssetName string
	isUpdating      bool
}

// NewUpdater creates a new sing-box updater.
func NewUpdater(mgr *Manager, logger *slog.Logger) *Updater {
	if logger == nil {
		logger = slog.Default()
	}
	return &Updater{
		mgr:    mgr,
		logger: logger.With(slogutil.KeyPrefix, "singbox_updater"),
		client: &http.Client{
			Timeout: DefaultHTTPTimeout,
		},
		apiURL: DefaultGitHubAPI,
	}
}

// CheckUpdate checks GitHub for the newest release inside the pinned
// sing-box series (see SingboxPinnedMajor).
func (u *Updater) CheckUpdate(ctx context.Context) (*ReleaseInfo, error) {
	u.mu.Lock()
	defer u.mu.Unlock()

	req, err := http.NewRequestWithContext(ctx, http.MethodGet, u.apiURL, nil)
	if err != nil {
		return nil, fmt.Errorf("creating request: %w", err)
	}
	req.Header.Set("Accept", "application/vnd.github.v3+json")
	req.Header.Set("User-Agent", "AdGuardHome-Singbox-Updater")

	resp, err := u.client.Do(req)
	if err != nil {
		return nil, fmt.Errorf("querying github releases: %w", err)
	}
	defer resp.Body.Close()

	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("unexpected status code %d from github api", resp.StatusCode)
	}

	var releases []GitHubRelease
	if err = json.NewDecoder(resp.Body).Decode(&releases); err != nil {
		return nil, fmt.Errorf("decoding release json: %w", err)
	}

	release := pickPinnedRelease(releases)
	if release == nil {
		return nil, fmt.Errorf("no suitable release found in the pinned %s series", SingboxPinnedMajor)
	}

	curVer, _ := u.mgr.DetectVersion()
	latestVer := strings.TrimPrefix(release.TagName, "v")

	matchedAsset, matchedURL := matchAsset(release.Assets, runtime.GOOS, runtime.GOARCH)

	u.lastChecked = time.Now()
	u.latestVersion = latestVer
	u.latestAssetURL = matchedURL
	u.latestAssetName = matchedAsset

	isNew := isVersionNewer(curVer, latestVer)

	info := &ReleaseInfo{
		CurrentVersion:  curVer,
		LatestVersion:   latestVer,
		UpdateAvailable: isNew,
		AssetURL:        matchedURL,
		AssetName:       matchedAsset,
	}

	u.logger.InfoContext(ctx, "checked sing-box version",
		"current", curVer,
		"latest", latestVer,
		"update_available", isNew,
		"asset", matchedAsset,
	)

	return info, nil
}

// PerformUpdate downloads the latest release, unpacks it, verifies config syntax,
// and replaces the running binary.
func (u *Updater) PerformUpdate(ctx context.Context) error {
	u.mu.Lock()
	if u.isUpdating {
		u.mu.Unlock()
		return fmt.Errorf("an update is already in progress")
	}
	u.isUpdating = true
	u.mu.Unlock()

	defer func() {
		u.mu.Lock()
		u.isUpdating = false
		u.mu.Unlock()
	}()

	info, err := u.CheckUpdate(ctx)
	if err != nil {
		return fmt.Errorf("checking update: %w", err)
	}

	if info.AssetURL == "" {
		return fmt.Errorf("no suitable asset found for %s/%s", runtime.GOOS, runtime.GOARCH)
	}

	cfg := u.mgr.Config()
	dataDir := cfg.DataDir
	if err = os.MkdirAll(dataDir, 0o755); err != nil {
		return fmt.Errorf("creating data dir: %w", err)
	}

	tempNewBin := filepath.Join(dataDir, "sing-box.new")
	defer os.Remove(tempNewBin)

	u.logger.InfoContext(ctx, "downloading sing-box asset", "url", info.AssetURL)

	req, err := http.NewRequestWithContext(ctx, http.MethodGet, info.AssetURL, nil)
	if err != nil {
		return fmt.Errorf("creating download request: %w", err)
	}
	req.Header.Set("User-Agent", "AdGuardHome-Singbox-Updater")

	resp, err := u.client.Do(req)
	if err != nil {
		return fmt.Errorf("downloading asset: %w", err)
	}
	defer resp.Body.Close()

	if resp.StatusCode != http.StatusOK {
		return fmt.Errorf("download failed with status %d", resp.StatusCode)
	}

	// Extract binary from tar.gz or zip
	if strings.HasSuffix(info.AssetName, ".zip") {
		bodyBytes, readErr := io.ReadAll(resp.Body)
		if readErr != nil {
			return fmt.Errorf("reading zip stream: %w", readErr)
		}
		if err = extractFromZip(bodyBytes, tempNewBin); err != nil {
			return fmt.Errorf("extracting zip: %w", err)
		}
	} else {
		if err = extractFromTarGz(resp.Body, tempNewBin); err != nil {
			return fmt.Errorf("extracting tar.gz: %w", err)
		}
	}

	if err = os.Chmod(tempNewBin, 0o755); err != nil {
		return fmt.Errorf("setting permissions on new binary: %w", err)
	}

	// Pre-check configuration using the new binary
	confPath := filepath.Join(dataDir, "config.json")
	if _, statErr := os.Stat(confPath); statErr == nil {
		checkCmd := exec.Command(tempNewBin, "check", "-c", confPath)
		output, checkErr := checkCmd.CombinedOutput()
		if checkErr != nil {
			u.logger.ErrorContext(ctx, "pre-check failed on new sing-box binary",
				slogutil.KeyError, checkErr,
				"output", string(output),
			)
			return fmt.Errorf("new binary failed pre-check (%v): %s", checkErr, strings.TrimSpace(string(output)))
		}
		u.logger.InfoContext(ctx, "new sing-box binary passed config pre-check successfully")
	}

	// Atomically replace target binary
	targetBin := cfg.BinaryPath
	if err = os.MkdirAll(filepath.Dir(targetBin), 0o755); err != nil {
		return fmt.Errorf("creating dir for binary: %w", err)
	}

	// Rename new binary to target
	if err = os.Rename(tempNewBin, targetBin); err != nil {
		if copyErr := copyFile(tempNewBin, targetBin); copyErr != nil {
			return fmt.Errorf("installing new binary: %w", copyErr)
		}
		_ = os.Chmod(targetBin, 0o755)
	}

	// Update cached version in manager
	newVer, _ := u.mgr.DetectVersion()
	u.logger.InfoContext(ctx, "sing-box binary successfully updated", "new_version", newVer)

	// If manager was running, restart with new core
	if u.mgr.IsRunning() {
		u.logger.InfoContext(ctx, "restarting sing-box with new core")
		if err = u.mgr.Restart(ctx); err != nil {
			return fmt.Errorf("restarting sing-box after update: %w", err)
		}
	}

	return nil
}

// StartAutoUpdate starts a background ticker to periodically check and update.
func (u *Updater) StartAutoUpdate(ctx context.Context, interval time.Duration) {
	if interval <= 0 {
		interval = 24 * time.Hour
	}

	go func() {
		ticker := time.NewTicker(interval)
		defer ticker.Stop()

		for {
			select {
			case <-ctx.Done():
				return
			case <-ticker.C:
				if !u.mgr.Config().AutoUpdate {
					continue
				}
				info, err := u.CheckUpdate(ctx)
				if err != nil {
					u.logger.WarnContext(ctx, "auto-update check failed", slogutil.KeyError, err)
					continue
				}
				if info.UpdateAvailable {
					u.logger.InfoContext(ctx, "new version available, performing auto-update", "version", info.LatestVersion)
					if uErr := u.PerformUpdate(ctx); uErr != nil {
						u.logger.ErrorContext(ctx, "auto-update failed", slogutil.KeyError, uErr)
					}
				}
			}
		}
	}()
}

func matchAsset(assets []ReleaseAsset, targetOS, targetArch string) (string, string) {
	for _, a := range assets {
		name := strings.ToLower(a.Name)
		if !strings.HasPrefix(name, "sing-box-") {
			continue
		}
		// exclude android/bsd/etc unless matched
		if !strings.Contains(name, targetOS) {
			continue
		}
		if !strings.Contains(name, targetArch) {
			continue
		}
		// skip musl/softfloat/legacy if standard glibc or darwin exists
		if strings.Contains(name, "legacy") || strings.Contains(name, "musl") || strings.Contains(name, "softfloat") {
			continue
		}
		return a.Name, a.DownloadURL
	}
	return "", ""
}

// pickPinnedRelease returns the newest non-draft release whose tag belongs
// to the pinned series, preferring stable over pre-release versions.
// Pre-releases are only considered when no stable release exists in the
// series yet (e.g. a series that is still in alpha).
func pickPinnedRelease(releases []GitHubRelease) *GitHubRelease {
	var (
		bestStable *GitHubRelease
		bestPre    *GitHubRelease
	)
	for i := range releases {
		rel := &releases[i]
		if rel.Draft || !strings.HasPrefix(rel.TagName, SingboxPinnedMajor+".") {
			continue
		}
		if rel.Prerelease {
			if bestPre == nil || compareVersions(strings.TrimPrefix(rel.TagName, "v"), strings.TrimPrefix(bestPre.TagName, "v")) > 0 {
				bestPre = rel
			}
			continue
		}
		if bestStable == nil || compareVersions(strings.TrimPrefix(rel.TagName, "v"), strings.TrimPrefix(bestStable.TagName, "v")) > 0 {
			bestStable = rel
		}
	}
	if bestStable != nil {
		return bestStable
	}
	return bestPre
}

// compareVersions returns >0 when a is newer than b, <0 when older, and 0
// when equal. Pre-release segments sort below the plain release with the
// same base version (1.15.0-alpha.1 < 1.15.0) and are compared per semver:
// numeric identifiers numerically, alphanumeric lexically, and numeric
// sorts below alphanumeric.
func compareVersions(a, b string) int {
	aSeg, aPre := splitPreRelease(strings.TrimPrefix(a, "v"))
	bSeg, bPre := splitPreRelease(strings.TrimPrefix(b, "v"))
	n := max(len(aSeg), len(bSeg))
	for i := 0; i < n; i++ {
		var av, bv int
		if i < len(aSeg) {
			av = aSeg[i]
		}
		if i < len(bSeg) {
			bv = bSeg[i]
		}
		if av != bv {
			if av > bv {
				return 1
			}
			return -1
		}
	}
	if aPre == bPre {
		return 0
	}
	if aPre == "" {
		return 1
	}
	if bPre == "" {
		return -1
	}
	return comparePreReleases(aPre, bPre)
}

func comparePreReleases(a, b string) int {
	aParts := strings.Split(a, ".")
	bParts := strings.Split(b, ".")
	n := max(len(aParts), len(bParts))
	for i := 0; i < n; i++ {
		var av, bv string
		if i < len(aParts) {
			av = aParts[i]
		}
		if i < len(bParts) {
			bv = bParts[i]
		}
		if av == bv {
			continue
		}
		aNum, aErr := strconv.Atoi(av)
		bNum, bErr := strconv.Atoi(bv)
		switch {
		case aErr == nil && bErr == nil:
			if aNum != bNum {
				if aNum > bNum {
					return 1
				}
				return -1
			}
		case aErr == nil:
			return -1
		case bErr == nil:
			return 1
		default:
			return strings.Compare(av, bv)
		}
	}
	return 0
}

func splitPreRelease(v string) ([]int, string) {
	base, pre, hasPre := strings.Cut(v, "-")
	segments := make([]int, 0, 3)
	for _, numStr := range strings.Split(base, ".") {
		num, err := strconv.Atoi(numStr)
		if err != nil {
			break
		}
		segments = append(segments, num)
	}
	if !hasPre {
		pre = ""
	}
	return segments, pre
}

func isVersionNewer(current, latest string) bool {
	if current == "" || current == "unknown" {
		return true
	}
	current = strings.TrimPrefix(current, "sing-box version ")
	current = strings.TrimPrefix(current, "v")
	current = strings.Split(current, " ")[0]
	latest = strings.TrimPrefix(latest, "v")
	return current != latest
}

func extractFromTarGz(r io.Reader, destFile string) error {
	gzr, err := gzip.NewReader(r)
	if err != nil {
		return err
	}
	defer gzr.Close()

	tr := tar.NewReader(gzr)
	for {
		header, tErr := tr.Next()
		if tErr == io.EOF {
			break
		}
		if tErr != nil {
			return tErr
		}

		base := filepath.Base(header.Name)
		if base == "sing-box" || base == "sing-box.exe" {
			out, cErr := os.OpenFile(destFile, os.O_CREATE|os.O_WRONLY|os.O_TRUNC, 0o755)
			if cErr != nil {
				return cErr
			}
			defer out.Close()

			_, err = io.Copy(out, tr)
			return err
		}
	}
	return fmt.Errorf("sing-box executable not found in archive")
}

func extractFromZip(zipData []byte, destFile string) error {
	zr, err := zip.NewReader(bytes.NewReader(zipData), int64(len(zipData)))
	if err != nil {
		return err
	}

	for _, f := range zr.File {
		base := filepath.Base(f.Name)
		if base == "sing-box" || base == "sing-box.exe" {
			rc, oErr := f.Open()
			if oErr != nil {
				return oErr
			}
			defer rc.Close()

			out, cErr := os.OpenFile(destFile, os.O_CREATE|os.O_WRONLY|os.O_TRUNC, 0o755)
			if cErr != nil {
				return cErr
			}
			defer out.Close()

			_, err = io.Copy(out, rc)
			return err
		}
	}
	return fmt.Errorf("sing-box executable not found in zip")
}
