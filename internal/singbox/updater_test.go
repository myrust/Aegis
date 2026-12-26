package singbox

import (
	"archive/tar"
	"compress/gzip"
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"runtime"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestMatchAsset(t *testing.T) {
	assets := []ReleaseAsset{
		{Name: "sing-box-1.14.4-android-arm64.tar.gz", DownloadURL: "url-android"},
		{Name: "sing-box-1.14.4-darwin-amd64.tar.gz", DownloadURL: "url-darwin-amd64"},
		{Name: "sing-box-1.14.4-darwin-arm64.tar.gz", DownloadURL: "url-darwin-arm64"},
		{Name: "sing-box-1.14.4-linux-amd64.tar.gz", DownloadURL: "url-linux-amd64"},
		{Name: "sing-box-1.14.4-linux-arm64.tar.gz", DownloadURL: "url-linux-arm64"},
	}

	name, u := matchAsset(assets, "darwin", "arm64")
	assert.Equal(t, "sing-box-1.14.4-darwin-arm64.tar.gz", name)
	assert.Equal(t, "url-darwin-arm64", u)

	name, u = matchAsset(assets, "linux", "amd64")
	assert.Equal(t, "sing-box-1.14.4-linux-amd64.tar.gz", name)
	assert.Equal(t, "url-linux-amd64", u)
}

func TestIsVersionNewer(t *testing.T) {
	assert.True(t, isVersionNewer("unknown", "1.14.4"))
	assert.True(t, isVersionNewer("1.11.0", "1.14.4"))
	assert.False(t, isVersionNewer("1.14.4", "1.14.4"))
	assert.False(t, isVersionNewer("sing-box version 1.14.4", "1.14.4"))
}

func TestCompareVersions(t *testing.T) {
	assert.Equal(t, 0, compareVersions("1.15.0", "1.15.0"))
	assert.Equal(t, 1, compareVersions("1.15.1", "1.15.0"))
	assert.Equal(t, -1, compareVersions("1.15.0", "1.15.1"))
	assert.Equal(t, 1, compareVersions("1.15.0", "1.15.0-alpha.13"))
	assert.Equal(t, -1, compareVersions("1.15.0-alpha.13", "1.15.0"))
	assert.Equal(t, 1, compareVersions("1.15.0-alpha.13", "1.15.0-alpha.2"))
	assert.Equal(t, -1, compareVersions("1.14.4", "1.15.0-alpha.1"))
	assert.Equal(t, 1, compareVersions("2.0.0", "1.99.99"))
}

func TestPickPinnedRelease(t *testing.T) {
	makeRelease := func(tag string, prerelease, draft bool) GitHubRelease {
		return GitHubRelease{TagName: tag, Prerelease: prerelease, Draft: draft}
	}

	t.Run("stable_wins_over_prerelease", func(t *testing.T) {
		releases := []GitHubRelease{
			makeRelease("v1.15.0-alpha.13", true, false),
			makeRelease("v1.15.0", false, false),
			makeRelease("v1.15.0-alpha.9", true, false),
		}
		rel := pickPinnedRelease(releases)
		require.NotNil(t, rel)
		assert.Equal(t, "v1.15.0", rel.TagName)
	})

	t.Run("prerelease_used_when_no_stable", func(t *testing.T) {
		releases := []GitHubRelease{
			makeRelease("v1.14.4", false, false),
			makeRelease("v1.15.0-alpha.2", true, false),
			makeRelease("v1.15.0-alpha.13", true, false),
		}
		rel := pickPinnedRelease(releases)
		require.NotNil(t, rel)
		assert.Equal(t, "v1.15.0-alpha.13", rel.TagName)
	})

	t.Run("other_series_ignored", func(t *testing.T) {
		releases := []GitHubRelease{
			makeRelease("v1.16.0", false, false),
			makeRelease("v1.14.9", false, false),
			makeRelease("v1.15.0-alpha.1", true, false),
		}
		rel := pickPinnedRelease(releases)
		require.NotNil(t, rel)
		assert.Equal(t, "v1.15.0-alpha.1", rel.TagName)
	})

	t.Run("none_in_series", func(t *testing.T) {
		releases := []GitHubRelease{
			makeRelease("v1.16.0", false, false),
			makeRelease("v1.14.4", false, false),
		}
		assert.Nil(t, pickPinnedRelease(releases))
	})

	t.Run("drafts_ignored", func(t *testing.T) {
		releases := []GitHubRelease{
			makeRelease("v1.15.1", false, true),
			makeRelease("v1.15.0", false, false),
		}
		rel := pickPinnedRelease(releases)
		require.NotNil(t, rel)
		assert.Equal(t, "v1.15.0", rel.TagName)
	})
}

func TestUpdaterWorkflow(t *testing.T) {
	binPath := filepath.Join("..", "..", "sing-box-bin")
	if _, err := os.Stat(binPath); os.IsNotExist(err) {
		t.Skip("sing-box-bin not available, skipping updater test")
	}

	absBin, err := filepath.Abs(binPath)
	require.NoError(t, err)

	binData, err := os.ReadFile(absBin)
	require.NoError(t, err)

	// Create a mock tar.gz containing sing-box
	mockArchiveName := "sing-box-1.15.0-alpha.13-" + runtime.GOOS + "-" + runtime.GOARCH + ".tar.gz"

	var srv *httptest.Server
	srv = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/releases" {
			releases := []GitHubRelease{
				{
					TagName:    "v1.14.4",
					Name:       "1.14.4",
					Prerelease: false,
				},
				{
					TagName:    "v1.15.0-alpha.13",
					Name:       "1.15.0-alpha.13",
					Prerelease: true,
					Assets: []ReleaseAsset{
						{
							Name:        mockArchiveName,
							DownloadURL: srv.URL + "/download/" + mockArchiveName,
						},
					},
				},
			}
			w.Header().Set("Content-Type", "application/json")
			_ = json.NewEncoder(w).Encode(releases)
			return
		}

		if r.URL.Path == "/download/"+mockArchiveName {
			w.Header().Set("Content-Type", "application/gzip")
			gzw := gzip.NewWriter(w)
			defer gzw.Close()

			tw := tar.NewWriter(gzw)
			defer tw.Close()

			hdr := &tar.Header{
				Name: "sing-box-1.15.0-alpha.13/sing-box",
				Mode: 0o755,
				Size: int64(len(binData)),
			}
			_ = tw.WriteHeader(hdr)
			_, _ = tw.Write(binData)
			return
		}

		http.NotFound(w, r)
	}))
	defer srv.Close()

	tmpDir := t.TempDir()
	targetBin := filepath.Join(tmpDir, "sing-box")
	// Copy current binary as initial
	err = os.WriteFile(targetBin, binData, 0o755)
	require.NoError(t, err)

	cfg := &Config{
		Enabled:    true,
		BinaryPath: targetBin,
		DataDir:    tmpDir,
	}

	mgr := NewManager(cfg, nil)
	updater := NewUpdater(mgr, nil)
	updater.apiURL = srv.URL + "/releases"

	ctx := context.Background()
	info, err := updater.CheckUpdate(ctx)
	require.NoError(t, err)
	assert.Equal(t, "1.15.0-alpha.13", info.LatestVersion)
	assert.True(t, info.UpdateAvailable)

	err = updater.PerformUpdate(ctx)
	require.NoError(t, err)

	// Check that target binary still exists and is executable
	st, err := os.Stat(targetBin)
	require.NoError(t, err)
	assert.Greater(t, st.Size(), int64(0))
}
