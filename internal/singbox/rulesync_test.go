package singbox

import (
	"os"
	"path/filepath"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestRuleSync(t *testing.T) {
	binPath := filepath.Join("..", "..", "sing-box-bin")
	if _, err := os.Stat(binPath); os.IsNotExist(err) {
		t.Skip("sing-box-bin not available, skipping rulesync test")
	}

	absBin, err := filepath.Abs(binPath)
	require.NoError(t, err)

	tmpDir := t.TempDir()
	srsPath := filepath.Join(tmpDir, "adguard_block.srs")

	cfg := &Config{
		Enabled:    true,
		BinaryPath: absBin,
		DataDir:    tmpDir,
		Routing: RoutingConfig{
			RejectRuleSetPath: srsPath,
		},
	}

	mgr := NewManager(cfg, nil)
	rs := NewRuleSync(mgr, nil)

	// Create a dummy filter file
	filterFile := filepath.Join(tmpDir, "filter1.txt")
	err = os.WriteFile(filterFile, []byte("||adserver.com^\n127.0.0.1 tracker.org\n"), 0o600)
	require.NoError(t, err)

	userRules := []string{
		"||custom-bad.com^",
		"@@||allowed-bad.com^",
		"||adserver.com^", // duplicate, should be deduplicated
	}

	err = rs.Sync(userRules, []string{filterFile})
	require.NoError(t, err)

	stat, err := os.Stat(srsPath)
	require.NoError(t, err)
	assert.Greater(t, stat.Size(), int64(0))

	stats := rs.Stats()
	assert.Equal(t, 4, stats.RuleCount) // 4 unique rules: custom-bad.com, @@allowed-bad.com, adserver.com, tracker.org
	assert.Equal(t, srsPath, stats.OutputPath)
	assert.False(t, stats.LastSync.IsZero())
}
