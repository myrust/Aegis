package singbox

import (
	"context"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestManagerLifecycle(t *testing.T) {
	binPath := filepath.Join("..", "..", "sing-box-bin")
	if _, err := os.Stat(binPath); os.IsNotExist(err) {
		t.Skip("sing-box-bin not available, skipping process lifecycle test")
	}

	absBin, err := filepath.Abs(binPath)
	require.NoError(t, err)

	tmpDir := t.TempDir()
	cfg := &Config{
		Enabled:      true,
		BinaryPath:   absBin,
		DataDir:      tmpDir,
		ClashAPIPort: 19090,
	}

	mgr := NewManager(cfg, nil)
	assert.False(t, mgr.IsRunning())

	ver, err := mgr.DetectVersion()
	require.NoError(t, err)
	assert.NotEmpty(t, ver)

	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()

	err = mgr.Start(ctx)
	require.NoError(t, err)
	assert.True(t, mgr.IsRunning())

	st := mgr.Status()
	assert.True(t, st.Running)
	assert.Greater(t, st.PID, 0)

	// Test reload
	err = mgr.Reload()
	assert.NoError(t, err)
	assert.True(t, mgr.IsRunning())

	// Test stop
	err = mgr.Stop()
	assert.NoError(t, err)
	assert.False(t, mgr.IsRunning())
}
