package home

import (
	"bytes"
	"context"
	"encoding/json"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"testing"

	"github.com/AdguardTeam/AdGuardHome/internal/aghhttp"
	"github.com/AdguardTeam/AdGuardHome/internal/singbox"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

type mockConfigModifier struct{}

func (m *mockConfigModifier) Apply(ctx context.Context) {}

func TestSingboxControlEndpoints(t *testing.T) {
	tmpDir := t.TempDir()

	binPath := filepath.Join("..", "..", "sing-box-bin")
	absBin, _ := filepath.Abs(binPath)

	cfg := &singbox.Config{
		Enabled:      true,
		BinaryPath:   absBin,
		DataDir:      tmpDir,
		ClashAPIPort: 19090,
	}

	config.Lock()
	config.Singbox = cfg
	config.Unlock()

	ctx := context.Background()
	initSingbox(ctx, nil, tmpDir)

	mux := http.NewServeMux()
	wrap := func(method string, h http.HandlerFunc) http.Handler {
		return h
	}
	httpReg := aghhttp.NewDefaultRegistrar(mux, wrap)

	web := &webAPI{
		conf: &webAPIConfig{
			workDir: tmpDir,
		},
		logger:       slog.Default(),
		confModifier: &mockConfigModifier{},
		httpReg:      httpReg,
	}
	web.registerSingboxHandlers()

	// 1. Test GET /control/singbox/status
	req := httptest.NewRequest(http.MethodGet, "/control/singbox/status", nil)
	rec := httptest.NewRecorder()
	mux.ServeHTTP(rec, req)
	assert.Equal(t, http.StatusOK, rec.Code)

	var stResp singboxStatusResponse
	err := json.NewDecoder(rec.Body).Decode(&stResp)
	require.NoError(t, err)
	assert.True(t, stResp.Status.Enabled)

	// 2. Test GET /control/singbox/config
	req = httptest.NewRequest(http.MethodGet, "/control/singbox/config", nil)
	rec = httptest.NewRecorder()
	mux.ServeHTTP(rec, req)
	assert.Equal(t, http.StatusOK, rec.Code)

	var confResp singbox.Config
	err = json.NewDecoder(rec.Body).Decode(&confResp)
	require.NoError(t, err)
	assert.Equal(t, uint16(19090), confResp.ClashAPIPort)

	// 3. Test POST /control/singbox/warp/generate
	req = httptest.NewRequest(http.MethodPost, "/control/singbox/warp/generate", nil)
	rec = httptest.NewRecorder()
	mux.ServeHTTP(rec, req)
	assert.Equal(t, http.StatusOK, rec.Code)

	var warpResp warpKeypairResponse
	err = json.NewDecoder(rec.Body).Decode(&warpResp)
	require.NoError(t, err)
	assert.NotEmpty(t, warpResp.PrivateKey)
	assert.NotEmpty(t, warpResp.PublicKey)

	// 4. Test POST /control/singbox/sync_rules
	req = httptest.NewRequest(http.MethodPost, "/control/singbox/sync_rules", nil)
	rec = httptest.NewRecorder()
	mux.ServeHTTP(rec, req)
	if _, statErr := os.Stat(absBin); statErr == nil {
		assert.Equal(t, http.StatusOK, rec.Code)
	}

	// 5. Test POST /control/singbox/config/update
	updatePayload := cfg
	updatePayload.TUNEnabled = true
	body, _ := json.Marshal(updatePayload)
	req = httptest.NewRequest(http.MethodPost, "/control/singbox/config/update", bytes.NewReader(body))
	rec = httptest.NewRecorder()
	mux.ServeHTTP(rec, req)
	assert.Equal(t, http.StatusOK, rec.Code)
	assert.Equal(t, true, config.Singbox.TUNEnabled)
}
