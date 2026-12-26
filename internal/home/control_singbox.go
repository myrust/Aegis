package home

import (
	"context"
	"encoding/json"
	"log/slog"
	"net/http"
	"path/filepath"
	"sync"
	"time"

	"github.com/AdguardTeam/AdGuardHome/internal/aghhttp"
	"github.com/AdguardTeam/AdGuardHome/internal/singbox"
	"github.com/AdguardTeam/golibs/logutil/slogutil"
)

var singboxInitMu sync.Mutex

func (web *webAPI) ensureSingbox(ctx context.Context) {
	singboxInitMu.Lock()
	defer singboxInitMu.Unlock()

	if globalContext.singboxMgr != nil {
		return
	}

	initSingbox(ctx, web.baseLogger, web.conf.workDir)
}

// initSingbox initializes the sing-box subsystem and modules.
func initSingbox(ctx context.Context, l *slog.Logger, workDir string) {
	if l == nil {
		l = slog.Default()
	}
	if config.Singbox == nil {
		config.Singbox = &singbox.Config{}
	}
	config.Singbox.SetDefaults(workDir)

	mgr := singbox.NewManager(config.Singbox, l)
	globalContext.singboxMgr = mgr

	rs := singbox.NewRuleSync(mgr, l)
	globalContext.singboxRuleSync = rs

	upd := singbox.NewUpdater(mgr, l)
	globalContext.singboxUpd = upd

	// Initial rule sync if sing-box is enabled
	if config.Singbox.Enabled {
		go func() {
			filterPaths := getActiveFilterPaths(workDir)
			if err := rs.Sync(config.UserRules, filterPaths); err != nil {
				l.WarnContext(ctx, "initial sing-box rule sync failed", slogutil.KeyError, err)
			}
			if err := mgr.Start(ctx); err != nil {
				l.WarnContext(ctx, "failed to auto-start sing-box", slogutil.KeyError, err)
			}
		}()
	}

	// Start auto-updater if enabled
	if config.Singbox.AutoUpdate {
		interval, err := time.ParseDuration(config.Singbox.UpdateInterval)
		if err != nil {
			interval = 24 * time.Hour
		}
		upd.StartAutoUpdate(ctx, interval)
	}
}

// getActiveFilterPaths returns absolute paths to all enabled filter files.
func getActiveFilterPaths(workDir string) []string {
	dataDirPath := filepath.Join(workDir, dataDir)
	var paths []string

	config.RLock()
	defer config.RUnlock()

	for i := range config.Filters {
		flt := &config.Filters[i]
		if flt.Enabled {
			paths = append(paths, flt.Path(dataDirPath))
		}
	}
	for i := range config.WhitelistFilters {
		flt := &config.WhitelistFilters[i]
		if flt.Enabled {
			paths = append(paths, flt.Path(dataDirPath))
		}
	}
	return paths
}

// registerSingboxHandlers registers all sing-box management REST API endpoints.
func (web *webAPI) registerSingboxHandlers() {
	web.httpReg.Register(http.MethodGet, "/control/singbox/status", web.handleSingboxStatus)
	web.httpReg.Register(http.MethodGet, "/control/singbox/config", web.handleSingboxGetConfig)
	web.httpReg.Register(http.MethodPost, "/control/singbox/config/update", web.handleSingboxSetConfig)
	web.httpReg.Register(http.MethodPost, "/control/singbox/start", web.handleSingboxStart)
	web.httpReg.Register(http.MethodPost, "/control/singbox/stop", web.handleSingboxStop)
	web.httpReg.Register(http.MethodPost, "/control/singbox/restart", web.handleSingboxRestart)
	web.httpReg.Register(http.MethodPost, "/control/singbox/update/check", web.handleSingboxUpdateCheck)
	web.httpReg.Register(http.MethodPost, "/control/singbox/update/perform", web.handleSingboxUpdatePerform)
	web.httpReg.Register(http.MethodPost, "/control/singbox/sync_rules", web.handleSingboxSyncRules)
	web.httpReg.Register(http.MethodPost, "/control/singbox/warp/generate", web.handleSingboxWARPGenerate)
	web.httpReg.Register(http.MethodPost, "/control/singbox/warp/check", web.handleSingboxWARPCheck)
}

type singboxStatusResponse struct {
	Status   *singbox.Status       `json:"status"`
	RuleSync singbox.RuleSyncStats `json:"rulesync"`
}

func (web *webAPI) handleSingboxStatus(w http.ResponseWriter, r *http.Request) {
	ctx := r.Context()
	l := web.logger

	web.ensureSingbox(ctx)

	if globalContext.singboxMgr == nil {
		aghhttp.ErrorAndLog(ctx, l, r, w, http.StatusServiceUnavailable, "sing-box module not initialized")
		return
	}

	st := globalContext.singboxMgr.Status()
	var rsStats singbox.RuleSyncStats
	if globalContext.singboxRuleSync != nil {
		rsStats = globalContext.singboxRuleSync.Stats()
	}

	resp := singboxStatusResponse{
		Status:   st,
		RuleSync: rsStats,
	}

	aghhttp.WriteJSONResponseOK(ctx, l, w, r, resp)
}

func (web *webAPI) handleSingboxGetConfig(w http.ResponseWriter, r *http.Request) {
	ctx := r.Context()
	l := web.logger

	web.ensureSingbox(ctx)

	config.RLock()
	cfg := config.Singbox
	config.RUnlock()

	if cfg != nil {
		cfg.SetDefaults(web.conf.workDir)
	}

	aghhttp.WriteJSONResponseOK(ctx, l, w, r, cfg)
}

func (web *webAPI) handleSingboxSetConfig(w http.ResponseWriter, r *http.Request) {
	ctx := r.Context()
	l := web.logger

	web.ensureSingbox(ctx)

	var newCfg singbox.Config
	if err := json.NewDecoder(r.Body).Decode(&newCfg); err != nil {
		aghhttp.ErrorAndLog(ctx, l, r, w, http.StatusBadRequest, "decoding config: %s", err)
		return
	}

	newCfg.SetDefaults(web.conf.workDir)

	config.Lock()
	config.Singbox = &newCfg
	config.Unlock()

	web.confModifier.Apply(ctx)

	if globalContext.singboxMgr != nil {
		if err := globalContext.singboxMgr.UpdateConfig(&newCfg); err != nil {
			aghhttp.ErrorAndLog(ctx, l, r, w, http.StatusInternalServerError, "updating sing-box config: %s", err)
			return
		}
	}

	aghhttp.OK(ctx, l, w)
}

func (web *webAPI) handleSingboxStart(w http.ResponseWriter, r *http.Request) {
	ctx := r.Context()
	l := web.logger

	web.ensureSingbox(ctx)

	if globalContext.singboxMgr == nil {
		aghhttp.ErrorAndLog(ctx, l, r, w, http.StatusServiceUnavailable, "sing-box not initialized")
		return
	}

	config.Lock()
	if config.Singbox != nil {
		config.Singbox.Enabled = true
	}
	config.Unlock()
	web.confModifier.Apply(ctx)

	// Ensure rules are synced if not yet generated
	if globalContext.singboxRuleSync != nil {
		filterPaths := getActiveFilterPaths(web.conf.workDir)
		_ = globalContext.singboxRuleSync.Sync(config.UserRules, filterPaths)
	}

	if err := globalContext.singboxMgr.Start(ctx); err != nil {
		aghhttp.ErrorAndLog(ctx, l, r, w, http.StatusInternalServerError, "starting sing-box: %s", err)
		return
	}

	aghhttp.OK(ctx, l, w)
}

func (web *webAPI) handleSingboxStop(w http.ResponseWriter, r *http.Request) {
	ctx := r.Context()
	l := web.logger

	web.ensureSingbox(ctx)

	if globalContext.singboxMgr == nil {
		aghhttp.ErrorAndLog(ctx, l, r, w, http.StatusServiceUnavailable, "sing-box not initialized")
		return
	}

	config.Lock()
	if config.Singbox != nil {
		config.Singbox.Enabled = false
	}
	config.Unlock()
	web.confModifier.Apply(ctx)

	if err := globalContext.singboxMgr.Stop(); err != nil {
		aghhttp.ErrorAndLog(ctx, l, r, w, http.StatusInternalServerError, "stopping sing-box: %s", err)
		return
	}

	aghhttp.OK(ctx, l, w)
}

func (web *webAPI) handleSingboxRestart(w http.ResponseWriter, r *http.Request) {
	ctx := r.Context()
	l := web.logger

	web.ensureSingbox(ctx)

	if globalContext.singboxMgr == nil {
		aghhttp.ErrorAndLog(ctx, l, r, w, http.StatusServiceUnavailable, "sing-box not initialized")
		return
	}

	if err := globalContext.singboxMgr.Restart(ctx); err != nil {
		aghhttp.ErrorAndLog(ctx, l, r, w, http.StatusInternalServerError, "restarting sing-box: %s", err)
		return
	}

	aghhttp.OK(ctx, l, w)
}

func (web *webAPI) handleSingboxUpdateCheck(w http.ResponseWriter, r *http.Request) {
	ctx := r.Context()
	l := web.logger

	web.ensureSingbox(ctx)

	if globalContext.singboxUpd == nil {
		aghhttp.ErrorAndLog(ctx, l, r, w, http.StatusServiceUnavailable, "sing-box updater not initialized")
		return
	}

	info, err := globalContext.singboxUpd.CheckUpdate(ctx)
	if err != nil {
		aghhttp.ErrorAndLog(ctx, l, r, w, http.StatusInternalServerError, "checking update: %s", err)
		return
	}

	aghhttp.WriteJSONResponseOK(ctx, l, w, r, info)
}

func (web *webAPI) handleSingboxUpdatePerform(w http.ResponseWriter, r *http.Request) {
	ctx := r.Context()
	l := web.logger

	web.ensureSingbox(ctx)

	if globalContext.singboxUpd == nil {
		aghhttp.ErrorAndLog(ctx, l, r, w, http.StatusServiceUnavailable, "sing-box updater not initialized")
		return
	}

	if err := globalContext.singboxUpd.PerformUpdate(ctx); err != nil {
		aghhttp.ErrorAndLog(ctx, l, r, w, http.StatusInternalServerError, "performing update: %s", err)
		return
	}

	aghhttp.OK(ctx, l, w)
}

func (web *webAPI) handleSingboxSyncRules(w http.ResponseWriter, r *http.Request) {
	ctx := r.Context()
	l := web.logger

	web.ensureSingbox(ctx)

	if globalContext.singboxRuleSync == nil {
		aghhttp.ErrorAndLog(ctx, l, r, w, http.StatusServiceUnavailable, "sing-box rulesync not initialized")
		return
	}

	filterPaths := getActiveFilterPaths(web.conf.workDir)
	if err := globalContext.singboxRuleSync.Sync(config.UserRules, filterPaths); err != nil {
		aghhttp.ErrorAndLog(ctx, l, r, w, http.StatusInternalServerError, "syncing rules: %s", err)
		return
	}

	stats := globalContext.singboxRuleSync.Stats()
	aghhttp.WriteJSONResponseOK(ctx, l, w, r, stats)
}

type warpKeypairResponse struct {
	PrivateKey string `json:"private_key"`
	PublicKey  string `json:"public_key"`
}

func (web *webAPI) handleSingboxWARPGenerate(w http.ResponseWriter, r *http.Request) {
	ctx := r.Context()
	l := web.logger

	priv, pub, err := singbox.GenerateWireGuardKeyPair()
	if err != nil {
		aghhttp.ErrorAndLog(ctx, l, r, w, http.StatusInternalServerError, "generating keypair: %s", err)
		return
	}

	aghhttp.WriteJSONResponseOK(ctx, l, w, r, warpKeypairResponse{
		PrivateKey: priv,
		PublicKey:  pub,
	})
}

func (web *webAPI) handleSingboxWARPCheck(w http.ResponseWriter, r *http.Request) {
	ctx := r.Context()
	l := web.logger

	web.ensureSingbox(ctx)

	if globalContext.singboxMgr == nil {
		aghhttp.ErrorAndLog(ctx, l, r, w, http.StatusServiceUnavailable, "sing-box not initialized")
		return
	}

	res, err := globalContext.singboxMgr.CheckWARP(ctx)
	if err != nil {
		aghhttp.ErrorAndLog(ctx, l, r, w, http.StatusInternalServerError, "checking warp: %s", err)
		return
	}

	aghhttp.WriteJSONResponseOK(ctx, l, w, r, res)
}
