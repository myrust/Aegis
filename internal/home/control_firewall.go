package home

import (
	"encoding/json"
	"net/http"

	"github.com/AdguardTeam/AdGuardHome/internal/aghhttp"
	"github.com/AdguardTeam/AdGuardHome/internal/firewall"
)

// ensureFirewall lazily initializes the firewall manager from the persisted
// configuration.  It only reads config; it never touches kernel state —
// kernel rules are installed exclusively by explicit user action via the
// apply endpoint.
func (web *webAPI) ensureFirewall() {
	if globalContext.firewallMgr != nil {
		return
	}

	config.RLock()
	cfg := config.Firewall
	config.RUnlock()

	if cfg == nil {
		cfg = &firewall.Config{}
	}

	globalContext.firewallMgr = firewall.NewManager(cfg, web.baseLogger)
}

// registerFirewallHandlers registers the host firewall REST API endpoints.
func (web *webAPI) registerFirewallHandlers() {
	web.httpReg.Register(http.MethodGet, "/control/firewall/status", web.handleFirewallStatus)
	web.httpReg.Register(http.MethodGet, "/control/firewall/config", web.handleFirewallGetConfig)
	web.httpReg.Register(http.MethodPost, "/control/firewall/config/update", web.handleFirewallSetConfig)
	web.httpReg.Register(http.MethodPost, "/control/firewall/apply", web.handleFirewallApply)
	web.httpReg.Register(http.MethodPost, "/control/firewall/remove", web.handleFirewallRemove)
}

type firewallStatusResponse struct {
	Status firewall.Status  `json:"status"`
	Config *firewall.Config `json:"config"`
}

func (web *webAPI) handleFirewallStatus(w http.ResponseWriter, r *http.Request) {
	ctx := r.Context()
	l := web.logger

	web.ensureFirewall()

	mgr := globalContext.firewallMgr
	if mgr == nil {
		aghhttp.ErrorAndLog(ctx, l, r, w, http.StatusServiceUnavailable, "firewall module not initialized")
		return
	}

	resp := firewallStatusResponse{
		Status: mgr.Status(),
		Config: mgr.Config(),
	}

	aghhttp.WriteJSONResponseOK(ctx, l, w, r, resp)
}

func (web *webAPI) handleFirewallGetConfig(w http.ResponseWriter, r *http.Request) {
	ctx := r.Context()
	l := web.logger

	web.ensureFirewall()

	config.RLock()
	cfg := config.Firewall
	config.RUnlock()

	if cfg == nil {
		cfg = &firewall.Config{}
	}

	aghhttp.WriteJSONResponseOK(ctx, l, w, r, cfg)
}

func (web *webAPI) handleFirewallSetConfig(w http.ResponseWriter, r *http.Request) {
	ctx := r.Context()
	l := web.logger

	web.ensureFirewall()

	var newCfg firewall.Config
	if err := json.NewDecoder(r.Body).Decode(&newCfg); err != nil {
		aghhttp.ErrorAndLog(ctx, l, r, w, http.StatusBadRequest, "decoding config: %s", err)
		return
	}

	if err := newCfg.Validate(); err != nil {
		aghhttp.ErrorAndLog(ctx, l, r, w, http.StatusBadRequest, "invalid config: %s", err)
		return
	}

	config.Lock()
	config.Firewall = &newCfg
	config.Unlock()

	web.confModifier.Apply(ctx)

	if globalContext.firewallMgr != nil {
		globalContext.firewallMgr.UpdateConfig(&newCfg)
	}

	aghhttp.OK(ctx, l, w)
}

// handleFirewallApply installs the rendered ruleset into the kernel.  This is
// the only endpoint that writes to kernel state, and it only ever touches the
// dedicated aegis_fallback table.
func (web *webAPI) handleFirewallApply(w http.ResponseWriter, r *http.Request) {
	ctx := r.Context()
	l := web.logger

	web.ensureFirewall()

	mgr := globalContext.firewallMgr
	if mgr == nil {
		aghhttp.ErrorAndLog(ctx, l, r, w, http.StatusServiceUnavailable, "firewall module not initialized")
		return
	}

	if err := mgr.Apply(ctx); err != nil {
		aghhttp.ErrorAndLog(ctx, l, r, w, http.StatusInternalServerError, "applying firewall rules: %s", err)
		return
	}

	aghhttp.OK(ctx, l, w)
}

// handleFirewallRemove deletes the whole aegis_fallback table from the
// kernel.  User-owned nftables state elsewhere is never affected.
func (web *webAPI) handleFirewallRemove(w http.ResponseWriter, r *http.Request) {
	ctx := r.Context()
	l := web.logger

	web.ensureFirewall()

	mgr := globalContext.firewallMgr
	if mgr == nil {
		aghhttp.ErrorAndLog(ctx, l, r, w, http.StatusServiceUnavailable, "firewall module not initialized")
		return
	}

	if err := mgr.Remove(ctx); err != nil {
		aghhttp.ErrorAndLog(ctx, l, r, w, http.StatusInternalServerError, "removing firewall rules: %s", err)
		return
	}

	aghhttp.OK(ctx, l, w)
}
