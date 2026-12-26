package firewall

import (
	"context"
	"fmt"
	"log/slog"
	"net"
	"os/exec"
	"strings"
	"sync"
	"time"

	"github.com/AdguardTeam/golibs/logutil/slogutil"
)

// nftBinary is the path of the nftables CLI used for all operations.
const nftBinary = "/usr/sbin/nft"

// Status reports the kernel truth: which rules are actually present in the
// aegis_fallback table, independent of what the configuration claims.
type Status struct {
	// Applied is true when the table exists in the kernel.
	Applied bool `json:"applied"`
	// AppliedAt is the last successful apply time (tracked in-process).
	AppliedAt time.Time `json:"applied_at,omitempty"`
	// RulePresent marks which sub-rules were found in the kernel table.
	RateLimitPresent bool `json:"rate_limit_present"`
	ICMPFloodPresent bool `json:"icmp_flood_present"`
	BlockPrivPresent bool `json:"block_private_present"`
	// Drift is true when the config says enabled but the kernel disagrees.
	Drift bool `json:"drift"`
	// DriftReason is a human-readable explanation for UI display.
	DriftReason string `json:"drift_reason,omitempty"`
}

// Manager executes nftables operations.  It never touches tables other than
// Table and never flushes user state.
type Manager struct {
	mu     sync.Mutex
	cfg    *Config
	logger *slog.Logger

	appliedAt time.Time
	lastError string

	// commandRunner allows tests to stub exec.CommandContext.
	commandRunner func(ctx context.Context, name string, args ...string) ([]byte, error)
}

// NewManager creates a firewall manager.  cfg may be nil, in which case the
// manager operates with an empty (all-disabled) config.
func NewManager(cfg *Config, l *slog.Logger) *Manager {
	if cfg == nil {
		cfg = &Config{}
	}

	if l == nil {
		l = slog.Default()
	}

	return &Manager{
		cfg:    cfg,
		logger: l,
		commandRunner: func(ctx context.Context, name string, args ...string) ([]byte, error) {
			return exec.CommandContext(ctx, name, args...).Output()
		},
	}
}

// UpdateConfig swaps the managed configuration.
func (m *Manager) UpdateConfig(cfg *Config) {
	m.mu.Lock()
	defer m.mu.Unlock()

	m.cfg = cfg
}

// Config returns a copy of the current configuration pointer.
func (m *Manager) Config() *Config {
	m.mu.Lock()
	defer m.mu.Unlock()

	return m.cfg
}

// nft runs the nft CLI with the given arguments.
func (m *Manager) nft(ctx context.Context, args ...string) (string, error) {
	out, err := m.commandRunner(ctx, nftBinary, args...)
	if err != nil {
		if ee, ok := err.(*exec.ExitError); ok && len(ee.Stderr) > 0 {
			return string(out), fmt.Errorf("nft %s: %s", strings.Join(args, " "), strings.TrimSpace(string(ee.Stderr)))
		}
		return string(out), fmt.Errorf("nft %s: %w", strings.Join(args, " "), err)
	}

	return string(out), nil
}

// gatewaySelfIP returns the primary IPv4 address of the tenant-facing
// interface, used as the self-exclusion rule so tenants can always reach the
// gateway's own services.  Empty string when undeterminable.
func (m *Manager) gatewaySelfIP() string {
	iface := m.cfg.TenantInterface
	if iface == "" {
		return ""
	}

	ifaces, err := net.Interfaces()
	if err != nil {
		return ""
	}

	for _, ifc := range ifaces {
		if ifc.Name != iface {
			continue
		}
		addrs, err := ifc.Addrs()
		if err != nil {
			return ""
		}
		for _, addr := range addrs {
			ipNet, ok := addr.(*net.IPNet)
			if !ok {
				continue
			}
			ip4 := ipNet.IP.To4()
			if ip4 != nil {
				return ip4.String()
			}
		}
	}

	return ""
}

// Apply renders and installs the ruleset.  The text is first validated with
// "nft -c" (check mode, nothing is installed), then applied atomically.  If
// the config enables nothing, Apply removes the table instead.
func (m *Manager) Apply(ctx context.Context) error {
	m.mu.Lock()
	defer m.mu.Unlock()

	if !m.cfg.Enabled {
		return fmt.Errorf("firewall is disabled in config")
	}

	text, err := m.cfg.RenderRules(m.gatewaySelfIP())
	if err != nil {
		m.lastError = err.Error()
		return err
	}

	if text == "" {
		// Enabled but no sub-rules: treat as full removal.
		return m.removeTable(ctx)
	}

	if err := m.applyText(ctx, text); err != nil {
		m.lastError = err.Error()
		return err
	}

	m.appliedAt = time.Now()
	m.lastError = ""

	m.logger.InfoContext(ctx, "host fallback firewall applied",
		"table", Table, "rules_bytes", len(text))

	return nil
}

// applyText validates the ruleset with "nft -c" (check mode writes nothing
// to the kernel), removes the previous table incarnation, then installs the
// new ruleset atomically via stdin.
func (m *Manager) applyText(ctx context.Context, text string) error {
	// Syntax pre-check: -c validates the whole batch without applying it.
	cmd := exec.CommandContext(ctx, nftBinary, "-c", "-f", "-")
	cmd.Stdin = strings.NewReader(text)
	if out, err := cmd.CombinedOutput(); err != nil {
		return fmt.Errorf("ruleset failed nft -c validation: %s", strings.TrimSpace(string(out)))
	}

	// Remove the previous incarnation so re-apply is idempotent.
	if _, err := m.nft(ctx, "delete", "table", "ip", Table); err != nil {
		// Non-existent table is fine; anything else surfaces below when
		// the add fails.
		m.logger.DebugContext(ctx, "no previous aegis_fallback table to delete", slogutil.KeyError, err)
	}

	return m.pipeStdin(ctx, text)
}

// pipeStdin installs the ruleset via "nft -f -" for atomic application.
func (m *Manager) pipeStdin(ctx context.Context, text string) error {
	type result struct {
		out []byte
		err error
	}

	cmd := exec.CommandContext(ctx, nftBinary, "-f", "-")
	cmd.Stdin = strings.NewReader(text)

	resCh := make(chan result, 1)
	go func() {
		out, err := cmd.Output()

		resCh <- result{out: out, err: err}
	}()

	select {
	case r := <-resCh:
		if r.err != nil {
			if ee, ok := r.err.(*exec.ExitError); ok && len(ee.Stderr) > 0 {
				return fmt.Errorf("nft apply: %s", strings.TrimSpace(string(ee.Stderr)))
			}
			return fmt.Errorf("nft apply: %w", r.err)
		}
		return nil
	case <-ctx.Done():
		return ctx.Err()
	}
}

// removeTable deletes the whole aegis_fallback table.
func (m *Manager) removeTable(ctx context.Context) error {
	if _, err := m.nft(ctx, "delete", "table", "ip", Table); err != nil {
		if strings.Contains(err.Error(), "No such file or directory") {
			return nil
		}
		return err
	}

	m.logger.InfoContext(ctx, "host fallback firewall removed", "table", Table)
	return nil
}

// Remove deletes the aegis_fallback table from the kernel.
func (m *Manager) Remove(ctx context.Context) error {
	m.mu.Lock()
	defer m.mu.Unlock()

	return m.removeTable(ctx)
}

// Status reads the kernel truth via "nft -j list table" and compares it with
// the configuration to compute drift.  When nft is unavailable the status
// reports not-applied without error, so the UI can still render.
func (m *Manager) Status() Status {
	m.mu.Lock()
	defer m.mu.Unlock()

	st := Status{}

	out, err := m.nft(context.Background(), "-j", "list", "table", "ip", Table)
	if err != nil {
		// Table absent from the kernel.  This is the primary drift case:
		// the configuration claims enabled but nothing protects the host.
		if m.cfg.Enabled && m.cfg.HasRules() {
			st.Drift = true
			st.DriftReason = "内核中未找到 aegis_fallback 表，规则未生效"
		}

		return st
	}

	st.Applied = true
	st.AppliedAt = m.appliedAt

	lower := strings.ToLower(out)
	st.RateLimitPresent = strings.Contains(lower, RuleRateLimit)
	st.ICMPFloodPresent = strings.Contains(lower, RuleICMPFlood)
	st.BlockPrivPresent = strings.Contains(lower, RuleBlockPriv)

	if m.cfg.Enabled && m.cfg.HasRules() {
		if !m.cfg.RateLimit.Enabled && st.RateLimitPresent {
			// Kernel has rules config no longer wants; benign.
		}
		if m.cfg.RateLimit.Enabled && !st.RateLimitPresent {
			st.Drift = true
			st.DriftReason = "配置已启用限速但内核中未找到对应规则"
		}
		if m.cfg.ICMPFlood.Enabled && !st.ICMPFloodPresent {
			st.Drift = true
			st.DriftReason = "配置已启用 ICMP 防洪但内核中未找到对应规则"
		}
		if m.cfg.BlockPrivate.Enabled && !st.BlockPrivPresent {
			st.Drift = true
			st.DriftReason = "配置已启用私网阻断但内核中未找到对应规则"
		}
	}

	return st
}
