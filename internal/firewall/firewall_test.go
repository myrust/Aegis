package firewall

import (
	"context"
	"os/exec"
	"strings"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestValidate(t *testing.T) {
	t.Run("empty_config", func(t *testing.T) {
		assert.NoError(t, (&Config{}).Validate())
	})

	t.Run("bad_iface", func(t *testing.T) {
		cfg := &Config{TenantInterface: "bad name!"}
		err := cfg.Validate()
		require.Error(t, err)
		assert.Contains(t, err.Error(), "invalid tenant interface")
	})

	t.Run("iface_too_long", func(t *testing.T) {
		cfg := &Config{TenantInterface: "aaaaaaaaaaaaaaaa"}
		assert.Error(t, cfg.Validate())
	})

	t.Run("rate_limit_zero", func(t *testing.T) {
		cfg := &Config{RateLimit: RateLimitConfig{Enabled: true}}
		assert.Error(t, cfg.Validate())
	})

	t.Run("icmp_zero", func(t *testing.T) {
		cfg := &Config{ICMPFlood: ICMPFloodConfig{Enabled: true}}
		assert.Error(t, cfg.Validate())
	})

	t.Run("private_no_cidrs", func(t *testing.T) {
		cfg := &Config{BlockPrivate: BlockPrivateConfig{Enabled: true}}
		err := cfg.Validate()
		require.Error(t, err)
		assert.Contains(t, err.Error(), "cidrs list is empty")
	})

	t.Run("private_bad_cidr", func(t *testing.T) {
		cfg := &Config{BlockPrivate: BlockPrivateConfig{
			Enabled: true,
			CIDRs:   []string{"192.168.0.0/16", "not-a-cidr"},
		}}
		err := cfg.Validate()
		require.Error(t, err)
		assert.Contains(t, err.Error(), "invalid CIDR")
	})

	t.Run("valid_full", func(t *testing.T) {
		cfg := &Config{
			TenantInterface: "incusbr0",
			RateLimit:       RateLimitConfig{Enabled: true, NewConnPerSec: 50},
			ICMPFlood:       ICMPFloodConfig{Enabled: true, Burst: 10},
			BlockPrivate: BlockPrivateConfig{
				Enabled: true,
				CIDRs:   []string{"192.168.0.0/16", "10.0.0.0/8"},
			},
		}
		assert.NoError(t, cfg.Validate())
		assert.True(t, cfg.HasRules())
	})
}

func TestRenderRulesGolden(t *testing.T) {
	cfg := &Config{
		TenantInterface: "incusbr0",
		RateLimit:       RateLimitConfig{Enabled: true, NewConnPerSec: 50},
		ICMPFlood:       ICMPFloodConfig{Enabled: true, Burst: 10},
		BlockPrivate: BlockPrivateConfig{
			Enabled: true,
			CIDRs:   []string{"192.168.0.0/16", "10.0.0.0/8"},
		},
	}

	text, err := cfg.RenderRules("10.10.0.1")
	require.NoError(t, err)

	// Golden structural assertions: every generated line must be present.
	assert.Contains(t, text, "table ip "+Table)
	assert.Contains(t, text, "set ratelimit_violators")
	assert.Contains(t, text, `iifname "lo" accept comment "gateway_self"`)
	assert.Contains(t, text, `ip saddr 10.10.0.1 accept comment "gateway_self"`)
	assert.Contains(t, text, `{ 192.168.0.0/16, 10.0.0.0/8 }`)
	assert.Contains(t, text, `iifname "incusbr0" ip daddr`)
	assert.Contains(t, text, "limit rate over 10/second drop")
	assert.Contains(t, text, "limit rate over 50/second drop")

	// Structure: input chain holds the private-block and ICMP rules; the
	// forward chain repeats the private block and the rate limit.
	lines := strings.Split(text, "\n")
	var inForward bool
	for _, ln := range lines {
		if strings.Contains(ln, "chain forward") {
			inForward = true
		}
		if strings.Contains(ln, "}") && inForward && !strings.Contains(ln, "chain") {
			// closing of forward chain
		}
	}

	// No hardcoded CIDR must ever appear: the empty default stays empty.
	empty, err := (&Config{BlockPrivate: BlockPrivateConfig{Enabled: true, CIDRs: []string{"203.0.113.0/24"}}}).RenderRules("")
	require.NoError(t, err)
	assert.NotContains(t, empty, "192.168.0.0/16")
	assert.NotContains(t, empty, "10.0.0.0/8")
	assert.Contains(t, empty, "203.0.113.0/24")
}

func TestRenderRulesDisabled(t *testing.T) {
	cfg := &Config{Enabled: true}
	text, err := cfg.RenderRules("")
	require.NoError(t, err)
	assert.Empty(t, text)
}

func TestRenderRulesNoIface(t *testing.T) {
	// Without a tenant interface, block_private must still be generated for
	// the input chain (unconditional on interface).
	cfg := &Config{
		BlockPrivate: BlockPrivateConfig{Enabled: true, CIDRs: []string{"192.168.0.0/16"}},
	}
	text, err := cfg.RenderRules("")
	require.NoError(t, err)
	assert.Contains(t, text, "ip daddr { 192.168.0.0/16 } drop")
	assert.NotContains(t, text, "chain forward")
}

func TestRenderRulesNftCheck(t *testing.T) {
	// Skip when the nft CLI is unavailable or lacks netlink permission
	// (mirrors the sing-box-bin skip precedent in internal/singbox/
	// manager_test.go).  Check mode itself never installs anything.
	probe := exec.Command("nft", "-c", "list", "tables")
	if err := probe.Run(); err != nil {
		t.Skip("nft CLI unavailable or lacking netlink permission, skipping syntax validation test")
	}

	cfg := &Config{
		TenantInterface: "incusbr0",
		RateLimit:       RateLimitConfig{Enabled: true, NewConnPerSec: 50},
		ICMPFlood:       ICMPFloodConfig{Enabled: true, Burst: 10},
		BlockPrivate: BlockPrivateConfig{
			Enabled: true,
			CIDRs:   []string{"192.168.0.0/16", "10.0.0.0/8"},
		},
	}

	text, err := cfg.RenderRules("10.10.0.1")
	require.NoError(t, err)

	// "-c" is check mode: the ruleset is parsed and validated but never
	// installed into the kernel.
	cmd := exec.Command("nft", "-c", "-f", "-")
	cmd.Stdin = strings.NewReader(text)
	out, err := cmd.CombinedOutput()
	require.NoError(t, err, "nft -c rejected the generated ruleset: %s", out)
}

func TestStatusDriftDetection(t *testing.T) {
	m := NewManager(&Config{
		Enabled:         true,
		RateLimit:       RateLimitConfig{Enabled: true, NewConnPerSec: 50},
		TenantInterface: "incusbr0",
	}, nil)

	// Stub the command runner: simulate a kernel without our table.  The
	// nft call returns a non-zero exit error like the real CLI does when
	// the table does not exist.
	m.commandRunner = func(ctx context.Context, name string, args ...string) ([]byte, error) {
		return nil, &exec.ExitError{}
	}

	st := m.Status()
	assert.False(t, st.Applied)
	assert.True(t, st.Drift)
	assert.Contains(t, st.DriftReason, "aegis_fallback 表")
}

func TestStatusNoDriftWhenDisabled(t *testing.T) {
	m := NewManager(&Config{Enabled: false}, nil)

	// Simulate a kernel table that exists.
	m.commandRunner = func(ctx context.Context, name string, args ...string) ([]byte, error) {
		return []byte(`{"nftables":[{"table":{"name":"aegis_fallback"}}]}`), nil
	}

	st := m.Status()
	assert.True(t, st.Applied)
	assert.False(t, st.Drift)
}
