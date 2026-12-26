package singbox

import (
	"encoding/json"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestGenerateSingboxJSON(t *testing.T) {
	cfg := &Config{
		Enabled:      true,
		ClashAPIPort: 9090,
		DataDir:      "/tmp",
		WARP: WARPConfig{
			Enabled:       true,
			Endpoint:      "162.159.192.1:2408",
			Address:       []string{"172.16.0.2/32"},
			PrivateKey:    "aGVsbG93b3JsZGhlbGxvd29ybGRoZWxsb3dvcmxkMTI=",
			PeerPublicKey: "bmXOC+F1FxEMF9dyiK2H5/1SUtzH0JuVo51h2wPfgyo=",
		},
		Routing: RoutingConfig{
			WARPDomains:       []string{"finance.example.com", "adult.example.com"},
			DirectDomains:     []string{"example.com"},
			RejectRuleSetPath: "/tmp/test_adguard.srs",
		},
	}

	data, err := GenerateSingboxJSON(cfg)
	require.NoError(t, err)
	assert.NotEmpty(t, data)

	var parsed map[string]any
	err = json.Unmarshal(data, &parsed)
	require.NoError(t, err)

	// Validate with sing-box binary if available
	binPath := filepath.Join("..", "..", "sing-box-bin")
	if _, statErr := os.Stat(binPath); statErr == nil {
		tmpConf := filepath.Join(t.TempDir(), "config.json")
		err = os.WriteFile(tmpConf, data, 0o644)
		require.NoError(t, err)

		cmd := exec.Command(binPath, "check", "-c", tmpConf)
		output, checkErr := cmd.CombinedOutput()
		assert.NoError(t, checkErr, "sing-box check output: %s", string(output))
	}
}

func TestGenerateSingboxJSONSecurityRules(t *testing.T) {
	baseCfg := func() *Config {
		return &Config{
			Enabled:      true,
			ClashAPIPort: 9090,
			DataDir:      "/tmp",
			Routing: RoutingConfig{
				WARPDomains:       []string{"warp.example.com"},
				DirectDomains:     []string{"direct.example.com"},
				RejectRuleSetPath: "/tmp/test_adguard.srs",
			},
		}
	}

	t.Run("both_disabled", func(t *testing.T) {
		data, err := GenerateSingboxJSON(baseCfg())
		require.NoError(t, err)

		var root struct {
			DNS   *json.RawMessage `json:"dns"`
			Route struct {
				Rules []map[string]any `json:"rules"`
			} `json:"route"`
		}
		require.NoError(t, json.Unmarshal(data, &root))

		for _, rule := range root.Route.Rules {
			assert.NotContains(t, rule, "protocol")
			assert.NotContains(t, rule, "network")
		}

		// DNS module is always present (typed server format, 1.12+), and
		// without ForceDNS there is no port-53 hijack rule at all.
		assert.NotNil(t, root.DNS)
		assert.NotContains(t, root.Route.Rules, map[string]any{
			"port":   []any{float64(53)},
			"action": "hijack-dns",
		})
	})

	t.Run("bittorrent_enabled", func(t *testing.T) {
		cfg := baseCfg()
		cfg.Routing.BlockBitTorrent = true

		data, err := GenerateSingboxJSON(cfg)
		require.NoError(t, err)

		var root struct {
			Route struct {
				Rules []map[string]any `json:"rules"`
			} `json:"route"`
		}
		require.NoError(t, json.Unmarshal(data, &root))

		found := assert.Contains(t, root.Route.Rules, map[string]any{
			"protocol": []any{"bittorrent"},
			"action":   "reject",
		})
		if found {
			// The reject rule must precede domain-based routing rules so that
			// it takes priority.
			btIdx := slices.IndexFunc(root.Route.Rules, func(rule map[string]any) bool {
				_, ok := rule["protocol"]
				return ok
			})
			warpIdx := slices.IndexFunc(root.Route.Rules, func(rule map[string]any) bool {
				_, ok := rule["domain_suffix"]
				return ok
			})
			assert.True(t, btIdx < warpIdx, "bittorrent reject must precede domain routing")
		}
	})

	t.Run("smtp_enabled_default_ports", func(t *testing.T) {
		cfg := baseCfg()
		cfg.Routing.BlockSMTP = true

		data, err := GenerateSingboxJSON(cfg)
		require.NoError(t, err)

		var root struct {
			Route struct {
				Rules []map[string]any `json:"rules"`
			} `json:"route"`
		}
		require.NoError(t, json.Unmarshal(data, &root))

		assert.Contains(t, root.Route.Rules, map[string]any{
			"port":    []any{float64(25), float64(465), float64(587), float64(2525)},
			"network": "tcp",
			"action":  "reject",
		})
	})

	t.Run("smtp_enabled_custom_ports", func(t *testing.T) {
		cfg := baseCfg()
		cfg.Routing.BlockSMTP = true
		cfg.Routing.SMTPPorts = []uint16{25, 587}

		data, err := GenerateSingboxJSON(cfg)
		require.NoError(t, err)

		var root struct {
			Route struct {
				Rules []map[string]any `json:"rules"`
			} `json:"route"`
		}
		require.NoError(t, json.Unmarshal(data, &root))

		assert.Contains(t, root.Route.Rules, map[string]any{
			"port":    []any{float64(25), float64(587)},
			"network": "tcp",
			"action":  "reject",
		})
	})

	t.Run("reject_rules_use_actions_not_outbound", func(t *testing.T) {
		cfg := baseCfg()
		cfg.Routing.BlockDoH = true

		data, err := GenerateSingboxJSON(cfg)
		require.NoError(t, err)

		var root struct {
			Outbounds []map[string]any `json:"outbounds"`
			Route     struct {
				Rules []map[string]any `json:"rules"`
			} `json:"route"`
		}
		require.NoError(t, json.Unmarshal(data, &root))

		// 1.11+: the block outbound is gone; every reject rule uses the
		// reject action instead of referencing an outbound.
		for _, ob := range root.Outbounds {
			assert.NotEqual(t, "block", ob["type"])
		}
		for _, rule := range root.Route.Rules {
			if outbound, ok := rule["outbound"]; ok {
				assert.NotEqual(t, "reject", outbound, "reject rules must use action, not outbound")
			}
		}
	})

	t.Run("singbox_115_check", func(t *testing.T) {
		binPath := os.Getenv("SINGBOX_TEST_BINARY")
		if binPath == "" {
			binPath = "/tmp/sing-box-1.15.0-alpha.13-linux-arm64/sing-box"
		}
		if _, err := os.Stat(binPath); err != nil {
			t.Skipf("sing-box binary not available at %s, skipping real validation", binPath)
		}

		// sing-box check loads local rule-sets, so give the adguard-block
		// reference a real (tiny) compiled rule-set file.
		srsFile := filepath.Join(t.TempDir(), "adguard.srs")
		srsJSON := `{"version":1,"rules":[{"domain_suffix":["ads.example.com"]}]}`
		srcFile := filepath.Join(t.TempDir(), "adguard.json")
		require.NoError(t, os.WriteFile(srcFile, []byte(srsJSON), 0o644))
		cmd := exec.Command(binPath, "rule-set", "compile", "-o", srsFile, srcFile)
		out, err := cmd.CombinedOutput()
		require.NoError(t, err, "compiling test rule-set: %s", out)

		withSrs := func() *Config {
			cfg := baseCfg()
			cfg.Routing.RejectRuleSetPath = srsFile
			return cfg
		}

		configs := map[string]*Config{
			"tun_forcedns_doh_smtp": func() *Config {
				cfg := withSrs()
				cfg.TUNEnabled = true
				cfg.Routing.ForceDNS = true
				cfg.Routing.BlockDoH = true
				cfg.Routing.BlockBitTorrent = true
				cfg.Routing.BlockSMTP = true
				return cfg
			}(),
			"minimal_no_features": withSrs(),
			"cloudflared_tunnel": func() *Config {
				cfg := withSrs()
				// Must be base64(JSON) — the inbound decodes the token.
				cfg.CloudflareTunnelToken = "eyJhIjoiYWVnaXMiLCJ0IjoiMTIzZTQ1NjctZTg5Yi0xMmQzLWE0NTYtNDI2NjE0MTc0MDAwIiwicyI6ImMyVmpjbVYwTFhObFkzSmxkQzF6WldOeVpYUT0ifQ=="
				return cfg
			}(),
			"warp_endpoint": func() *Config {
				cfg := withSrs()
				cfg.WARP = WARPConfig{
					Enabled:       true,
					Endpoint:      "162.159.192.1:2408",
					PrivateKey:    "aGVsbG8gd29ybGQgaGVsbG8gd29ybGQgaGVsbG8=",
					PeerPublicKey: "bmXOC+F1FxEMF9dyiK2H5/1SUtzH0JuVo51h2wPfgyo=",
					Address:       []string{"172.16.0.2/32"},
				}
				return cfg
			}(),
		}

		for name, cfg := range configs {
			t.Run(name, func(t *testing.T) {
				data, err := GenerateSingboxJSON(cfg)
				require.NoError(t, err)

				tmpFile := filepath.Join(t.TempDir(), "config.json")
				require.NoError(t, os.WriteFile(tmpFile, data, 0o644))

				cmd := exec.Command(binPath, "check", "-c", tmpFile)
				out, err := cmd.CombinedOutput()
				require.NoError(t, err, "sing-box 1.15 check failed:\n%s", out)
			})
		}
	})

	t.Run("force_dns_enabled", func(t *testing.T) {
		cfg := baseCfg()
		cfg.Routing.ForceDNS = true

		data, err := GenerateSingboxJSON(cfg)
		require.NoError(t, err)

		var root struct {
			DNS struct {
				Servers []map[string]any `json:"servers"`
			} `json:"dns"`
			Route struct {
				DefaultDomainResolver string           `json:"default_domain_resolver"`
				Rules                 []map[string]any `json:"rules"`
			} `json:"route"`
		}
		require.NoError(t, json.Unmarshal(data, &root))

		// hijack-dns feeds the sing-box DNS module, which forwards to the
		// AdGuard listener; no per-rule override in the 1.15 action schema.
		assert.Contains(t, root.Route.Rules, map[string]any{
			"port":   []any{float64(53)},
			"action": "hijack-dns",
		})
		assert.Equal(t, "dns-adguard", root.Route.DefaultDomainResolver)
		assert.Contains(t, root.DNS.Servers, map[string]any{
			"type":   "udp",
			"tag":    "dns-adguard",
			"server": "172.19.0.1",
		})
	})

	t.Run("force_dns_custom_server", func(t *testing.T) {
		cfg := baseCfg()
		cfg.Routing.ForceDNS = true
		cfg.Routing.DNSServer = "192.0.2.10"

		data, err := GenerateSingboxJSON(cfg)
		require.NoError(t, err)

		var root struct {
			DNS struct {
				Servers []map[string]any `json:"servers"`
			} `json:"dns"`
		}
		require.NoError(t, json.Unmarshal(data, &root))

		assert.Contains(t, root.DNS.Servers, map[string]any{
			"type":   "udp",
			"tag":    "dns-adguard",
			"server": "192.0.2.10",
		})
	})

	t.Run("block_doh_enabled", func(t *testing.T) {
		cfg := baseCfg()
		cfg.Routing.BlockDoH = true

		data, err := GenerateSingboxJSON(cfg)
		require.NoError(t, err)

		var root struct {
			Route struct {
				Rules   []map[string]any `json:"rules"`
				RuleSet []map[string]any `json:"rule_set"`
			} `json:"route"`
		}
		require.NoError(t, json.Unmarshal(data, &root))

		assert.Contains(t, root.Route.RuleSet, map[string]any{
			"tag":             "doh-block",
			"type":            "remote",
			"format":          "binary",
			"url":             DefaultDoHRuleSetURL,
			"download_detour": "direct",
			"update_interval": "1d",
		})
		assert.Contains(t, root.Route.Rules, map[string]any{
			"rule_set": "doh-block",
			"action":   "reject",
		})
	})

	t.Run("tun_inbound_no_tproxy", func(t *testing.T) {
		cfg := baseCfg()
		cfg.TUNEnabled = true

		data, err := GenerateSingboxJSON(cfg)
		require.NoError(t, err)

		var root struct {
			Inbounds []map[string]any `json:"inbounds"`
		}
		require.NoError(t, json.Unmarshal(data, &root))

		types := make([]string, 0, len(root.Inbounds))
		for _, in := range root.Inbounds {
			types = append(types, in["type"].(string))
		}
		assert.Contains(t, types, "tun")
		assert.NotContains(t, types, "tproxy")
	})
}
