// Package firewall manages host-kernel nftables fallback rules for the
// protection gateway.  All rules live in a dedicated table (aegis_fallback)
// and are applied or removed as a whole, never flushing any user-owned
// nftables state.  CIDR lists are fully user-defined; nothing is hardcoded.
package firewall

import (
	"fmt"
	"net"
	"strings"
)

// Table is the dedicated nftables table owned by aegis.  All rules generated
// by this package live inside it so that removal is a single "delete table"
// and can never affect user rules elsewhere.
const Table = "aegis_fallback"

// Rule names used as nftables comment markers for per-rule status checks.
const (
	RuleRateLimit = "rate_limit"
	RuleICMPFlood = "icmp_flood"
	RuleBlockPriv = "block_private"
	exclusionCmmt = "gateway_self"
)

// RateLimitConfig limits new connection attempts per source IP.
type RateLimitConfig struct {
	Enabled bool `yaml:"enabled" json:"enabled"`
	// NewConnPerSec is the per-tenant-IP threshold for new connections.
	NewConnPerSec int `yaml:"new_conn_per_sec" json:"new_conn_per_sec"`
}

// ICMPFloodConfig drops ICMP bursts exceeding the given rate.
type ICMPFloodConfig struct {
	Enabled bool `yaml:"enabled" json:"enabled"`
	// Burst is the maximum ICMP packets per second per source before drop.
	Burst int `yaml:"burst" json:"burst"`
}

// BlockPrivateConfig rejects tenant traffic to user-defined private CIDRs.
// The list is intentionally empty by default: operators define it from their
// own network topology.
type BlockPrivateConfig struct {
	Enabled bool `yaml:"enabled" json:"enabled"`
	// CIDRs is the user-defined list of blocked destination networks.
	CIDRs []string `yaml:"cidrs" json:"cidrs"`
}

// Config is the persisted configuration of the host fallback firewall.
type Config struct {
	Enabled bool `yaml:"enabled" json:"enabled"`
	// TenantInterface is the bridge facing the tenant VMs (e.g. incusbr0).
	TenantInterface string `yaml:"tenant_interface" json:"tenant_interface"`

	RateLimit    RateLimitConfig    `yaml:"rate_limit" json:"rate_limit"`
	ICMPFlood    ICMPFloodConfig    `yaml:"icmp_flood" json:"icmp_flood"`
	BlockPrivate BlockPrivateConfig `yaml:"block_private" json:"block_private"`
}

// Validate checks semantic constraints beyond syntax (CIDR parsing,
// thresholds, interface name).
func (c *Config) Validate() error {
	if c.TenantInterface != "" && !validIfaceName(c.TenantInterface) {
		return fmt.Errorf("invalid tenant interface name %q", c.TenantInterface)
	}

	if c.RateLimit.Enabled && c.RateLimit.NewConnPerSec <= 0 {
		return fmt.Errorf("rate limit requires new_conn_per_sec > 0")
	}

	if c.ICMPFlood.Enabled && c.ICMPFlood.Burst <= 0 {
		return fmt.Errorf("icmp flood rule requires burst > 0")
	}

	if c.BlockPrivate.Enabled {
		if len(c.BlockPrivate.CIDRs) == 0 {
			return fmt.Errorf("block_private enabled but cidrs list is empty")
		}
		for _, cidr := range c.BlockPrivate.CIDRs {
			if _, _, err := net.ParseCIDR(strings.TrimSpace(cidr)); err != nil {
				return fmt.Errorf("invalid CIDR %q: %w", cidr, err)
			}
		}
	}

	return nil
}

// validIfaceName follows Linux interface naming constraints (IFNAMSIZ-1
// chars, alphanumerics plus a small punctuation set, must not start with
// punctuation).
func validIfaceName(name string) bool {
	if name == "" || len(name) >= 16 {
		return false
	}

	for i, r := range name {
		switch {
		case r >= 'a' && r <= 'z', r >= 'A' && r <= 'Z', r >= '0' && r <= '9':
			continue
		case (r == '.' || r == '_' || r == '-') && i > 0:
			continue
		default:
			return false
		}
	}

	return true
}

// HasRules reports whether any sub-rule is enabled, i.e. whether an apply
// would install anything.
func (c *Config) HasRules() bool {
	return c.RateLimit.Enabled || c.ICMPFlood.Enabled || c.BlockPrivate.Enabled
}

// RenderRules generates the nftables ruleset text for the given config.  It
// returns an empty string when no sub-rules are enabled.  gatewaySelfIP,
// when non-empty, is inserted as an input-chain exclusion so tenants can
// still reach the gateway's own DNS/management services.
func (c *Config) RenderRules(gatewaySelfIP string) (string, error) {
	if err := c.Validate(); err != nil {
		return "", err
	}

	if !c.HasRules() {
		return "", nil
	}

	iface := c.TenantInterface

	var b strings.Builder
	b.WriteString("table ip " + Table + " {\n")

	if c.RateLimit.Enabled {
		b.WriteString("    set ratelimit_violators {\n")
		b.WriteString("        type ipv4_addr\n")
		b.WriteString("        flags dynamic,timeout\n")
		b.WriteString("        timeout 1m\n")
		b.WriteString("    }\n")
	}

	b.WriteString("    chain input {\n")
	b.WriteString("        type filter hook input priority filter; policy accept;\n")
	b.WriteString("        iifname \"lo\" accept comment \"" + exclusionCmmt + "\"\n")

	if gatewaySelfIP != "" {
		b.WriteString("        ip saddr " + gatewaySelfIP + " accept comment \"" + exclusionCmmt + "\"\n")
	}

	if c.BlockPrivate.Enabled {
		cidrSet := cidrSetLiteral(c.BlockPrivate.CIDRs)
		if iface != "" {
			b.WriteString("        iifname \"" + iface + "\" ip daddr " + cidrSet + " drop comment \"" + RuleBlockPriv + "\"\n")
		} else {
			b.WriteString("        ip daddr " + cidrSet + " drop comment \"" + RuleBlockPriv + "\"\n")
		}
	}

	if c.ICMPFlood.Enabled {
		b.WriteString("        limit rate over " + fmt.Sprint(c.ICMPFlood.Burst) + "/second drop comment \"" + RuleICMPFlood + "\"\n")
	}

	b.WriteString("    }\n")

	if iface != "" {
		b.WriteString("    chain forward {\n")
		b.WriteString("        type filter hook forward priority filter; policy accept;\n")

		if c.BlockPrivate.Enabled {
			b.WriteString("        iifname \"" + iface + "\" ip daddr " + cidrSetLiteral(c.BlockPrivate.CIDRs) + " drop comment \"" + RuleBlockPriv + "\"\n")
		}

		if c.RateLimit.Enabled {
			b.WriteString("        iifname \"" + iface + "\" ct state new limit rate over " + fmt.Sprint(c.RateLimit.NewConnPerSec) + "/second drop comment \"" + RuleRateLimit + "\"\n")
		}

		b.WriteString("    }\n")
	}

	b.WriteString("}\n")

	return b.String(), nil
}

// cidrSetLiteral formats a CIDR list as an nftables anonymous set literal,
// e.g. { 192.168.0.0/16, 10.0.0.0/8 }.
func cidrSetLiteral(cidrs []string) string {
	parts := make([]string, 0, len(cidrs))
	for _, cidr := range cidrs {
		parts = append(parts, strings.TrimSpace(cidr))
	}

	return "{ " + strings.Join(parts, ", ") + " }"
}
