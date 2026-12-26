package singbox

import (
	"encoding/json"
	"fmt"
	"net"
	"os"
	"path/filepath"
	"strconv"
)

// Default paths and ports.
const (
	DefaultClashAPIPort = 9090
	DefaultWARPEndpoint = "162.159.192.1:2408"
	DefaultWARPPubKey   = "bmXOC+F1FxEMF9dyiK2H5/1SUtzH0JuVo51h2wPfgyo="

	// DefaultDNSServer is the hijack target for Routing.ForceDNS: the TUN
	// interface address, where the local AdGuard DNS server listens.
	DefaultDNSServer = "172.19.0.1"

	// DefaultDoHRuleSetURL lists public DoH providers for Routing.BlockDoH.
	DefaultDoHRuleSetURL = "https://raw.githubusercontent.com/MetaCubeX/meta-rules-dat/sing/geo/geosite/category-doh.srs"
)

// DefaultSMTPPorts are the standard SMTP ports rejected when
// Routing.BlockSMTP is enabled.
var DefaultSMTPPorts = []uint16{25, 465, 587, 2525}

// WARPConfig contains WireGuard/WARP endpoint configuration.
type WARPConfig struct {
	Enabled       bool     `yaml:"enabled" json:"enabled"`
	Endpoint      string   `yaml:"endpoint" json:"endpoint"` // e.g. "162.159.192.1:2408"
	Address       []string `yaml:"address" json:"address"`   // e.g. ["172.16.0.2/32"]
	PrivateKey    string   `yaml:"private_key" json:"private_key"`
	PeerPublicKey string   `yaml:"peer_public_key" json:"peer_public_key"`
	Reserved      []uint8  `yaml:"reserved,omitempty" json:"reserved,omitempty"`
}

// RuleSetSubscription defines a remote rule-set subscription for WARP routing.
type RuleSetSubscription struct {
	Tag            string `yaml:"tag" json:"tag"`                         // Unique tag, e.g. "openai"
	Name           string `yaml:"name" json:"name"`                       // Human-friendly name, e.g. "OpenAI / ChatGPT"
	URL            string `yaml:"url" json:"url"`                         // Remote URL (.srs or .json)
	Format         string `yaml:"format" json:"format"`                   // "binary" or "source"
	Enabled        bool   `yaml:"enabled" json:"enabled"`                 // Enable toggle
	UpdateInterval string `yaml:"update_interval" json:"update_interval"` // e.g. "1d"
}

// RoutingConfig defines custom routing rules.
type RoutingConfig struct {
	WARPDomains          []string              `yaml:"warp_domains" json:"warp_domains"`
	DirectDomains        []string              `yaml:"direct_domains" json:"direct_domains"`
	RejectRuleSetPath    string                `yaml:"reject_rule_set_path" json:"reject_rule_set_path"`
	RuleSetSubscriptions []RuleSetSubscription `yaml:"rule_set_subscriptions" json:"rule_set_subscriptions"`

	// ForceDNS hijacks every plaintext port-53 flow that arrives through
	// the gateway back into the local AdGuard DNS server, so tenants cannot
	// bypass DNS filtering by pointing resolv.conf at an external resolver.
	ForceDNS bool `yaml:"force_dns" json:"force_dns"`
	// DNSServer overrides the hijack target address; empty means the TUN
	// interface address (172.19.0.1), which AdGuard must listen on.
	DNSServer string `yaml:"dns_server,omitempty" json:"dns_server,omitempty"`

	// BlockDoH rejects connections to public DoH providers by domain
	// rule-set, closing the encrypted-DNS bypass left open by ForceDNS.
	BlockDoH bool `yaml:"block_doh" json:"block_doh"`
	// DoHRuleSetURL is the remote rule-set listing public DoH endpoints.
	DoHRuleSetURL string `yaml:"doh_rule_set_url,omitempty" json:"doh_rule_set_url,omitempty"`

	// BlockBitTorrent rejects BitTorrent protocol traffic detected by
	// content sniffing.
	BlockBitTorrent bool `yaml:"block_bittorrent" json:"block_bittorrent"`

	// BlockSMTP rejects outbound SMTP connections on the given TCP ports to
	// prevent compromised clients from sending spam.
	BlockSMTP bool     `yaml:"block_smtp" json:"block_smtp"`
	SMTPPorts []uint16 `yaml:"smtp_ports" json:"smtp_ports"`
}

// Config is the main configuration struct for sing-box integration in AGH.
type Config struct {
	Enabled               bool          `yaml:"enabled" json:"enabled"`
	BinaryPath            string        `yaml:"binary_path" json:"binary_path"`
	DataDir               string        `yaml:"data_dir" json:"data_dir"`
	AutoUpdate            bool          `yaml:"auto_update" json:"auto_update"`
	UpdateInterval        string        `yaml:"update_interval" json:"update_interval"` // e.g. "24h"
	TUNEnabled            bool          `yaml:"tun_enabled" json:"tun_enabled"`
	TUNInterface          string        `yaml:"tun_interface" json:"tun_interface"`
	ClashAPIPort          uint16        `yaml:"clash_api_port" json:"clash_api_port"`
	ClashAPISecret        string        `yaml:"clash_api_secret" json:"clash_api_secret"`
	CloudflareTunnelToken string        `yaml:"cloudflare_tunnel_token" json:"cloudflare_tunnel_token"`
	WARP                  WARPConfig    `yaml:"warp" json:"warp"`
	Routing               RoutingConfig `yaml:"routing" json:"routing"`
}

// SetDefaults fills default values for missing configuration fields.
func (c *Config) SetDefaults(baseWorkDir string) {
	if c.BinaryPath == "" {
		c.BinaryPath = filepath.Join(baseWorkDir, "data", "singbox", "sing-box")
	}
	if c.DataDir == "" {
		c.DataDir = filepath.Join(baseWorkDir, "data", "singbox")
	}
	if c.TUNInterface == "" {
		c.TUNInterface = "aegis-tun"
	}
	if c.ClashAPIPort == 0 {
		c.ClashAPIPort = DefaultClashAPIPort
	}
	if c.UpdateInterval == "" {
		c.UpdateInterval = "24h"
	}
	if c.WARP.Endpoint == "" {
		c.WARP.Endpoint = DefaultWARPEndpoint
	}
	if c.WARP.PeerPublicKey == "" {
		c.WARP.PeerPublicKey = DefaultWARPPubKey
	}
	if len(c.WARP.Address) == 0 {
		c.WARP.Address = []string{"172.16.0.2/32"}
	}
	if c.Routing.RejectRuleSetPath == "" {
		c.Routing.RejectRuleSetPath = filepath.Join(c.DataDir, "adguard_block.srs")
	}
	if len(c.Routing.RuleSetSubscriptions) == 0 {
		c.Routing.RuleSetSubscriptions = []RuleSetSubscription{
			{
				Tag:            "ruleset-finance",
				Name:           "金融支付与高风控域名",
				URL:            "https://raw.githubusercontent.com/MetaCubeX/meta-rules-dat/sing/geo/geosite/category-finance.srs",
				Format:         "binary",
				Enabled:        true,
				UpdateInterval: "1d",
			},
			{
				Tag:            "ruleset-porn",
				Name:           "18+ 成人与高危风险网站",
				URL:            "https://raw.githubusercontent.com/MetaCubeX/meta-rules-dat/sing/geo/geosite/category-porn.srs",
				Format:         "binary",
				Enabled:        true,
				UpdateInterval: "1d",
			},
		}
	}
}

// SingboxJSONRoot matches sing-box's required top-level configuration.
type SingboxJSONRoot struct {
	Log          SingboxLog        `json:"log"`
	DNS          *SingboxDNS       `json:"dns,omitempty"`
	Experimental *SingboxExp       `json:"experimental,omitempty"`
	Inbounds     []SingboxInbound  `json:"inbounds"`
	Endpoints    []SingboxEndpoint `json:"endpoints,omitempty"`
	Outbounds    []SingboxOutbound `json:"outbounds"`
	Route        SingboxRoute      `json:"route"`
}

type SingboxLog struct {
	Level string `json:"level"`
}

type SingboxExp struct {
	ClashAPI *SingboxClashAPI `json:"clash_api,omitempty"`
}

type SingboxClashAPI struct {
	ExternalController string `json:"external_controller"`
	Secret             string `json:"secret,omitempty"`
}

type SingboxInbound struct {
	Type          string   `json:"type"`
	Tag           string   `json:"tag"`
	Listen        string   `json:"listen,omitempty"`
	ListenPort    uint16   `json:"listen_port,omitempty"`
	InterfaceName string   `json:"interface_name,omitempty"`
	Address       []string `json:"address,omitempty"`
	AutoRoute     bool     `json:"auto_route,omitempty"`
	AutoRedirect  bool     `json:"auto_redirect,omitempty"`
	StrictRoute   bool     `json:"strict_route,omitempty"`
	Token         string   `json:"token,omitempty"`
}

type SingboxEndpoint struct {
	Type       string        `json:"type"`
	Tag        string        `json:"tag"`
	Address    []string      `json:"address"`
	PrivateKey string        `json:"private_key"`
	Peers      []SingboxPeer `json:"peers"`
}

type SingboxPeer struct {
	Address    string   `json:"address"`
	Port       uint16   `json:"port"`
	PublicKey  string   `json:"public_key"`
	AllowedIPs []string `json:"allowed_ips"`
	Reserved   []uint8  `json:"reserved,omitempty"`
}

type SingboxOutbound struct {
	Type string `json:"type"`
	Tag  string `json:"tag"`
}

type SingboxRoute struct {
	AutoDetectInterface   bool                 `json:"auto_detect_interface,omitempty"`
	DefaultDomainResolver string               `json:"default_domain_resolver,omitempty"`
	Rules                 []SingboxRouteRule   `json:"rules"`
	RuleSet               []SingboxRuleSetItem `json:"rule_set,omitempty"`
}

type SingboxRouteRule struct {
	Action       string   `json:"action,omitempty"`
	Protocol     []string `json:"protocol,omitempty"`
	Network      string   `json:"network,omitempty"`
	Port         []uint16 `json:"port,omitempty"`
	RuleSet      string   `json:"rule_set,omitempty"`
	DomainSuffix []string `json:"domain_suffix,omitempty"`
	Outbound     string   `json:"outbound,omitempty"`
}

// SingboxDNS is the sing-box 1.12+ DNS module. hijack-dns routes port-53
// flows here; servers use the new typed format instead of the legacy
// address/detour pair.
type SingboxDNS struct {
	Servers []SingboxDNSServer `json:"servers"`
}

type SingboxDNSServer struct {
	Type   string `json:"type"`
	Tag    string `json:"tag"`
	Server string `json:"server"` // plain IP, no udp:// prefix (legacy format)
}

type SingboxRuleSetItem struct {
	Tag            string `json:"tag"`
	Type           string `json:"type"`                      // "local" or "remote"
	Format         string `json:"format"`                    // "binary" or "source"
	Path           string `json:"path,omitempty"`            // for local
	URL            string `json:"url,omitempty"`             // for remote
	DownloadDetour string `json:"download_detour,omitempty"` // "direct"
	UpdateInterval string `json:"update_interval,omitempty"` // e.g. "1d"
}

// GenerateSingboxJSON produces formatted JSON for the pinned sing-box 1.15
// series. Syntax is locked to the 1.15 schema: rule actions instead of
// legacy special outbounds, typed DNS servers instead of address/detour.
func GenerateSingboxJSON(c *Config) ([]byte, error) {
	inbounds := []SingboxInbound{}

	// Native TUN Inbound; sing-box 1.15's own TCP/IP stack is the default
	// and the old `stack` option is deprecated (removal planned for 1.17).
	if c.TUNEnabled {
		tunName := c.TUNInterface
		if tunName == "" {
			tunName = "aegis-tun"
		}
		inbounds = append(inbounds, SingboxInbound{
			Type:          "tun",
			Tag:           "tun-in",
			InterfaceName: tunName,
			Address:       []string{"172.19.0.1/30"},
			AutoRoute:     true,
			AutoRedirect:  true,
			StrictRoute:   true,
		})
	}

	if c.CloudflareTunnelToken != "" {
		inbounds = append(inbounds, SingboxInbound{
			Type:  "cloudflared",
			Tag:   "cf-tunnel",
			Token: c.CloudflareTunnelToken,
		})
	}

	root := SingboxJSONRoot{
		Log: SingboxLog{
			Level: "info",
		},
		Inbounds: inbounds,
		Outbounds: []SingboxOutbound{
			{
				Type: "direct",
				Tag:  "direct",
			},
		},
		Route: SingboxRoute{
			AutoDetectInterface: true,
			Rules: []SingboxRouteRule{
				{
					// Action sniff for TLS / HTTP domain sniffing
					Action: "sniff",
				},
			},
		},
	}

	// Force tenant DNS: hijack-dns redirects every plaintext port-53 flow
	// into the sing-box DNS module, which forwards to the local AdGuard
	// listener — tenants cannot escape the filter chain by pointing
	// resolv.conf at an external resolver.
	//
	// The DNS module is always present (hijack-dns needs a server to
	// forward to), but the port-53 route rule only exists when ForceDNS
	// is enabled; without it DNS flows to the internet directly.
	dnsServer := c.Routing.DNSServer
	if dnsServer == "" {
		dnsServer = DefaultDNSServer
	}
	root.DNS = &SingboxDNS{
		Servers: []SingboxDNSServer{
			{
				Type:   "udp",
				Tag:    "dns-adguard",
				Server: dnsServer,
			},
		},
	}
	root.Route.DefaultDomainResolver = "dns-adguard"

	if c.Routing.ForceDNS {
		root.Route.Rules = append(root.Route.Rules, SingboxRouteRule{
			Port:   []uint16{53},
			Action: "hijack-dns",
		})
	}

	if c.ClashAPIPort > 0 {
		root.Experimental = &SingboxExp{
			ClashAPI: &SingboxClashAPI{
				ExternalController: fmt.Sprintf("127.0.0.1:%d", c.ClashAPIPort),
				Secret:             c.ClashAPISecret,
			},
		}
	}

	// Outbound security hardening rules.  They are placed before all other
	// routing rules so that blocked protocols and ports take priority over
	// domain-based WARP/direct routing.
	if c.Routing.BlockBitTorrent {
		root.Route.Rules = append(root.Route.Rules, SingboxRouteRule{
			Protocol: []string{"bittorrent"},
			Action:   "reject",
		})
	}

	if c.Routing.BlockSMTP {
		ports := c.Routing.SMTPPorts
		if len(ports) == 0 {
			ports = DefaultSMTPPorts
		}
		root.Route.Rules = append(root.Route.Rules, SingboxRouteRule{
			Port:    ports,
			Network: "tcp",
			Action:  "reject",
		})
	}

	// Reject rule-set from AdGuard Home blocklist
	if c.Routing.RejectRuleSetPath != "" {
		ruleSetTag := "adguard-block"
		root.Route.RuleSet = append(root.Route.RuleSet, SingboxRuleSetItem{
			Tag:    ruleSetTag,
			Type:   "local",
			Format: "binary",
			Path:   c.Routing.RejectRuleSetPath,
		})
		root.Route.Rules = append(root.Route.Rules, SingboxRouteRule{
			RuleSet: ruleSetTag,
			Action:  "reject",
		})
	}

	// Block public DoH providers, closing the encrypted-DNS bypass that
	// ForceDNS leaves open (it only hijacks plaintext port 53).
	if c.Routing.BlockDoH {
		dohURL := c.Routing.DoHRuleSetURL
		if dohURL == "" {
			dohURL = DefaultDoHRuleSetURL
		}
		ruleSetTag := "doh-block"
		root.Route.RuleSet = append(root.Route.RuleSet, SingboxRuleSetItem{
			Tag:            ruleSetTag,
			Type:           "remote",
			Format:         "binary",
			URL:            dohURL,
			DownloadDetour: "direct",
			UpdateInterval: "1d",
		})
		root.Route.Rules = append(root.Route.Rules, SingboxRouteRule{
			RuleSet: ruleSetTag,
			Action:  "reject",
		})
	}

	// WARP endpoint
	if c.WARP.Enabled && c.WARP.PrivateKey != "" {
		host, portStr, err := net.SplitHostPort(c.WARP.Endpoint)
		if err != nil {
			host = "162.159.192.1"
			portStr = "2408"
		}
		port, _ := strconv.ParseUint(portStr, 10, 16)

		peer := SingboxPeer{
			Address:    host,
			Port:       uint16(port),
			PublicKey:  c.WARP.PeerPublicKey,
			AllowedIPs: []string{"0.0.0.0/0", "::/0"},
			Reserved:   c.WARP.Reserved,
		}

		endpoint := SingboxEndpoint{
			Type:       "wireguard",
			Tag:        "warp",
			Address:    c.WARP.Address,
			PrivateKey: c.WARP.PrivateKey,
			Peers:      []SingboxPeer{peer},
		}

		root.Endpoints = append(root.Endpoints, endpoint)

		if len(c.Routing.WARPDomains) > 0 {
			root.Route.Rules = append(root.Route.Rules, SingboxRouteRule{
				DomainSuffix: c.Routing.WARPDomains,
				Outbound:     "warp",
			})
		}

		// Process remote rule-set subscriptions (WARP routing)
		for i, sub := range c.Routing.RuleSetSubscriptions {
			if !sub.Enabled || sub.URL == "" {
				continue
			}
			tag := sub.Tag
			if tag == "" {
				tag = fmt.Sprintf("ruleset-sub-%d", i+1)
			}
			format := sub.Format
			if format == "" {
				format = "binary"
			}
			updateInterval := sub.UpdateInterval
			if updateInterval == "" {
				updateInterval = "1d"
			}

			root.Route.RuleSet = append(root.Route.RuleSet, SingboxRuleSetItem{
				Tag:            tag,
				Type:           "remote",
				Format:         format,
				URL:            sub.URL,
				DownloadDetour: "direct",
				UpdateInterval: updateInterval,
			})

			root.Route.Rules = append(root.Route.Rules, SingboxRouteRule{
				RuleSet:  tag,
				Outbound: "warp",
			})
		}
	}

	// Direct rules
	if len(c.Routing.DirectDomains) > 0 {
		root.Route.Rules = append(root.Route.Rules, SingboxRouteRule{
			DomainSuffix: c.Routing.DirectDomains,
			Outbound:     "direct",
		})
	}

	return json.MarshalIndent(root, "", "  ")
}

// WriteConfigFile renders and saves the configuration to the target JSON path.
func WriteConfigFile(c *Config, destPath string) error {
	data, err := GenerateSingboxJSON(c)
	if err != nil {
		return fmt.Errorf("rendering sing-box json: %w", err)
	}
	if err = os.MkdirAll(filepath.Dir(destPath), 0o755); err != nil {
		return fmt.Errorf("creating dir for config: %w", err)
	}
	return os.WriteFile(destPath, data, 0o644)
}
