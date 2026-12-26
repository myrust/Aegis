#!/usr/bin/env bash
#
# tproxy-incus.sh: Setup nftables TProxy and DNS redirect for Incus containers to sing-box & AdGuard Home.
#
set -euo pipefail

INCUS_INTF="${1:-incusbr0}"
TPROXY_PORT="${2:-7895}"
AGH_DNS_IP="${3:-10.10.0.1}"
TPROXY_MARK="0x1"
TPROXY_TABLE="100"

echo "[*] Setting up policy routing for sing-box TProxy..."
ip -4 rule del fwmark "${TPROXY_MARK}" table "${TPROXY_TABLE}" 2>/dev/null || true
ip -4 rule add fwmark "${TPROXY_MARK}" table "${TPROXY_TABLE}"
ip -4 route flush table "${TPROXY_TABLE}" || true
ip -4 route add local default dev lo table "${TPROXY_TABLE}"

echo "[*] Applying nftables rules for interface: ${INCUS_INTF}..."
nft -f - <<EOF
table ip agh_singbox {
    chain prerouting {
        type filter hook prerouting priority mangle; policy accept;

        # 1. Ignore loopback and local multicast/broadcast
        iif "lo" accept
        fib daddr type local accept
        ip daddr { 224.0.0.0/4, 255.255.255.255 } accept

        # 2. Redirect port 53 DNS from containers directly to AdGuard Home
        iif "${INCUS_INTF}" udp dport 53 dnat to ${AGH_DNS_IP}:53
        iif "${INCUS_INTF}" tcp dport 53 dnat to ${AGH_DNS_IP}:53

        # 3. Skip already redirected DNS or host traffic
        udp dport 53 accept
        tcp dport 53 accept
        ip daddr ${AGH_DNS_IP} accept

        # 4. TProxy all other container TCP/UDP traffic to sing-box
        iif "${INCUS_INTF}" meta l4proto { tcp, udp } tproxy to :${TPROXY_PORT} meta mark set ${TPROXY_MARK} accept
    }
}
EOF

echo "[+] Successfully configured TProxy on ${INCUS_INTF} -> sing-box (:${TPROXY_PORT}) & DNS -> AGH (${AGH_DNS_IP}:53)"
