#!/bin/sh
# Runs inside the network namespace of the cowrie container (network_mode: service:cowrie).
# Allows: replies to inbound attacker connections, loopback (Docker DNS), the internal
# honeynet (llm-responder). Everything else NEW outbound is dropped and logged.
set -eu
HONEYNET="${HONEYNET_SUBNET:-172.30.0.0/24}"

apply() {
  iptables -F OUTPUT
  iptables -P OUTPUT ACCEPT
  iptables -A OUTPUT -o lo -j ACCEPT
  iptables -A OUTPUT -m conntrack --ctstate ESTABLISHED,RELATED -j ACCEPT
  iptables -A OUTPUT -d "$HONEYNET" -j ACCEPT
  iptables -A OUTPUT -m limit --limit 6/min -j LOG --log-prefix "HONEYPOT-EGRESS-DROP " || true
  iptables -A OUTPUT -j DROP
  ip6tables -P OUTPUT DROP 2>/dev/null || true
  ip6tables -A OUTPUT -o lo -j ACCEPT 2>/dev/null || true
  echo "egress-guard: outbound traffic restricted to $HONEYNET"
}

apply
# re-check periodically (rules are lost if the namespace is recreated)
while true; do
  sleep 60
  iptables -C OUTPUT -j DROP 2>/dev/null || apply
done
