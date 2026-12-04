#!/usr/bin/env bash
# One-time VPS hardening for the honeypot (Ubuntu 22.04/24.04). Run as root BEFORE `docker compose up`.
#  1. real admin sshd -> ADMIN_SSH_PORT, key-only, no root password login
#  2. ufw: allow 22 (honeypot) + ADMIN_SSH_PORT; dashboard stays on 127.0.0.1 (use ssh -L)
#  3. DOCKER-USER: the cowrie container (172.30.0.10) may not open NEW connections to the Internet
#  4. docker + compose plugin install, unattended upgrades
set -euo pipefail
ADMIN_SSH_PORT="${ADMIN_SSH_PORT:-22222}"
COWRIE_IP="${COWRIE_IP:-172.30.0.10}"
HONEYNET="${HONEYNET_SUBNET:-172.30.0.0/24}"

[[ $EUID -eq 0 ]] || { echo "run as root"; exit 1; }
[[ -s /root/.ssh/authorized_keys || -n "$(ls /home/*/.ssh/authorized_keys 2>/dev/null)" ]] || {
  echo "No SSH key installed — refusing to disable password auth"; exit 1; }

echo "[1/4] admin sshd -> port ${ADMIN_SSH_PORT}, key only"
cat >/etc/ssh/sshd_config.d/00-honeypot-admin.conf <<EOF
Port ${ADMIN_SSH_PORT}
PasswordAuthentication no
KbdInteractiveAuthentication no
PermitRootLogin prohibit-password
PubkeyAuthentication yes
EOF
# Ubuntu 24.04 uses socket activation
if systemctl is-active --quiet ssh.socket; then
  mkdir -p /etc/systemd/system/ssh.socket.d
  printf '[Socket]\nListenStream=\nListenStream=%s\n' "$ADMIN_SSH_PORT" >/etc/systemd/system/ssh.socket.d/override.conf
  systemctl daemon-reload && systemctl restart ssh.socket
fi
systemctl restart ssh || systemctl restart sshd

echo "[2/4] firewall"
apt-get update -qq && apt-get install -y -qq ufw unattended-upgrades ca-certificates curl >/dev/null
ufw default deny incoming
ufw default allow outgoing
ufw allow "${ADMIN_SSH_PORT}/tcp" comment 'admin ssh'
ufw allow 22/tcp comment 'cowrie honeypot'
ufw --force enable

echo "[3/4] docker"
if ! command -v docker >/dev/null; then
  curl -fsSL https://get.docker.com | sh
fi

echo "[4/4] egress isolation of the honeypot container (DOCKER-USER chain)"
iptables -N DOCKER-USER 2>/dev/null || true
iptables -C DOCKER-USER -s "$COWRIE_IP" ! -d "$HONEYNET" -m conntrack --ctstate NEW -j DROP 2>/dev/null ||
  iptables -I DOCKER-USER -s "$COWRIE_IP" ! -d "$HONEYNET" -m conntrack --ctstate NEW -j DROP
apt-get install -y -qq iptables-persistent >/dev/null && netfilter-persistent save

echo "Done. Reconnect with: ssh -p ${ADMIN_SSH_PORT} <user>@<vps>"
echo "Then: cp .env.example .env && set HONEYPOT_PORT=22 && docker compose up -d --build"
