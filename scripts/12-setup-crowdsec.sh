#!/usr/bin/env bash
set -euo pipefail

# Script 12: CrowdSec IPS Engine & nftables Firewall Bouncer
# - Installs official CrowdSec Security Engine + nftables firewall bouncer
# - Monitors SSH (journald) and Caddy reverse-proxy JSON access logs
# - Configures escalating long-term IP bans (24h -> 48h -> 72h -> ...) persisting across reboots
# - Hooks BOTH nftables 'input' (host/SSH) and 'forward' (Docker/Caddy HTTP/HTTPS) chains

SSH_PORT="${1:-${SSH_PORT:-2245}}"

echo "==> [12] Installing CrowdSec Security Engine & nftables Firewall Bouncer..."

# 1. Add official CrowdSec APT repository explicitly with signed-by keyring (no curl | bash)
if ! ls /etc/apt/sources.list.d/*crowdsec* >/dev/null 2>&1; then
    echo "==> [12] Configuring official CrowdSec APT repository (verified signed-by keyring)..."
    . /etc/os-release
    CS_DISTRO="${ID:-debian}"
    if [[ "${CS_DISTRO}" != "ubuntu" ]]; then
        CS_DISTRO="debian"
    fi
    CS_CODENAME="${VERSION_CODENAME:-bookworm}"
    install -m 0755 -d /etc/apt/keyrings
    CS_KEY_TMP="$(mktemp)"
    curl -fsSL "https://packagecloud.io/crowdsec/crowdsec/gpgkey" -o "${CS_KEY_TMP}"
    gpg --dearmor --yes -o /etc/apt/keyrings/crowdsec.gpg "${CS_KEY_TMP}"
    rm -f "${CS_KEY_TMP}"
    chmod 0644 /etc/apt/keyrings/crowdsec.gpg
    cat <<EOF > /etc/apt/sources.list.d/crowdsec_crowdsec.list
deb [signed-by=/etc/apt/keyrings/crowdsec.gpg] https://packagecloud.io/crowdsec/crowdsec/${CS_DISTRO} ${CS_CODENAME} main
EOF
fi

apt-get update -qq
# Install CrowdSec core FIRST so LAPI & /etc/crowdsec/config.yaml exist before the bouncer registers
DEBIAN_FRONTEND=noninteractive apt-get install -y -qq nftables crowdsec
DEBIAN_FRONTEND=noninteractive apt-get install -y -qq crowdsec-firewall-bouncer-nftables

# 2. Install CrowdSec hub collections for Linux, SSH, Caddy, and HTTP CVE/scanners
echo "==> [12] Installing CrowdSec collections (linux, sshd, caddy, http-cve)..."
cscli hub update >/dev/null 2>&1 || true
for col in \
    crowdsecurity/linux \
    crowdsecurity/sshd \
    crowdsecurity/caddy \
    crowdsecurity/base-http-scenarios \
    crowdsecurity/http-cve; do
    cscli collections install "${col}" >/dev/null 2>&1 || true
done
cscli parsers install crowdsecurity/whitelists >/dev/null 2>&1 || true

# 3. Configure log acquisitions (covers BOTH ssh.service AND Debian 12/13 socket-activated ssh.socket / sshd-session)
echo "==> [12] Configuring CrowdSec acquisitions for SSH (service + socket) and Caddy..."
mkdir -p /etc/crowdsec/acquis.d

cat <<'EOF' > /etc/crowdsec/acquis.d/lamo-sshd.yaml
source: journalctl
journalctl_filter:
  - "_SYSTEMD_UNIT=ssh.service"
  - "_SYSTEMD_UNIT=ssh.socket"
  - "SYSLOG_IDENTIFIER=sshd"
  - "SYSLOG_IDENTIFIER=sshd-session"
labels:
  type: syslog
EOF

cat <<'EOF' > /etc/crowdsec/acquis.d/lamo-caddy.yaml
filenames:
  - /opt/apps/gateway/logs/*-access.log
labels:
  type: caddy
EOF

# Ensure private/loopback/management CIDRs are whitelisted so poisoned logs cannot cause host self-lockout
mkdir -p /etc/crowdsec/parsers/s02-enrich
cat <<'EOF' > /etc/crowdsec/parsers/s02-enrich/lamo-private-whitelist.yaml
name: lamo/private-whitelist
description: "Prevent self-lockout and RFC1918/loopback bans from log poisoning"
whitelist:
  reason: "Private/loopback management addresses"
  cidr:
    - "127.0.0.0/8"
    - "::1/128"
    - "10.0.0.0/8"
    - "172.16.0.0/12"
    - "192.168.0.0/16"
EOF

# 4. Configure escalating long-term bans (24h base, escalating +24h per repeat offense)
echo "==> [12] Configuring persistent escalating ban profile..."
cat <<'EOF' > /etc/crowdsec/profiles.yaml
name: default_ip_remediation
filters:
 - Alert.Remediation == true && Alert.GetScope() == "Ip"
decisions:
 - type: ban
   duration: 24h
duration_expr: Sprintf('%dh', (GetDecisionsCount(Alert.GetValue()) + 1) * 24)
on_success: break
---
name: default_range_remediation
filters:
 - Alert.Remediation == true && Alert.GetScope() == "Range"
decisions:
 - type: ban
   duration: 24h
on_success: break
EOF

# Validate CrowdSec configuration syntax; fallback to static 168h if older engine lacks duration_expr
if ! crowdsec -t >/dev/null 2>&1; then
    echo "==> [12] Falling back to static 168h remediation profile..."
    cat <<'EOF' > /etc/crowdsec/profiles.yaml
name: default_ip_remediation
filters:
 - Alert.Remediation == true && Alert.GetScope() == "Ip"
decisions:
 - type: ban
   duration: 168h
on_success: break
---
name: default_range_remediation
filters:
 - Alert.Remediation == true && Alert.GetScope() == "Range"
decisions:
 - type: ban
   duration: 168h
on_success: break
EOF
    crowdsec -t
fi

# 5. Limit CrowdSec CPU/RAM priority so hosted applications always come first
echo "==> [12] Configuring low-priority CPU/RAM guardrails for CrowdSec..."
mkdir -p /etc/systemd/system/crowdsec.service.d
cat <<'EOF' > /etc/systemd/system/crowdsec.service.d/resources.conf
[Service]
Nice=15
IOSchedulingClass=best-effort
IOSchedulingPriority=7
CPUQuota=20%
MemoryHigh=160M
MemoryMax=256M
EOF

mkdir -p /etc/systemd/system/crowdsec-firewall-bouncer.service.d
cat <<'EOF' > /etc/systemd/system/crowdsec-firewall-bouncer.service.d/resources.conf
[Service]
Nice=10
CPUQuota=10%
MemoryHigh=48M
MemoryMax=96M
EOF

# 6. Ensure CrowdSec is running first, then configure & register firewall bouncer
# NOTE: Do NOT enable/start nftables.service here — Debian's default /etc/nftables.conf
# begins with `flush ruleset`, which wipes Docker's iptables-nft NAT/DNAT/MASQUERADE
# rules and Fail2ban chains on a running host. crowdsec-firewall-bouncer manages its
# own nftables tables directly via netlink without needing nftables.service.
echo "==> [12] Starting CrowdSec Security Engine..."
systemctl daemon-reload
systemctl enable crowdsec >/dev/null 2>&1 || true
systemctl restart crowdsec
sleep 2

BOUNCER_CFG="/etc/crowdsec/bouncers/crowdsec-firewall-bouncer.yaml"
if [[ -f "${BOUNCER_CFG}" ]]; then
    # Ensure a valid LAPI API key is registered for the firewall bouncer
    CURRENT_KEY=$(awk '/^api_key:/ {print $2}' "${BOUNCER_CFG}" | tr -d "\"'\r" || true)
    if [[ -z "${CURRENT_KEY}" || "${CURRENT_KEY}" == '${API_KEY}' || "${CURRENT_KEY}" == "<API_KEY>" ]]; then
        echo "==> [12] Registering firewall bouncer API key with CrowdSec LAPI..."
        cscli bouncers delete lamo-firewall-bouncer >/dev/null 2>&1 || true
        NEW_BOUNCER_KEY=$(cscli bouncers add lamo-firewall-bouncer -o raw)
        NEW_BOUNCER_KEY="${NEW_BOUNCER_KEY}" python3 - "${BOUNCER_CFG}" <<'PYEOF'
import os, sys, re
from pathlib import Path

cfg_path = Path(sys.argv[1])
key = os.environ.get("NEW_BOUNCER_KEY", "").strip()
text = cfg_path.read_text()
if re.search(r"(?m)^api_key:", text):
    text = re.sub(r"(?m)^api_key:.*$", f"api_key: {key}", text)
else:
    text = f"api_key: {key}\n" + text
cfg_path.write_text(text)
PYEOF
    fi

    echo "==> [12] Configuring nftables bouncer hooks (input + forward for Docker/Caddy)..."
    python3 - "${BOUNCER_CFG}" <<'PYEOF'
import sys, re
from pathlib import Path

cfg_path = Path(sys.argv[1])
text = cfg_path.read_text()

# Ensure mode is nftables
text = re.sub(r"(?m)^mode:\s*\S+.*$", "mode: nftables", text)

# Ensure nftables_hooks includes both input (host/SSH) and forward (Docker/Caddy)
hooks_block = "nftables_hooks:\n  - input\n  - forward\n"
if re.search(r"(?m)^nftables_hooks:", text):
    text = re.sub(r"(?m)^nftables_hooks:\s*\n(?:\s*-\s*\S+\s*\n)+", hooks_block, text)
else:
    text = text.rstrip() + "\n" + hooks_block

cfg_path.write_text(text)
PYEOF
fi

# 6. Enable and start nftables firewall bouncer
echo "==> [12] Enabling and starting CrowdSec firewall bouncer..."
systemctl enable crowdsec-firewall-bouncer >/dev/null 2>&1 || true
systemctl restart crowdsec-firewall-bouncer

echo "==> [12] CrowdSec IPS & nftables firewall bouncer active (SSH port ${SSH_PORT} + Caddy HTTP/HTTPS)."
