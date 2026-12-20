#!/usr/bin/env bash
set -euo pipefail

# Script 03: OS and Kernel Hardening
# - Sysctl network security parameters
# - Automated security updates (unattended-upgrades)
# - Fail2ban brute-force protection tuned to the custom SSH port

SSH_PORT="${1:-2245}"
RETENTION_DAYS="${2:-7}"
JOURNALD_MAX_MB="${3:-150}"

echo "==> [03] Applying kernel sysctl hardening..."
cat <<EOF > /etc/sysctl.d/99-hardening.conf
# Network hardening against spoofing, floods and route injection
net.ipv4.conf.all.rp_filter = 1
net.ipv4.conf.default.rp_filter = 1

# Ignore ICMP broadcast echo requests (Smurf attack protection)
net.ipv4.icmp_echo_ignore_broadcasts = 1

# Disable ICMP redirect acceptance (prevents route poisoning)
net.ipv4.conf.all.accept_redirects = 0
net.ipv4.conf.default.accept_redirects = 0
net.ipv6.conf.all.accept_redirects = 0
net.ipv6.conf.default.accept_redirects = 0

# Disable ICMP redirect sending
net.ipv4.conf.all.send_redirects = 0
net.ipv4.conf.default.send_redirects = 0

# Disable IP source routing
net.ipv4.conf.all.accept_source_route = 0
net.ipv4.conf.default.accept_source_route = 0
net.ipv6.conf.all.accept_source_route = 0
net.ipv6.conf.default.accept_source_route = 0

# Enable TCP SYN Cookies (mitigates SYN flood attacks)
net.ipv4.tcp_syncookies = 1

# Log martian packets (unreasonable addresses)
net.ipv4.conf.all.log_martians = 1
net.ipv4.conf.default.log_martians = 1
EOF

sysctl --system >/dev/null

echo "==> [03] Installing and configuring unattended-upgrades (automatic security updates)..."
apt-get update -qq
apt-get install -y -qq unattended-upgrades apt-listchanges fail2ban curl

cat <<EOF > /etc/apt/apt.conf.d/20auto-upgrades
APT::Periodic::Update-Package-Lists "1";
APT::Periodic::Unattended-Upgrade "1";
APT::Periodic::Download-Upgradeable-Packages "1";
APT::Periodic::AutocleanInterval "7";
EOF

# Complete unattended-upgrades configuration: covers Debian/Ubuntu security, updates, and Docker CE repo
cat <<'EOF' > /etc/apt/apt.conf.d/50unattended-upgrades
Unattended-Upgrade::Origins-Pattern {
    "origin=Debian,codename=${distro_codename}-security,label=Debian-Security";
    "origin=Debian,codename=${distro_codename}-updates";
    "origin=Debian,codename=${distro_codename}";
    "origin=Ubuntu,archive=${distro_codename}-security,label=Ubuntu";
    "origin=Ubuntu,archive=${distro_codename}-updates,label=Ubuntu";
    "origin=Docker,label=Docker CE";
    "origin=Docker";
};

Unattended-Upgrade::Package-Blacklist {
};

Unattended-Upgrade::AutoFixInterruptedDpkg "true";
Unattended-Upgrade::MinimalSteps "true";
Unattended-Upgrade::InstallOnShutdown "false";

// Clean up unused packages and old kernels to avoid disk space exhaustion
Unattended-Upgrade::Remove-Unused-Kernel-Packages "true";
Unattended-Upgrade::Remove-New-Unused-Dependencies "true";
Unattended-Upgrade::Remove-Unused-Dependencies "true";

// Automated reboot at 04:00 if kernel or core C libraries require it
Unattended-Upgrade::Automatic-Reboot "true";
Unattended-Upgrade::Automatic-Reboot-WithUsers "true";
Unattended-Upgrade::Automatic-Reboot-Time "04:00";
EOF

# Hook apt-daily-upgrade.service to trigger Bover Telegram notification upon completion
mkdir -p /etc/systemd/system/apt-daily-upgrade.service.d
cat <<'EOF' > /etc/systemd/system/apt-daily-upgrade.service.d/bover-notify.conf
[Unit]
OnSuccess=bover-upgrades-notify.service
OnFailure=bover-upgrades-notify.service
EOF

# Do NOT add 'bover' to 'adm' (keeps /var/log/sudo.log restricted to root:adm)

# Ensure systemd timer units for unattended upgrades are enabled
systemctl daemon-reload 2>/dev/null || true
systemctl enable --now unattended-upgrades apt-daily.timer apt-daily-upgrade.timer 2>/dev/null || true

echo "==> [03] Installing Trivy vulnerability scanner (pinned release with SHA-256 verification)..."
if ! command -v trivy >/dev/null 2>&1; then
    TRIVY_VERSION="0.58.1"
    ARCH="$(dpkg --print-architecture 2>/dev/null || echo amd64)"
    TRIVY_ARCH="64bit"
    if [[ "${ARCH}" == "arm64" ]]; then
        TRIVY_ARCH="ARM64"
    fi
    TRIVY_TARBALL="trivy_${TRIVY_VERSION}_Linux-${TRIVY_ARCH}.tar.gz"
    TRIVY_BASE="https://github.com/aquasecurity/trivy/releases/download/v${TRIVY_VERSION}"
    TRIVY_TMP="$(mktemp -d)"
    trap 'rm -rf "${TRIVY_TMP}"' RETURN 2>/dev/null || true
    if curl -fsSL "${TRIVY_BASE}/${TRIVY_TARBALL}" -o "${TRIVY_TMP}/${TRIVY_TARBALL}" 2>/dev/null \
        && curl -fsSL "${TRIVY_BASE}/trivy_${TRIVY_VERSION}_checksums.txt" -o "${TRIVY_TMP}/checksums.txt" 2>/dev/null; then
        EXPECTED_SHA="$(awk -v f="${TRIVY_TARBALL}" '$2 == f {print $1; exit}' "${TRIVY_TMP}/checksums.txt")"
        ACTUAL_SHA="$(sha256sum "${TRIVY_TMP}/${TRIVY_TARBALL}" | awk '{print $1}')"
        if [[ -n "${EXPECTED_SHA}" && "${EXPECTED_SHA}" == "${ACTUAL_SHA}" ]]; then
            if tar -xzf "${TRIVY_TMP}/${TRIVY_TARBALL}" -C "${TRIVY_TMP}" trivy 2>/dev/null && [[ -f "${TRIVY_TMP}/trivy" ]]; then
                install -m 0755 "${TRIVY_TMP}/trivy" /usr/local/bin/trivy
            fi
        else
            echo "WARNING: Trivy SHA-256 verification failed (expected=${EXPECTED_SHA:-none} actual=${ACTUAL_SHA:-none}); skipping install." >&2
        fi
    fi
    rm -rf "${TRIVY_TMP}"
fi

echo "==> [03] Configuring Fail2ban Telegram action and jail for SSH port ${SSH_PORT}..."
mkdir -p /etc/fail2ban/action.d
cat <<'EOF' > /etc/fail2ban/action.d/bover-telegram.conf
[Definition]
actionban = if [ -x /usr/local/bin/bover ]; then HOST="$(hostname 2>/dev/null || echo server)"; MSG=$(printf '🛡️ <b>ES BOVER · DEFENSA PERIMETRAL</b>\n<i>IP bloqueada por fuerza bruta (Fail2ban)</i>\n\n🖥️  <b>Nodo:</b> <code>%s</code>\n🎯 <b>IP Atacante:</b> <code>%s</code>\n🚪 <b>Servicio:</b> SSH (Puerto <code>%s</code>)\n❌ <b>Intentos fallidos:</b> %s intentos consecutivos\n⏳ <b>Sanción:</b> Bloqueo total durante <code>2 horas</code>\n\n<blockquote>🛡️ <b>Mitigación:</b> Tráfico descartado por iptables. Tu servidor permanece protegido.</blockquote>\n\n<i>Es Bover Guardian :: Fail2ban Shield</i>' "${HOST}" '<ip>' '<port>' '<failures>'); runuser -u bover -- /usr/local/bin/bover telegram --send "$MSG" >/dev/null 2>&1 || true; fi
actionunban =
EOF

cat <<EOF > /etc/fail2ban/jail.d/sshd-custom.conf
[sshd]
enabled = true
port = ${SSH_PORT}
mode = aggressive
maxretry = 3
findtime = 600
bantime = 7200
action = %(action_)s
         bover-telegram[port="${SSH_PORT}"]
EOF

systemctl enable fail2ban --quiet
systemctl restart fail2ban

echo "==> [03] Configuring Systemd Journald ${RETENTION_DAYS}-day log retention and ${JOURNALD_MAX_MB}M storage boundaries..."
mkdir -p /etc/systemd/journald.conf.d
cat <<EOF > /etc/systemd/journald.conf.d/99-retention.conf
[Journal]
Storage=persistent
MaxRetentionSec=${RETENTION_DAYS}day
SystemMaxUse=${JOURNALD_MAX_MB}M
RuntimeMaxUse=50M
EOF
systemctl restart systemd-journald 2>/dev/null || true

echo "==> [03] Configuring user command audit logging (syslog authpriv, no world-readable 0666 log)..."
cat <<'EOF' > /etc/profile.d/99-audit-commands.sh
# User session command audit logging to root:adm syslog/journald (authpriv)
export HISTTIMEFORMAT="%F %T "
export HISTCONTROL=""
export HISTIGNORE=""
shopt -s histappend 2>/dev/null || true

log_user_command() {
    local exit_code="$?"
    local cmd
    cmd="$(history 1 2>/dev/null | sed 's/^[ ]*[0-9]*[ ]*//')"
    if [[ -n "${cmd}" ]] && [[ "${cmd}" != "${LAST_LOGGED_CMD:-}" ]]; then
        local user_id user_uid term
        user_id="$(id -un 2>/dev/null || echo unknown)"
        user_uid="$(id -u 2>/dev/null || echo 0)"
        term="$(tty 2>/dev/null || echo notty)"
        logger -p authpriv.notice -t "user-activity" "[user=${user_id} uid=${user_uid} tty=${term} pwd=${PWD} exit=${exit_code}] ${cmd}" 2>/dev/null || true
        LAST_LOGGED_CMD="${cmd}"
    fi
}
PROMPT_COMMAND="log_user_command${PROMPT_COMMAND:+; ${PROMPT_COMMAND}}"
EOF
chmod 644 /etc/profile.d/99-audit-commands.sh
if [[ -f /var/log/user-activity.log ]]; then
    chattr -a /var/log/user-activity.log 2>/dev/null || true
    chown root:adm /var/log/user-activity.log 2>/dev/null || true
    chmod 0640 /var/log/user-activity.log
fi

echo "==> [03] Configuring Sudoers command execution audit log..."
cat <<'EOF' > /etc/sudoers.d/90-sudo-audit
# Audit all sudo commands to dedicated log file
Defaults log_year, log_host, logfile="/var/log/sudo.log"
EOF
chmod 0440 /etc/sudoers.d/90-sudo-audit
touch /var/log/sudo.log
chmod 0640 /var/log/sudo.log
chown root:adm /var/log/sudo.log 2>/dev/null || true

echo "==> [03] Configuring Logrotate for strict ${RETENTION_DAYS}-day retention on all audit logs..."
cat <<EOF > /etc/logrotate.d/user-audit
/var/log/sudo.log /var/log/user-activity.log {
    daily
    rotate ${RETENTION_DAYS}
    missingok
    notifempty
    compress
    delaycompress
    prerotate
        chattr -a /var/log/user-activity.log 2>/dev/null || true
    endscript
    postrotate
        chattr +a /var/log/user-activity.log 2>/dev/null || true
    endscript
}
EOF

echo "==> [03] Configuring out-of-band KVM / VNC console login detection and alert..."
cat <<'EOF' > /usr/local/bin/bover-console-alert
#!/usr/bin/env bash
# Managed by provisioning scripts - KVM / VNC Physical Console Intrusion Alert
set -u

PAM_TYPE="${PAM_TYPE:-}"
PAM_USER="${PAM_USER:-unknown}"
PAM_TTY="${PAM_TTY:-console}"
PAM_SERVICE="${PAM_SERVICE:-login}"
HOSTNAME="$(hostname 2>/dev/null || echo server)"

# Only trigger on opening a console session
if [ "${PAM_TYPE}" != "open_session" ]; then
    exit 0
fi

# Log the event locally
logger -p authpriv.warning -t "console-auth-check" "Out-of-band console login: user=${PAM_USER} tty=${PAM_TTY} service=${PAM_SERVICE}"

ALERT_MSG="🛡️ <b>ES BOVER · ACCESO FUERA DE BANDA</b>
<i>Sesión abierta en consola física / KVM</i>

🖥️  <b>Nodo:</b> <code>${HOSTNAME}</code>
👤 <b>Usuario:</b> <code>${PAM_USER}</code>
📺 <b>Terminal:</b> <code>${PAM_TTY}</code> (KVM Virtual Display)
⚙️ <b>Servicio:</b> <code>${PAM_SERVICE}</code> (PAM Local Console)
⏱️ <b>Fecha:</b> <code>$(date '+%Y-%m-%d %H:%M:%S %Z')</code>

<blockquote>🛑 <b>Atención:</b> Se ha iniciado sesión mediante la consola web del panel del proveedor (KVM/VNC). Si no has sido tú, cambia la contraseña del panel inmediatamente.</blockquote>

<i>Es Bover Guardian :: Hardware Hook</i>"

if [ -x /usr/local/bin/bover ]; then
    sudo -u bover /usr/local/bin/bover telegram --send "${ALERT_MSG}" >/dev/null 2>&1 || true
fi
EOF
chmod 0755 /usr/local/bin/bover-console-alert
chown root:root /usr/local/bin/bover-console-alert

# Add to /etc/pam.d/login if not already present
if ! grep -q "bover-console-alert" /etc/pam.d/login 2>/dev/null; then
    echo "session optional pam_exec.so /usr/local/bin/bover-console-alert" >> /etc/pam.d/login
fi

echo "==> [03] System hardening and user audit logging complete."
