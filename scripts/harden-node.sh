#!/usr/bin/env bash
set -euo pipefail

# harden-node.sh — Zero-downtime, idempotent host-hardening migration for existing deployed lamo nodes.
# Invoked by: ./lamo [-n <node>] node harden [--dry-run]
# Safely migrates MOTD, sudoers, multi-tenant ACLs, bover/adm/git hygiene, audit logs,
# SSH PAM alert, CrowdSec ssh.socket, Docker/Podman CIS config, S3 vault encryption, and systemd units
# WITHOUT restarting running application containers.

ADMIN_USER="${1:-admin}"
DRY_RUN="${2:-0}"

CHANGED=0
SKIPPED=0

log_action() {
    if [[ "${DRY_RUN}" == "1" ]]; then
        echo "  [DRY-RUN] WOULD: $1"
    else
        echo "  [APPLY]   $1"
    fi
    CHANGED=$((CHANGED + 1))
}

log_ok() {
    echo "  [OK]      $1"
    SKIPPED=$((SKIPPED + 1))
}

echo "=================================================================="
if [[ "${DRY_RUN}" == "1" ]]; then
    echo " ==> LAMO NODE HARDEN (DRY-RUN — no changes will be written)"
else
    echo " ==> LAMO NODE HARDEN (zero-downtime host migration)"
fi
echo "=================================================================="

# 1. MOTD: eliminate root sourcing of bover-writable /opt/apps/.docker-summary.env
MOTD_FILE="/etc/update-motd.d/10-sysinfo"
if [[ -f "${MOTD_FILE}" ]] && grep -qE '^\s*\.\s+/opt/apps/\.docker-summary\.env' "${MOTD_FILE}"; then
    log_action "Replace unsafe '. /opt/apps/.docker-summary.env' sourcing in ${MOTD_FILE} with numeric parser"
    if [[ "${DRY_RUN}" != "1" ]]; then
        python3 - "${MOTD_FILE}" <<'PYEOF'
import re, sys
from pathlib import Path
p = Path(sys.argv[1])
text = p.read_text()
old_block = re.compile(
    r'if \[ -r /opt/apps/\.docker-summary\.env \]; then\s*\n\s*\.\s+/opt/apps/\.docker-summary\.env\s*\n\s*DOCKER_INFO="[^"]*"',
    re.MULTILINE,
)
new_block = '''if [ -f /opt/apps/.docker-summary.env ] && [ ! -L /opt/apps/.docker-summary.env ]; then
    RUNNING_CONTAINERS=0
    TOTAL_CONTAINERS=0
    while IFS='=' read -r k v; do
        case "$k" in
            RUNNING_CONTAINERS) [[ "$v" =~ ^[0-9]+$ ]] && RUNNING_CONTAINERS="$v" ;;
            TOTAL_CONTAINERS)   [[ "$v" =~ ^[0-9]+$ ]] && TOTAL_CONTAINERS="$v" ;;
        esac
    done < /opt/apps/.docker-summary.env
    DOCKER_INFO="${C_GREEN}${RUNNING_CONTAINERS} running${C_RESET} (${TOTAL_CONTAINERS} total)"'''
updated, count = old_block.subn(new_block, text, count=1)
if count:
    p.write_text(updated)
PYEOF
    fi
else
    log_ok "MOTD ${MOTD_FILE} does not source .docker-summary.env"
fi

# 2. Sudoers: replace bover-app@* wildcard with /usr/local/bin/bover-helper ONLY after helper supports systemctl
SUDOERS_BOVER="/etc/sudoers.d/92-bover-privileges"
if [[ -f "${SUDOERS_BOVER}" ]] && grep -q "bover-app@\*" "${SUDOERS_BOVER}"; then
    if [[ -x /usr/local/bin/bover-helper ]] && grep -q 'ACTION.*==.*"systemctl"' /usr/local/bin/bover-helper; then
        log_action "Tighten ${SUDOERS_BOVER} (remove bover-app@* wildcards; delegate exclusively via bover-helper)"
        if [[ "${DRY_RUN}" != "1" ]]; then
            TMP_S="$(mktemp /etc/sudoers.d/.92-bover.XXXXXX)"
            cat <<'EOF' > "${TMP_S}"
# Principle of least privilege: bover delegates app users, permissions, and bover-app@ units exclusively via bover-helper
bover ALL=(root) NOPASSWD: /usr/local/bin/bover-helper
EOF
            chmod 0440 "${TMP_S}"
            visudo -cf "${TMP_S}" >/dev/null
            mv -f "${TMP_S}" "${SUDOERS_BOVER}"
        fi
    else
        echo "  [WARN]    Skipping sudoers tightening: run './lamo node update' first so /usr/local/bin/bover-helper supports 'systemctl'."
    fi
else
    log_ok "Sudoers ${SUDOERS_BOVER} already free of bover-app@* wildcards"
fi

# 3. Multi-tenant isolation: remove app_* from group bover, apply POSIX ACLs on /data, protect /opt/apps/backups & stats.db
if ! command -v setfacl >/dev/null 2>&1; then
    log_action "Install 'acl' package (setfacl) for per-app /data POSIX ACL isolation"
    if [[ "${DRY_RUN}" != "1" ]]; then
        apt-get update -qq >/dev/null 2>&1 || true
        DEBIAN_FRONTEND=noninteractive apt-get install -y -qq acl >/dev/null 2>&1 || true
    fi
fi

if [[ -d /opt/apps/backups ]] && [[ "$(stat -c '%a' /opt/apps/backups 2>/dev/null || echo 700)" != "700" ]]; then
    log_action "Restrict /opt/apps/backups directory permissions to 0700 (bover:bover)"
    if [[ "${DRY_RUN}" != "1" ]]; then
        chmod 0700 /opt/apps/backups
        find /opt/apps/backups -xdev -type f ! -type l -exec chmod 0600 -- {} + 2>/dev/null || true
    fi
else
    log_ok "/opt/apps/backups permissions already 0700"
fi

if [[ -f /opt/apps/stats.db ]] && [[ "$(stat -c '%a' /opt/apps/stats.db 2>/dev/null || echo 600)" != "600" ]]; then
    log_action "Restrict /opt/apps/stats.db permissions to 0600 (bover:bover)"
    if [[ "${DRY_RUN}" != "1" ]]; then
        chmod 0600 /opt/apps/stats.db
    fi
else
    log_ok "/opt/apps/stats.db permissions already 0600"
fi

if [[ -d /opt/apps ]] && [[ -x /usr/local/bin/bover-helper ]] && grep -q "migrate-isolation" /usr/local/bin/bover-helper; then
    for app_cfg in /opt/apps/*/app.json; do
        [[ -f "${app_cfg}" ]] || continue
        app_name="$(basename "$(dirname "${app_cfg}")")"
        case "${app_name}" in gateway|shared|backups) continue ;; esac
        log_action "Migrate tenant isolation (remove app_* from group bover + apply /data ACL) for '${app_name}'"
        if [[ "${DRY_RUN}" != "1" ]]; then
            /usr/local/bin/bover-helper migrate-isolation "${app_name}" || true
        fi
    done
else
    log_ok "No app directories pending migrate-isolation (or helper not yet updated)"
fi

# 4. Remove bover from 'adm' group and clear global git safe.directory='*'
if id bover >/dev/null 2>&1 && id -nG bover | tr ' ' '\n' | grep -qx "adm"; then
    log_action "Remove 'bover' from 'adm' group (prevents /var/log/sudo.log disclosure)"
    if [[ "${DRY_RUN}" != "1" ]]; then
        gpasswd -d bover adm >/dev/null 2>&1 || true
    fi
else
    log_ok "'bover' is not in 'adm' group"
fi

if id bover >/dev/null 2>&1 && sudo -u bover git config --global --get-all safe.directory 2>/dev/null | grep -qx '\*'; then
    log_action "Unset global git safe.directory='*' for user 'bover'"
    if [[ "${DRY_RUN}" != "1" ]]; then
        sudo -u bover git config --global --unset-all safe.directory 2>/dev/null || true
    fi
else
    log_ok "No global git safe.directory='*' configured for 'bover'"
fi

# 5. Interactive command audit log (0666 -> syslog authpriv + 0640) & PROMPT_COMMAND preservation
if [[ -f /var/log/user-activity.log ]] && [[ "$(stat -c '%a' /var/log/user-activity.log 2>/dev/null || echo 640)" != "640" ]]; then
    log_action "Restrict /var/log/user-activity.log from world-readable/writable to 0640 root:adm"
    if [[ "${DRY_RUN}" != "1" ]]; then
        chattr -a /var/log/user-activity.log 2>/dev/null || true
        chown root:adm /var/log/user-activity.log 2>/dev/null || true
        chmod 0640 /var/log/user-activity.log
    fi
else
    log_ok "/var/log/user-activity.log permissions safe"
fi

if [[ -f /etc/profile.d/99-audit-commands.sh ]] && grep -q "/var/log/user-activity.log" /etc/profile.d/99-audit-commands.sh; then
    log_action "Update /etc/profile.d/99-audit-commands.sh to log via syslog authpriv only"
    if [[ "${DRY_RUN}" != "1" ]]; then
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
        chmod 0644 /etc/profile.d/99-audit-commands.sh
    fi
else
    log_ok "/etc/profile.d/99-audit-commands.sh already syslog-only"
fi

for rc_file in "/home/${ADMIN_USER}/.bashrc" "/root/.bashrc"; do
    if [[ -f "${rc_file}" ]] && grep -q '^PROMPT_COMMAND=set_bash_prompt$' "${rc_file}"; then
        log_action "Fix PROMPT_COMMAND overwrite in ${rc_file} so command audit stays active"
        if [[ "${DRY_RUN}" != "1" ]]; then
            python3 - "${rc_file}" <<'PYEOF'
import sys
from pathlib import Path
p = Path(sys.argv[1])
text = p.read_text()
text = text.replace(
    'PROMPT_COMMAND=set_bash_prompt',
    'case ";${PROMPT_COMMAND:-};" in *";set_bash_prompt;"*) ;; *) PROMPT_COMMAND="${PROMPT_COMMAND:+${PROMPT_COMMAND}; }set_bash_prompt" ;; esac',
)
p.write_text(text)
PYEOF
        fi
    fi
done

# 6. SSH: PermitUserRC no + PAM pam_exec SSH intrusion alert (validated with sshd -t)
SSH_CHANGED=0
for ssh_cfg in /etc/ssh/sshd_config.d/99-hardening.conf /etc/ssh/sshd_config.d/99-cis-hardening.conf; do
    if [[ -f "${ssh_cfg}" ]] && ! grep -qiE '^\s*PermitUserRC\s+no' "${ssh_cfg}"; then
        log_action "Add 'PermitUserRC no' to ${ssh_cfg}"
        SSH_CHANGED=1
        if [[ "${DRY_RUN}" != "1" ]]; then
            echo "PermitUserRC no" >> "${ssh_cfg}"
        fi
    fi
done
if [[ -f /etc/pam.d/sshd ]] && [[ -x /usr/local/bin/bover-ssh-alert ]]; then
    if ! grep -q '_PID=' /usr/local/bin/bover-ssh-alert 2>/dev/null || ! grep -q 'PAM_TYPE' /usr/local/bin/bover-ssh-alert 2>/dev/null; then
        log_action "Update /usr/local/bin/bover-ssh-alert for PAM open_session and sshd PID fingerprint verification"
        if [[ "${DRY_RUN}" != "1" ]]; then
            cat <<'EOF' > /usr/local/bin/bover-ssh-alert
#!/usr/bin/env bash
# Managed by provisioning scripts - Smart SSH Intrusion Alert Hook (invoked via pam_exec as root)
set -u

# When invoked via pam_exec, only alert on session open (ignore close_session)
if [ -n "${PAM_TYPE:-}" ] && [ "${PAM_TYPE}" != "open_session" ]; then
    exit 0
fi

USER_NAME="${PAM_USER:-${USER:-unknown}}"
CLIENT_IP="${PAM_RHOST:-$(echo "${SSH_CONNECTION:-}" | awk '{print $1}')}"
CLIENT_PORT="$(echo "${SSH_CONNECTION:-}" | awk '{print $2}')"
HOSTNAME="$(hostname 2>/dev/null || echo "server")"

FP=""
USER_HOME="$(getent passwd "${USER_NAME}" 2>/dev/null | cut -d: -f6 || true)"
USER_KEYS="${USER_HOME:-/home/${USER_NAME}}/.ssh/authorized_keys"
TRUSTED=false

if [ -n "${SSH_USER_AUTH:-}" ] && [ -f "${SSH_USER_AUTH}" ]; then
    KEY_BLOB="$(awk '/^publickey / {print $3; exit}' "${SSH_USER_AUTH}" 2>/dev/null || true)"
    if [ -n "${KEY_BLOB}" ] && [ -f "${USER_KEYS}" ]; then
        if awk -v kb="${KEY_BLOB}" '
            /^[[:space:]]*#/ || /^[[:space:]]*$/ { next }
            {
                for (i = 1; i <= NF; i++) {
                    if ($i == kb) { found = 1; exit 0 }
                }
            }
            END { exit(found ? 0 : 1) }
        ' "${USER_KEYS}" 2>/dev/null; then
            TRUSTED=true
            FP="verified-key"
        fi
    fi
    if [ "${TRUSTED}" = "false" ]; then
        FP="$(sed 's/^publickey //' "${SSH_USER_AUTH}" 2>/dev/null | ssh-keygen -lf - 2>/dev/null | awk '{print $2}' || true)"
    fi
fi

# Under pam_exec, OpenSSH has not yet exported SSH_USER_AUTH; extract the exact
# sshd-authenticated SHA256 fingerprint logged by our parent sshd process ($PPID)
if [ "${TRUSTED}" = "false" ] && [ -z "${FP}" ] && command -v journalctl >/dev/null 2>&1; then
    ACCEPTED_LINE="$(journalctl -n 20 --no-pager "_PID=${PPID}" -o cat 2>/dev/null | grep -E "Accepted publickey for ${USER_NAME} from " | tail -n1 || true)"
    if [ -z "${ACCEPTED_LINE}" ] && [ -n "${CLIENT_IP}" ]; then
        ACCEPTED_LINE="$(journalctl --since "-10 seconds" --no-pager -t sshd -t sshd-session -o cat 2>/dev/null | grep -E "Accepted publickey for ${USER_NAME} from ${CLIENT_IP} " | tail -n1 || true)"
    fi
    if [ -n "${ACCEPTED_LINE}" ]; then
        FP="$(printf '%s\n' "${ACCEPTED_LINE}" | grep -oE 'SHA256:[A-Za-z0-9+/=]+' | tail -n1 || true)"
    fi
fi

# Compare fingerprint strictly against non-comment entries in authorized_keys
if [ "${TRUSTED}" = "false" ] && [ -n "${FP}" ] && [ -f "${USER_KEYS}" ]; then
    while IFS= read -r line || [ -n "${line}" ]; do
        line="$(echo "${line}" | sed -e 's/^[[:space:]]*//' -e 's/[[:space:]]*$//')"
        if [ -n "${line}" ]; then
            case "${line}" in
                \#*) ;; # skip comment
                *)
                    line_fp="$(printf '%s\n' "${line}" | ssh-keygen -lf - 2>/dev/null | awk '{print $2}' || true)"
                    if [ -n "${line_fp}" ] && [ "${line_fp}" = "${FP}" ]; then
                        TRUSTED=true
                        break
                    fi
                    ;;
            esac
        fi
    done < "${USER_KEYS}"
fi

logger -p authpriv.notice -t "ssh-auth-check" "user=${USER_NAME} ip=${CLIENT_IP} fp=${FP} trusted=${TRUSTED}"

if [ "${TRUSTED}" = "true" ]; then
    exit 0
fi

ALERT_MSG="🛡️ <b>ES BOVER · ALERTA DE SEGURIDAD</b>
<i>Intrusión SSH no autorizada detectada</i>

🖥️  <b>Nodo:</b> <code>${HOSTNAME}</code>
👤 <b>Usuario:</b> <code>${USER_NAME}</code>
🌐 <b>IP Origen:</b> <code>${CLIENT_IP}${CLIENT_PORT:+:${CLIENT_PORT}}</code>
🔑 <b>Huella SSH:</b> <code>${FP:-desconocida}</code>
⏱️ <b>Fecha:</b> <code>$(date '+%Y-%m-%d %H:%M:%S %Z')</code>

<blockquote>⚠️ <b>Aviso:</b> Se ha iniciado una sesión con una clave SSH ajena al registro autorizado. Comprueba las sesiones activas de inmediato.</blockquote>

<i>Es Bover Guardian :: Security Engine</i>"

if [ -x /usr/local/bin/bover ]; then
    runuser -u bover -- /usr/local/bin/bover telegram --send "${ALERT_MSG}" >/dev/null 2>&1 || true
fi
EOF
            chmod 0755 /usr/local/bin/bover-ssh-alert
            chown root:root /usr/local/bin/bover-ssh-alert
        fi
    fi
    if ! grep -q "/usr/local/bin/bover-ssh-alert" /etc/pam.d/sshd; then
        log_action "Hook /usr/local/bin/bover-ssh-alert via pam_exec in /etc/pam.d/sshd and remove /etc/ssh/sshrc"
        if [[ "${DRY_RUN}" != "1" ]]; then
            echo "session optional pam_exec.so seteuid /usr/local/bin/bover-ssh-alert" >> /etc/pam.d/sshd
            rm -f /etc/ssh/sshrc
        fi
    fi
fi
if [[ "${SSH_CHANGED}" == "1" && "${DRY_RUN}" != "1" ]]; then
    sshd -t
    systemctl reload ssh 2>/dev/null || systemctl reload sshd 2>/dev/null || true
elif [[ "${SSH_CHANGED}" == "0" ]]; then
    log_ok "SSH PermitUserRC and PAM alert configuration up to date"
fi

# 7. CrowdSec: cover ssh.socket & sshd-session + private CIDR whitelist
if [[ -d /etc/crowdsec/acquis.d ]]; then
    CS_CHANGED=0
    if [[ ! -f /etc/crowdsec/acquis.d/lamo-sshd.yaml ]] || ! grep -q "ssh.socket" /etc/crowdsec/acquis.d/lamo-sshd.yaml; then
        log_action "Update /etc/crowdsec/acquis.d/lamo-sshd.yaml to cover ssh.socket and sshd-session"
        CS_CHANGED=1
        if [[ "${DRY_RUN}" != "1" ]]; then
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
        fi
    fi
    if [[ ! -f /etc/crowdsec/parsers/s02-enrich/lamo-private-whitelist.yaml ]]; then
        log_action "Add CrowdSec private/loopback whitelist parser"
        CS_CHANGED=1
        if [[ "${DRY_RUN}" != "1" ]]; then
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
        fi
    fi
    if [[ "${CS_CHANGED}" == "1" && "${DRY_RUN}" != "1" ]]; then
        if crowdsec -t >/dev/null 2>&1; then
            systemctl reload crowdsec 2>/dev/null || systemctl restart crowdsec 2>/dev/null || true
        fi
    elif [[ "${CS_CHANGED}" == "0" ]]; then
        log_ok "CrowdSec ssh.socket acquisition and private whitelist already configured"
    fi
fi

# 8. Container runtime CIS settings (Docker atomic merge or Podman containers.conf, zero app downtime)
if command -v dockerd >/dev/null 2>&1 || [[ -d /etc/docker ]]; then
    if [[ ! -f /etc/docker/daemon.json ]] || ! grep -q '"icc": false' /etc/docker/daemon.json || [[ "$(stat -c '%a' /etc/docker/daemon.json 2>/dev/null || echo 600)" != "600" ]]; then
        log_action "Atomically merge CIS controls (icc=false, nproc ulimit, 0600) into /etc/docker/daemon.json"
        if [[ "${DRY_RUN}" != "1" ]]; then
            mkdir -p /etc/docker
            chmod 0700 /etc/docker
            TMP_DJ="$(mktemp /etc/docker/.daemon.json.XXXXXX)"
            python3 - /etc/docker/daemon.json "${TMP_DJ}" <<'PYEOF'
import json, os, sys
src, dst = sys.argv[1:3]
data = {}
if os.path.exists(src):
    try:
        with open(src) as f:
            loaded = json.load(f)
            if isinstance(loaded, dict):
                data = loaded
    except Exception:
        pass
data.setdefault("log-driver", "json-file")
data.setdefault("log-opts", {"max-size": "10m", "max-file": "3"})
data["no-new-privileges"] = True
data["live-restore"] = True
data["userland-proxy"] = False
data["icc"] = False
ulimits = data.get("default-ulimits")
if not isinstance(ulimits, dict):
    ulimits = {}
ulimits["nofile"] = {"Name": "nofile", "Hard": 64000, "Soft": 64000}
ulimits["nproc"] = {"Name": "nproc", "Hard": 4096, "Soft": 4096}
data["default-ulimits"] = ulimits
with open(dst, "w") as f:
    json.dump(data, f, indent=2)
    f.write("\n")
PYEOF
            chmod 0600 "${TMP_DJ}"
            chown root:root "${TMP_DJ}"
            mv -f "${TMP_DJ}" /etc/docker/daemon.json
            systemctl reload docker 2>/dev/null || true
        fi
    else
        log_ok "/etc/docker/daemon.json already hardened (icc=false, mode 0600)"
    fi
elif command -v podman >/dev/null 2>&1; then
    if [[ ! -f /etc/containers/containers.conf.d/99-lamo-hardening.conf ]]; then
        log_action "Install Podman hardening /etc/containers/containers.conf.d/99-lamo-hardening.conf"
        if [[ "${DRY_RUN}" != "1" ]]; then
            mkdir -p /etc/containers/containers.conf.d
            cat <<'EOF' > /etc/containers/containers.conf.d/99-lamo-hardening.conf
[containers]
no_new_privileges = true
pids_limit = 256
log_size_max = 10485760
EOF
            chmod 0644 /etc/containers/containers.conf.d/99-lamo-hardening.conf
        fi
    else
        log_ok "Podman /etc/containers/containers.conf.d/99-lamo-hardening.conf already present"
    fi
fi

# 9. Encrypt legacy plaintext /opt/apps/.vault/s3.json -> s3.enc
if [[ -f /opt/apps/.vault/s3.json ]]; then
    log_action "Encrypt legacy plaintext /opt/apps/.vault/s3.json into /opt/apps/.vault/s3.enc (0600)"
    if [[ "${DRY_RUN}" != "1" ]]; then
        sudo -u bover python3 -c "import sys; sys.path.insert(0, '/usr/local/lib/bover'); import bover_cli; ok = bover_cli.migrate_plaintext_s3_vault(); print('  [✓] S3 vault migrated to s3.enc' if ok else '  [!] S3 vault migration skipped')" || true
    fi
else
    log_ok "No plaintext /opt/apps/.vault/s3.json present"
fi

# 10. Refresh hardened systemd units (bover-audit docker.sock, bover-secrets ordering, backup MemoryMax)
if [[ -x /usr/local/bin/bover ]]; then
    log_action "Refresh hardened systemd unit files via '/usr/local/bin/bover systemd'"
    if [[ "${DRY_RUN}" != "1" ]]; then
        /usr/local/bin/bover systemd >/dev/null 2>&1 || true
    fi
fi

echo "------------------------------------------------------------------"
if [[ "${DRY_RUN}" == "1" ]]; then
    echo " DRY-RUN SUMMARY: ${CHANGED} hardening action(s) planned, ${SKIPPED} already compliant."
    echo " Run './lamo node harden' (without --dry-run) to apply safely."
else
    echo " HARDENING COMPLETE: ${CHANGED} migration(s) applied, ${SKIPPED} already compliant (0 app restarts)."
fi
echo "=================================================================="
