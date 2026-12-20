#!/usr/bin/env bash
set -euo pipefail

# Script 10: Setup Central Gateway (Caddy ALB) & Install 'bover' CLI (Es Bover)
# Must be executed as root on the server

ADMIN_USER="${1:-${ADMIN_USER:-admin}}"
BOVER_USER="bover"
APPS_DIR="/opt/apps"
GATEWAY_DIR="${APPS_DIR}/gateway"

echo "==> [10] Installing and precompiling 'bover' CLI into /usr/local/lib/bover and /usr/local/bin/bover..."
SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
mkdir -p /usr/local/lib/bover
install -m 0644 "${SCRIPT_DIR}/bover_build.py" /usr/local/lib/bover/bover_build.py
install -m 0644 "${SCRIPT_DIR}/bover_volume.py" /usr/local/lib/bover/bover_volume.py
install -m 0644 "${SCRIPT_DIR}/bover_maintenance.py" /usr/local/lib/bover/bover_maintenance.py
install -m 0644 "${SCRIPT_DIR}/bover_backup.py" /usr/local/lib/bover/bover_backup.py
cp "${SCRIPT_DIR}/bover-cli.py" /usr/local/lib/bover/bover_cli.py
install -D -m 0755 "${SCRIPT_DIR}/mount-boot-volume.sh" /usr/local/libexec/bover-mount-boot-volume
unit_dir="${SCRIPT_DIR}/templates/systemd"
if [[ ! -d "$unit_dir" ]]; then unit_dir="${SCRIPT_DIR}/../templates/systemd"; fi
install -m 0644 "${unit_dir}/bover-boot-volume@.service" /etc/systemd/system/
python3 -m compileall -f -q /usr/local/lib/bover
chmod -R 755 /usr/local/lib/bover
cat <<'EOF' > /usr/local/bin/bover
#!/usr/bin/env python3
import sys
sys.path.insert(0, "/usr/local/lib/bover")
from bover_cli import main
if __name__ == "__main__":
    main()
EOF
chmod 755 /usr/local/bin/bover
# Clean up obsolete legacy symlinks if present
rm -f /usr/local/bin/pages /usr/local/bin/lamo /usr/local/bin/appctl

echo "==> [10] Deploying Caddy Gateway ALB templates..."
mkdir -p "${GATEWAY_DIR}/conf.d" "${GATEWAY_DIR}/logs"
if [[ -d "${SCRIPT_DIR}/templates/gateway" ]]; then
    cp -r "${SCRIPT_DIR}/templates/gateway/"* "${GATEWAY_DIR}/"
elif [[ -d "${SCRIPT_DIR}/../templates/gateway" ]]; then
    cp -r "${SCRIPT_DIR}/../templates/gateway/"* "${GATEWAY_DIR}/"
fi

chown "${BOVER_USER}:${BOVER_USER}" "${GATEWAY_DIR}"
chown -R "${BOVER_USER}:${BOVER_USER}" "${GATEWAY_DIR}/conf.d"
/usr/local/bin/bover gateway-log-permissions

# Initialize gateway using the new CLI
echo "==> [10] Initializing gateway network, Caddy container and metrics timer via 'bover'..."
/usr/local/bin/bover init
chown "${BOVER_USER}:${BOVER_USER}" "${GATEWAY_DIR}/docker-compose.yml" "${GATEWAY_DIR}/Caddyfile"

echo "==> [10] 'bover' CLI, Gateway ALB and Metrics Sampler installed successfully."
/usr/local/bin/bover --help
