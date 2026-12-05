#!/usr/bin/env bash
set -euo pipefail

# Script 04: Install Container Engine (Docker CE or Podman)
# - If docker: Adds official Docker CE repository and plugins, installs daemon & CLI
# - If podman: Installs podman, podman-compose, podman-docker (compat wrapper & socket)
# - Adds admin user to docker group

ADMIN_USER="${1:-${ADMIN_USER:-admin}}"
CONTAINER_RUNTIME="${2:-${CONTAINER_RUNTIME:-docker}}"
CONTAINER_RUNTIME="$(echo "${CONTAINER_RUNTIME}" | tr '[:upper:]' '[:lower:]')"

if [[ "${CONTAINER_RUNTIME}" == "podman" ]]; then
    if command -v podman >/dev/null 2>&1 && systemctl is-active --quiet podman.socket; then
        echo "==> [04] Podman is already installed and socket is active. Ensuring group membership and skipping reinstall."
        if ! getent group docker >/dev/null 2>&1; then
            groupadd -r docker
        fi
        usermod -aG docker "${ADMIN_USER}"
        podman --version
        exit 0
    fi

    echo "==> [04] Installing Podman container runtime and Compose / Docker compatibility..."
    apt-get update -qq
    apt-get install -y -qq podman podman-compose podman-docker uidmap dbus-user-session acl

    # Apply CIS-aligned Podman container runtime defaults (parity with Docker daemon.json hardening)
    mkdir -p /etc/containers/containers.conf.d
    cat <<'EOF' > /etc/containers/containers.conf.d/99-lamo-hardening.conf
[containers]
no_new_privileges = true
pids_limit = 256
log_size_max = 10485760
EOF
    chmod 0644 /etc/containers/containers.conf.d/99-lamo-hardening.conf

    # Ensure system-wide podman socket is enabled (provides Docker-compatible API socket at /run/podman/podman.sock)
    systemctl daemon-reload
    systemctl enable --now podman.socket || true

    # Symlink /var/run/docker.sock to /run/podman/podman.sock if not present
    if [[ ! -S /var/run/docker.sock ]] && [[ -S /run/podman/podman.sock ]]; then
        ln -sf /run/podman/podman.sock /var/run/docker.sock
    fi

    # Ensure docker group exists and add admin user
    if ! getent group docker >/dev/null 2>&1; then
        groupadd -r docker
    fi
    usermod -aG docker "${ADMIN_USER}"

    echo "==> [04] Podman installation complete."
    podman --version
    if command -v docker >/dev/null 2>&1; then
        docker --version || true
    fi
else
    if command -v docker >/dev/null 2>&1 && systemctl is-active --quiet docker; then
        echo "==> [04] Docker is already installed and daemon is active. Ensuring group membership and skipping reinstall."
        usermod -aG docker "${ADMIN_USER}"
        docker --version
        docker compose version
        exit 0
    fi

    echo "==> [04] Installing Docker dependencies..."
    apt-get update -qq
    apt-get install -y -qq ca-certificates curl gnupg

    # Detect Debian/Ubuntu distro and release codename (trixie, bookworm, noble, jammy...)
    . /etc/os-release
    DISTRO_ID="${ID:-debian}"
    if [[ "${DISTRO_ID}" != "ubuntu" ]]; then
        DISTRO_ID="debian"
    fi
    DISTRO_CODENAME="${VERSION_CODENAME:-bookworm}"

    echo "==> [04] Installing official Docker GPG key and repository (${DISTRO_ID} ${DISTRO_CODENAME})..."
    install -m 0755 -d /etc/apt/keyrings
    if [[ ! -f /etc/apt/keyrings/docker.asc ]]; then
        curl -fsSL "https://download.docker.com/linux/${DISTRO_ID}/gpg" -o /etc/apt/keyrings/docker.asc
        chmod a+r /etc/apt/keyrings/docker.asc
    fi

    cat <<EOF > /etc/apt/sources.list.d/docker.list
deb [arch=$(dpkg --print-architecture) signed-by=/etc/apt/keyrings/docker.asc] https://download.docker.com/linux/${DISTRO_ID} ${DISTRO_CODENAME} stable
EOF

    # Note: If Debian testing/trixie repository isn't published yet, fallback to bookworm automatically
    if ! apt-get update -qq; then
        if [[ "${DISTRO_ID}" == "debian" ]]; then
            echo "Notice: Falling back docker repository to bookworm for Debian testing/trixie compatibility..."
            cat <<EOF > /etc/apt/sources.list.d/docker.list
deb [arch=$(dpkg --print-architecture) signed-by=/etc/apt/keyrings/docker.asc] https://download.docker.com/linux/debian bookworm stable
EOF
            apt-get update -qq
        else
            echo "ERROR: Failed to update Docker APT repository for ${DISTRO_ID} ${DISTRO_CODENAME}."
            exit 1
        fi
    fi

    echo "==> [04] Installing Docker packages..."
    apt-get install -y -qq docker-ce docker-ce-cli containerd.io docker-buildx-plugin docker-compose-plugin

    echo "==> [04] Configuring Docker daemon log rotation (max-size=10m, max-file=3)..."
    mkdir -p /etc/docker
    if [[ ! -f /etc/docker/daemon.json ]]; then
        cat <<EOF > /etc/docker/daemon.json
{
  "log-driver": "json-file",
  "log-opts": {
    "max-size": "10m",
    "max-file": "3"
  }
}
EOF
    fi

    systemctl daemon-reload
    systemctl enable --now docker

    echo "==> [04] Adding user '${ADMIN_USER}' to 'docker' group..."
    usermod -aG docker "${ADMIN_USER}"

    echo "==> [04] Docker installation complete."
    docker --version
    docker compose version
fi
