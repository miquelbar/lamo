#!/usr/bin/env bash
set -euo pipefail

# End-to-End Firewall + Docker Networking Regression Harness
# Verifies:
#   1. No provisioning script flushes nftables/iptables rulesets or starts nftables.service.
#   2. Docker NAT (POSTROUTING MASQUERADE + published-port DNAT), container egress DNS,
#      real `docker build` network access, and published-port HTTP ingress all work together
#      with CrowdSec-style nftables `input` + `forward` hooks active.

REPO_ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
TEST_NET="lamo-e2e-net-$$"
TEST_CONTAINER="lamo-e2e-http-$$"
TEST_IMAGE="lamo-e2e-build-$$"
TEST_NFT_TABLE="lamo_crowdsec_e2e_$$"
TEST_PORT="18889"
BUILD_DIR=""

cleanup() {
    set +e
    docker rm -f "${TEST_CONTAINER}" >/dev/null 2>&1 || true
    docker rmi -f "${TEST_IMAGE}" >/dev/null 2>&1 || true
    docker network rm "${TEST_NET}" >/dev/null 2>&1 || true
    if command -v nft >/dev/null 2>&1; then
        nft delete table ip "${TEST_NFT_TABLE}" >/dev/null 2>&1 || true
    fi
    if [[ -n "${BUILD_DIR}" && -d "${BUILD_DIR}" ]]; then
        rm -rf "${BUILD_DIR}"
    fi
}
trap cleanup EXIT

STATIC_ONLY=false
if [[ "${1:-}" == "--static-only" ]]; then
    STATIC_ONLY=true
fi

echo "==> [E2E 1/3] Static firewall-safety audit across scripts/*.sh..."
for script in "${REPO_ROOT}"/scripts/*.sh; do
    active_lines="$(grep -Ev '^[[:space:]]*#' "${script}" || true)"
    if echo "${active_lines}" | grep -Eq 'nft[[:space:]]+flush[[:space:]]+ruleset'; then
        echo "FAIL: ${script} executes 'nft flush ruleset' (would wipe Docker NAT rules)." >&2
        exit 1
    fi
    if echo "${active_lines}" | grep -Eq 'systemctl[[:space:]]+(enable|start|restart|reload)[^;&|]*\bnftables\b'; then
        echo "FAIL: ${script} manages nftables.service (Debian /etc/nftables.conf flushes Docker rules)." >&2
        exit 1
    fi
    if echo "${active_lines}" | grep -Eq 'iptables(-nft|-legacy)?[[:space:]]+(-t[[:space:]]+\S+[[:space:]]+)?(-F|--flush)\b'; then
        echo "FAIL: ${script} flushes iptables chains (would wipe Docker NAT rules)." >&2
        exit 1
    fi
done
echo "  [✓] All provisioning scripts passed static firewall-safety checks."

if [[ "${STATIC_ONLY}" == "true" ]]; then
    exit 0
fi

if [[ "$(uname -s)" != "Linux" ]]; then
    echo "==> Non-Linux host detected ($(uname -s)); skipping live kernel nftables/Docker checks."
    exit 0
fi

if ! command -v docker >/dev/null 2>&1 || ! docker info >/dev/null 2>&1; then
    echo "FAIL: Docker daemon is required for live Linux E2E verification." >&2
    exit 1
fi

if ! command -v nft >/dev/null 2>&1; then
    echo "==> Installing nftables CLI for E2E verification (without starting nftables.service)..."
    apt-get update -qq
    DEBIAN_FRONTEND=noninteractive apt-get install -y -qq nftables
fi

verify_docker_networking() {
    local phase="$1"
    echo "==> [${phase}] Verifying Docker NAT MASQUERADE + DNAT + HTTP ingress + container DNS + docker build..."

    iptables -t nat -S POSTROUTING | grep -qE -- '-j MASQUERADE\b' || {
        echo "FAIL [${phase}]: iptables -t nat POSTROUTING has no MASQUERADE rule." >&2
        exit 1
    }

    iptables -t nat -S DOCKER | grep -qE -- "--dport ${TEST_PORT}\b.*-j DNAT\b" || {
        echo "FAIL [${phase}]: iptables -t nat DOCKER missing DNAT rule for port ${TEST_PORT}." >&2
        exit 1
    }

    local body=""
    for _ in 1 2 3 4 5; do
        body="$(curl -fsS --max-time 5 "http://127.0.0.1:${TEST_PORT}/" 2>/dev/null || true)"
        if [[ "${body}" == *"lamo-e2e-ok"* ]]; then
            break
        fi
        sleep 1
    done
    if [[ "${body}" != *"lamo-e2e-ok"* ]]; then
        echo "FAIL [${phase}]: Published port HTTP ingress failed (got: '${body}')." >&2
        exit 1
    fi

    timeout 15 docker run --rm --network bridge alpine:3.21 \
        sh -c 'nslookup registry.npmjs.org >/dev/null && nslookup pypi.org >/dev/null' || {
        echo "FAIL [${phase}]: Container egress DNS lookup failed." >&2
        exit 1
    }

    timeout 45 docker build --no-cache -t "${TEST_IMAGE}" "${BUILD_DIR}" >/dev/null || {
        echo "FAIL [${phase}]: docker build failed to resolve DNS / reach internet." >&2
        exit 1
    }

    echo "  [✓] ${phase}: NAT, DNAT, HTTP ingress, container DNS, and docker build all passed."
}

echo "==> [E2E 2/3] Launching test gateway container and build context..."
docker pull -q alpine:3.21 >/dev/null
docker network create "${TEST_NET}" >/dev/null
docker run -d \
    --name "${TEST_CONTAINER}" \
    --network "${TEST_NET}" \
    -p "0.0.0.0:${TEST_PORT}:8080" \
    alpine:3.21 \
    sh -c 'while true; do printf "HTTP/1.1 200 OK\r\nContent-Length: 12\r\nConnection: close\r\n\r\nlamo-e2e-ok\n" | nc -l -p 8080; done' >/dev/null

BUILD_DIR="$(mktemp -d)"
cat <<'EOF' > "${BUILD_DIR}/Dockerfile"
FROM alpine:3.21
RUN nslookup registry.npmjs.org >/dev/null && nslookup pypi.org >/dev/null
EOF

verify_docker_networking "Baseline before CrowdSec nftables hooks"

echo "==> [E2E 3/3] Loading CrowdSec-equivalent nftables input + forward hooks (without flush ruleset)..."
nft -f - <<EOF
table ip ${TEST_NFT_TABLE} {
    set blacklist {
        type ipv4_addr
        flags timeout
        elements = { 198.51.100.99 timeout 1h }
    }

    chain crowdsec-chain-input {
        type filter hook input priority filter - 10; policy accept;
        ip saddr @blacklist drop
    }

    chain crowdsec-chain-forward {
        type filter hook forward priority filter - 10; policy accept;
        ip saddr @blacklist drop
    }
}
EOF

nft list tables | grep -q "table ip ${TEST_NFT_TABLE}" || {
    echo "FAIL: CrowdSec E2E nftables table was not loaded." >&2
    exit 1
}

verify_docker_networking "With CrowdSec nftables hooks active"

echo "✨ E2E Firewall + Docker Networking Harness PASSED!"
