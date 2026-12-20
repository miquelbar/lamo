#!/usr/bin/env python3
"""
VPS Node Provisioning State Manager & Change Tracker
Tracks step execution, calculates SHA-256 script checksums, and enables
idempotent incremental provisioning (only executing pending or changed steps).
"""

import sys
import os
import re
import json
import time
import shlex
import socket
import secrets
import hashlib
import argparse
import ipaddress
import subprocess
import urllib.parse
import urllib.request
import urllib.error
from pathlib import Path

BASE_DIR = Path(__file__).resolve().parent.parent
SCRIPTS_DIR = BASE_DIR / "scripts"
CONFIG_CANDIDATES = [
    BASE_DIR / "inventory" / "config.env",
    BASE_DIR / ".lamo" / "config.env",
    BASE_DIR / "config.env",
]
CONFIG_FILE = next((p for p in CONFIG_CANDIDATES if p.exists()), BASE_DIR / "config.env")
STATE_FILE_REMOTE = "/etc/node-state.json"
SSH_MUX_DIR = f"/tmp/ssh-mux-{os.getuid()}"


def load_config():
    """Load variables from config.env with environment variable overrides."""
    cfg = {
        "SERVER_IP": "",
        "BOOTSTRAP_USER": "root",
        "BOOTSTRAP_PORT": "22",
        "ADMIN_USER": "admin",
        "SSH_PORT": "2245",
        "SERVER_HOSTNAME": "myserver",
        "SWAP_SIZE_GB": "2",
        "NODE_NAME": "default",
        "USER_AUDIT_RETENTION_DAYS": "7",
        "JOURNALD_MAX_USE_MB": "150",
        "DOCKER_LOG_MAX_SIZE": "10m",
        "DOCKER_LOG_MAX_FILES": "3",
        "CONTAINER_RUNTIME": "docker",
    }
    if CONFIG_FILE.exists():
        with open(CONFIG_FILE, "r") as f:
            for line in f:
                line = line.strip()
                if line and not line.startswith("#") and "=" in line:
                    k, v = line.split("=", 1)
                    k = k.strip()
                    v = v.strip().strip('"').strip("'")
                    cfg[k] = v

    # Environment variables override config.env (allows lamo to target any cattle node dynamically)
    env_keys = [
        "SERVER_IP", "BOOTSTRAP_USER", "BOOTSTRAP_PORT", "ADMIN_USER",
        "SSH_PORT", "SSH_KEY", "SERVER_HOSTNAME", "SWAP_SIZE_GB", "NODE_NAME",
        "USER_AUDIT_RETENTION_DAYS", "JOURNALD_MAX_USE_MB",
        "DOCKER_LOG_MAX_SIZE", "DOCKER_LOG_MAX_FILES",
        "CONTAINER_RUNTIME",
    ]
    for key in env_keys:
        if os.environ.get(key):
            cfg[key] = os.environ[key]

    return cfg


# Definition of all provisioning steps in strict logical dependency order
ALL_STEPS = [
    {
        "id": "step-user",
        "name": "Create Admin User & Sudo",
        "script": "01-create-user.sh",
        "args": ["ADMIN_USER"],
        "bootstrap": True,
        "depends_on": [],
    },
    {
        "id": "step-ssh",
        "name": "Harden SSH Port & Key Auth",
        "script": "02-harden-ssh.sh",
        "args": ["SSH_PORT", "ADMIN_USER"],
        "bootstrap": True,
        "depends_on": ["step-user"],
    },
    {
        "id": "step-system",
        "name": "Kernel Sysctl, Fail2ban & Auto-updates",
        "script": "03-harden-system.sh",
        "args": ["SSH_PORT", "USER_AUDIT_RETENTION_DAYS", "JOURNALD_MAX_USE_MB"],
        "bootstrap": False,
        "depends_on": ["step-ssh"],
    },
    {
        "id": "step-swap",
        "name": "Swapfile Allocation & OOM Memory Policies",
        "script": "11-setup-swap-and-memory.sh",
        "args": ["SWAP_SIZE_GB"],
        "bootstrap": False,
        "depends_on": ["step-system"],
    },
    {
        "id": "step-docker",
        "name": "Container Engine (Docker / Podman)",
        "script": "04-install-docker.sh",
        "args": ["ADMIN_USER", "CONTAINER_RUNTIME"],
        "bootstrap": False,
        "depends_on": ["step-system", "step-swap"],
    },
    {
        "id": "step-app-user",
        "name": "Isolated 'bover' Daemon User & Docker Hardening",
        "script": "08-setup-app-user-and-docker-hardening.sh",
        "extra_files": ["scripts/bover-helper.sh"],
        "args": ["ADMIN_USER", "DOCKER_LOG_MAX_SIZE", "DOCKER_LOG_MAX_FILES"],
        "bootstrap": False,
        "depends_on": ["step-docker"],
    },
    {
        "id": "step-keys",
        "name": "GitHub Deploy Keys Isolation",
        "script": "05-setup-deploy-keys.sh",
        "args": ["ADMIN_USER"],
        "bootstrap": False,
        "depends_on": ["step-app-user"],
    },
    {
        "id": "step-prompt",
        "name": "Custom Prompt, MOTD Dashboard & Tools",
        "script": "06-custom-prompt-motd.sh",
        "args": ["SERVER_HOSTNAME", "ADMIN_USER"],
        "bootstrap": False,
        "depends_on": ["step-user"],
    },
    {
        "id": "step-tmux",
        "name": "Tmux Vi-Mode & Vim Setup",
        "script": "07-tmux-vim-setup.sh",
        "args": ["ADMIN_USER"],
        "bootstrap": False,
        "depends_on": ["step-user"],
    },
    {
        "id": "step-cis",
        "name": "CIS Benchmark Hardening & Post-Quantum SSH",
        "script": "09-cis-hardening.sh",
        "args": ["ADMIN_USER", "SSH_PORT"],
        "bootstrap": False,
        "depends_on": ["step-ssh", "step-system"],
    },
    {
        "id": "step-gateway",
        "name": "Caddy Gateway ALB, Bover CLI & Timers",
        "script": "10-setup-gateway-and-cli.sh",
        "extra_files": ["scripts/bover-cli.py", "scripts/bover_build.py", "scripts/bover_volume.py", "scripts/bover_maintenance.py", "scripts/bover_backup.py", "scripts/mount-boot-volume.sh",
                        "templates/gateway", "templates/systemd"],
        "args": ["ADMIN_USER"],
        "bootstrap": False,
        "depends_on": ["step-docker", "step-app-user"],
    },
    {
        "id": "step-crowdsec",
        "name": "CrowdSec IPS Engine & nftables Firewall Bouncer",
        "script": "12-setup-crowdsec.sh",
        "args": ["SSH_PORT"],
        "bootstrap": False,
        "depends_on": ["step-system", "step-gateway"],
    },
]

# Steps that mutate networking, firewall, kernel, container engine, or gateway
# and therefore trigger an automatic post-step live E2E health gate.
E2E_VERIFY_STEPS = {
    "step-system",
    "step-docker",
    "step-app-user",
    "step-cis",
    "step-gateway",
    "step-crowdsec",
}


def calculate_local_hash(step):
    """Compute SHA-256 hash of the step script and any extra files."""
    hasher = hashlib.sha256()
    main_script = SCRIPTS_DIR / step["script"]
    if not main_script.exists():
        return "missing"
    hasher.update(main_script.read_bytes())

    for extra in step.get("extra_files", []):
        extra_path = BASE_DIR / extra
        if extra_path.is_file():
            hasher.update(extra_path.read_bytes())
        elif extra_path.is_dir():
            for f in sorted(extra_path.glob("**/*")):
                if f.is_file():
                    hasher.update(f.read_bytes())

    return hasher.hexdigest()[:12]


def _ensure_ssh_mux_dir():
    """Create and verify private (0700, current-UID-owned) SSH multiplexing directory."""
    mux_path = Path(SSH_MUX_DIR)
    mux_path.mkdir(mode=0o700, parents=True, exist_ok=True)
    try:
        st = os.lstat(mux_path)
        if not os.path.isdir(mux_path) or os.path.islink(mux_path) or st.st_uid != os.getuid():
            raise RuntimeError(f"Unsafe SSH mux directory ownership/type: {mux_path}")
        if (st.st_mode & 0o777) != 0o700:
            os.chmod(mux_path, 0o700)
    except OSError:
        pass
    return str(mux_path)


def _ssh_identity_args(cfg):
    """Build optional argv list ['-i', path, '-o', 'IdentitiesOnly=yes'] for SSH/SCP."""
    key_spec = cfg.get("SSH_KEY")
    if not key_spec:
        return []
    expanded = os.path.expandvars(os.path.expanduser(str(key_spec).strip()))
    p = Path(expanded)
    if p.suffix == ".pub":
        p = p.with_suffix("")
    if p.exists():
        return ["-i", str(p), "-o", "IdentitiesOnly=yes"]
    return []


def _ssh_identity_opts(cfg):
    """Build optional -i flag string when SSH_KEY points to an existing local private key."""
    args = _ssh_identity_args(cfg)
    if not args:
        return ""
    return " ".join(shlex.quote(a) for a in args) + " "


def ssh_run(cmd, cfg, bootstrap=False, capture=True, input_str=None):
    """Execute command over SSH with connection multiplexing (shell=False) and bootstrap fallback."""
    mux_dir = _ensure_ssh_mux_dir()
    id_args = _ssh_identity_args(cfg)
    mux_args = [
        "-o", "ControlMaster=auto",
        "-o", f"ControlPath={mux_dir}/%C",
        "-o", "ControlPersist=10m",
        "-o", "ConnectTimeout=5",
        "-o", "BatchMode=yes",
        "-o", "StrictHostKeyChecking=accept-new",
        "-o", "LogLevel=ERROR",
    ]

    # Always prefer hardened port first (instant Connection Refused if not hardened yet),
    # then fallback to bootstrap port if bootstrap=True or hardened port is unreachable.
    ports_to_try = [(str(cfg["ADMIN_USER"]), str(cfg["SSH_PORT"]), False)]
    if bootstrap or (cfg.get("BOOTSTRAP_PORT") and cfg.get("BOOTSTRAP_USER")):
        boot_pair = (str(cfg["BOOTSTRAP_USER"]), str(cfg["BOOTSTRAP_PORT"]), True)
        if boot_pair[:2] != ports_to_try[0][:2]:
            ports_to_try.append(boot_pair)

    res = None
    for target_user, target_port, _is_boot in ports_to_try:
        ssh_argv = [
            "ssh",
            *mux_args,
            *id_args,
            "-p", target_port,
            f"{target_user}@{cfg['SERVER_IP']}",
            cmd,
        ]
        res = subprocess.run(
            ssh_argv,
            shell=False,
            input=input_str,
            stdout=subprocess.PIPE if capture else None,
            stderr=subprocess.PIPE if capture else None,
            text=True,
        )
        if res.returncode == 0:
            break

    if capture and res:
        return res.returncode == 0, res.stdout.strip(), res.stderr.strip()
    return (res.returncode == 0) if res else False, "", ""


def scp_upload(local_path, remote_path, cfg, bootstrap=False):
    """Upload file via SCP (shell=False) with automatic fallback between hardened and bootstrap credentials."""
    mux_dir = _ensure_ssh_mux_dir()
    id_args = _ssh_identity_args(cfg)
    mux_args = [
        "-o", "ControlMaster=auto",
        "-o", f"ControlPath={mux_dir}/%C",
        "-o", "ControlPersist=10m",
        "-o", "ConnectTimeout=5",
        "-o", "BatchMode=yes",
        "-o", "StrictHostKeyChecking=accept-new",
        "-o", "LogLevel=ERROR",
    ]

    ports_to_try = [(str(cfg["ADMIN_USER"]), str(cfg["SSH_PORT"]), False)]
    if bootstrap or (cfg.get("BOOTSTRAP_PORT") and cfg.get("BOOTSTRAP_USER")):
        boot_pair = (str(cfg["BOOTSTRAP_USER"]), str(cfg["BOOTSTRAP_PORT"]), True)
        if boot_pair[:2] != ports_to_try[0][:2]:
            ports_to_try.append(boot_pair)

    for target_user, target_port, _is_boot in ports_to_try:
        scp_argv = ["scp", *mux_args, *id_args, "-P", target_port]
        if Path(local_path).is_dir():
            scp_argv.append("-r")
        scp_argv.extend(["--", str(local_path), f"{target_user}@{cfg['SERVER_IP']}:{remote_path}"])
        res = subprocess.run(scp_argv, shell=False)
        if res.returncode == 0:
            return True

    return False


def fetch_remote_state(cfg):
    """Fetch remote /etc/node-state.json (with legacy fallback), merging auto-detected facts for missing steps."""
    admin_user = str(cfg.get("ADMIN_USER", "admin"))
    probe_code = r"""
import json, os, sys, subprocess, glob

state_file = sys.argv[1]
admin_user = sys.argv[2]
data = {}
if os.path.exists(state_file):
    try:
        with open(state_file) as f:
            data.update(json.load(f))
    except Exception:
        pass

def run(argv):
    try:
        r = subprocess.run(argv, shell=False, stdout=subprocess.PIPE, stderr=subprocess.DEVNULL, text=True)
        return r.stdout.strip() if r.returncode == 0 else ''
    except Exception:
        return ''

changed = False
home_dir = os.path.join('/home', os.path.basename(admin_user))

if 'step-user' not in data and os.path.exists(home_dir):
    data['step-user'] = {'status': 'COMPLETED', 'detected': True, 'executed_at': 'detected'}
    changed = True

if 'step-ssh' not in data and os.path.exists('/etc/ssh/sshd_config.d/99-hardening.conf'):
    data['step-ssh'] = {'status': 'COMPLETED', 'detected': True, 'executed_at': 'detected'}
    changed = True

if 'step-system' not in data and run(['systemctl', 'is-active', 'fail2ban']) == 'active':
    data['step-system'] = {'status': 'COMPLETED', 'detected': True, 'executed_at': 'detected'}
    changed = True

if 'step-docker' not in data and (run(['docker', '--version']) or run(['podman', '--version'])):
    data['step-docker'] = {'status': 'COMPLETED', 'detected': True, 'executed_at': 'detected'}
    changed = True

if 'step-keys' not in data and (
    os.path.exists(os.path.join(home_dir, '.ssh', 'config'))
    or glob.glob('/opt/apps/.ssh/id_deploy_*')
    or glob.glob(os.path.join(home_dir, '.ssh', 'id_deploy_*'))
):
    data['step-keys'] = {'status': 'COMPLETED', 'detected': True, 'executed_at': 'detected'}
    changed = True

if 'step-prompt' not in data and os.path.exists('/etc/update-motd.d/10-sysinfo'):
    data['step-prompt'] = {'status': 'COMPLETED', 'detected': True, 'executed_at': 'detected'}
    changed = True

if 'step-tmux' not in data and os.path.exists(os.path.join(home_dir, '.tmux.conf')):
    data['step-tmux'] = {'status': 'COMPLETED', 'detected': True, 'executed_at': 'detected'}
    changed = True

if 'step-app-user' not in data and (
    os.path.exists('/opt/apps')
    and (
        os.path.exists(f'/etc/sudoers.d/91-{os.path.basename(admin_user)}-as-bover')
        or os.path.exists(f'/etc/sudoers.d/91-{os.path.basename(admin_user)}-as-app')
    )
):
    data['step-app-user'] = {'status': 'COMPLETED', 'detected': True, 'executed_at': 'detected'}
    changed = True

if 'step-cis' not in data and os.path.exists('/etc/modprobe.d/cis-blacklist.conf'):
    data['step-cis'] = {'status': 'COMPLETED', 'detected': True, 'executed_at': 'detected'}
    changed = True

if 'step-swap' not in data and (os.path.exists('/swapfile') and 'swap' in run(['swapon', '--show'])):
    data['step-swap'] = {'status': 'COMPLETED', 'detected': True, 'executed_at': 'detected'}
    changed = True

if 'step-gateway' not in data and (os.path.exists('/usr/local/bin/bover') and os.path.exists('/opt/apps/gateway/docker-compose.yml')):
    data['step-gateway'] = {'status': 'COMPLETED', 'detected': True, 'executed_at': 'detected'}
    changed = True

if 'step-crowdsec' not in data and run(['systemctl', 'is-active', 'crowdsec']) == 'active' and run(['systemctl', 'is-active', 'crowdsec-firewall-bouncer']) == 'active':
    data['step-crowdsec'] = {'status': 'COMPLETED', 'detected': True, 'executed_at': 'detected'}
    changed = True

if changed:
    try:
        with open(state_file, 'w') as f:
            json.dump(data, f, indent=2)
    except Exception:
        pass

print(json.dumps(data))
"""

    remote_cmd = f"sudo python3 - {shlex.quote(STATE_FILE_REMOTE)} {shlex.quote(admin_user)}"
    ok, out, _ = ssh_run(remote_cmd, cfg, bootstrap=False, capture=True, input_str=probe_code)
    if not ok or not out:
        return {}
    try:
        return json.loads(out)
    except Exception:
        return {}


def update_remote_state(step_id, script_hash, cfg, step_args=None):
    """Record completed step, hash, and effective args into /etc/node-state.json on server."""
    now_str = time.strftime("%Y-%m-%d %H:%M:%S")
    payload = json.dumps({
        "state_file": STATE_FILE_REMOTE,
        "step_id": step_id,
        "hash": script_hash,
        "executed_at": now_str,
        "step_args": step_args,
    })
    update_code = r"""
import json, os, sys

p = json.loads(sys.argv[1])
state_file = p['state_file']
data = {}
if os.path.exists(state_file):
    try:
        with open(state_file) as f:
            data = json.load(f)
    except Exception:
        pass

record = {
    'status': 'COMPLETED',
    'hash': p['hash'],
    'executed_at': p['executed_at'],
}
if p.get('step_args') is not None:
    record['args'] = p['step_args']
data[p['step_id']] = record

tmp_file = state_file + '.tmp'
with open(tmp_file, 'w') as f:
    json.dump(data, f, indent=2)
os.replace(tmp_file, state_file)
"""
    remote_cmd = f"sudo python3 - {shlex.quote(payload)}"
    ssh_run(remote_cmd, cfg, bootstrap=False, capture=True, input_str=update_code)


def get_step_status(step, local_hash, remote_record, cfg=None):
    """Determine step state: COMPLETED, CHANGED, or PENDING."""
    if not remote_record or remote_record.get("status") != "COMPLETED":
        return "PENDING"
    remote_hash = remote_record.get("hash")
    if not remote_hash or remote_record.get("detected"):
        # Auto-detected from facts but without recorded hash -> consider completed unless forced
        return "COMPLETED (detected)"
    if remote_hash != local_hash:
        return "CHANGED"
    if cfg is not None and isinstance(remote_record.get("args"), dict):
        expected_args = {k: str(cfg.get(k, "")) for k in step.get("args", [])}
        recorded_args = {k: str(v) for k, v in remote_record["args"].items()}
        if recorded_args != expected_args:
            return "CHANGED"
    return "COMPLETED"


def is_step_completed(status):
    """Check if step status indicates completion (either hash-verified or fact-detected)."""
    return status.startswith("COMPLETED")


def show_status(cfg):
    """Display comprehensive provisioning state table."""
    print("==> Contacting server to verify provisioning state...")
    remote_state = fetch_remote_state(cfg)
    if not remote_state:
        print(f"⚠️  Could not retrieve remote state over SSH (host: {cfg['SERVER_IP']}, port: {cfg['SSH_PORT']}).")
        print("   Verify that the host is reachable and your SSH key is authorized.")

    print("")
    print("=" * 105)
    print(f" NODE PROVISIONING STATE :: Node: {cfg.get('NODE_NAME', cfg.get('SERVER_HOSTNAME', 'host'))} ({cfg.get('SERVER_IP')})")
    print("=" * 105)
    print(f"{'STEP':<15} {'SCRIPT':<38} {'STATUS':<20} {'HASH (LOC/REM)':<18} {'EXECUTED AT'}")
    print("-" * 105)

    pending_count = 0
    changed_count = 0
    completed_count = 0

    for step in ALL_STEPS:
        local_hash = calculate_local_hash(step)
        record = remote_state.get(step["id"])
        status = get_step_status(step, local_hash, record, cfg=cfg)
        remote_hash = record.get("hash", "-") if record else "-"
        executed_at = record.get("executed_at", "-") if record else "-"
        hash_disp = f"{local_hash} / {remote_hash}"

        status_disp = status
        if status == "COMPLETED" or status == "COMPLETED (detected)":
            completed_count += 1
            status_disp = f"✅ {status}"
        elif status == "CHANGED":
            changed_count += 1
            status_disp = "⚠️  CHANGED"
        else:
            pending_count += 1
            status_disp = "⏳ PENDING"

        print(f"{step['id']:<15} {step['script']:<38} {status_disp:<20} {hash_disp:<18} {executed_at}")

    print("-" * 105)
    print(f"Summary: {completed_count} completed, {changed_count} changed (needs re-run), {pending_count} pending.")
    if changed_count > 0 or pending_count > 0:
        print("💡 Run './lamo node setup' to execute pending or changed steps in order.")
    else:
        print("✨ All provisioning steps are fully completed and up to date!")
    print("")


def check_dependencies(step, remote_state):
    """Verify that all prerequisite steps have completed successfully."""
    deps = step.get("depends_on", [])
    for dep_id in deps:
        rec = remote_state.get(dep_id) if remote_state else None
        if not rec:
            return False, f"Prerequisite step '{dep_id}' is not completed."
        status = rec.get("status", "")
        if not ("COMPLETED" in status):
            return False, f"Prerequisite step '{dep_id}' is in status '{status}' (must be COMPLETED)."
    return True, ""


_REMOTE_E2E_PROBE = r"""
import glob, json, os, re, shutil, subprocess

APP_NAME_RE = re.compile(r"^[a-zA-Z0-9][a-zA-Z0-9._-]{0,31}$")
VALID_SLOTS = ("blue", "green")

def run(argv, timeout=15):
    try:
        r = subprocess.run(
            argv,
            shell=False,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            text=True,
            timeout=timeout,
        )
        return r.returncode, r.stdout.strip(), r.stderr.strip()
    except subprocess.TimeoutExpired:
        return 124, "", "timeout"
    except Exception as exc:
        return 1, "", str(exc)

def svc_installed(name):
    unit = name if "." in name else f"{name}.service"
    rc, out, _ = run(["systemctl", "list-unit-files", unit])
    return rc == 0 and unit in out

def svc_active(name):
    unit = name if "." in name else f"{name}.service"
    rc, out, _ = run(["systemctl", "is-active", unit])
    return out == "active"

def svc_enabled(name):
    unit = name if "." in name else f"{name}.service"
    rc, out, _ = run(["systemctl", "is-enabled", unit])
    return out == "enabled"

nft_flushes = False
if os.path.exists("/etc/nftables.conf"):
    try:
        with open("/etc/nftables.conf") as f:
            for line in f:
                s = line.strip()
                if s and not s.startswith("#") and "flush ruleset" in s:
                    nft_flushes = True
                    break
    except Exception:
        pass

docker_installed = bool(shutil.which("docker")) and svc_installed("docker")
docker_active = svc_active("docker") if docker_installed else False
podman_installed = bool(shutil.which("podman")) and svc_installed("podman.socket")
podman_active = svc_active("podman.socket") if podman_installed else False
runtime_bin = "docker" if docker_active else ("podman" if podman_active else None)

report = {
    "services": {
        "docker_installed": docker_installed,
        "docker_active": docker_active,
        "podman_installed": podman_installed,
        "podman_active": podman_active,
        "fail2ban_installed": svc_installed("fail2ban"),
        "fail2ban_active": svc_active("fail2ban"),
        "crowdsec_installed": svc_installed("crowdsec"),
        "crowdsec_active": svc_active("crowdsec"),
        "crowdsec_bouncer_installed": svc_installed("crowdsec-firewall-bouncer"),
        "crowdsec_bouncer_active": svc_active("crowdsec-firewall-bouncer"),
        "nftables_enabled": svc_enabled("nftables"),
        "nftables_active": svc_active("nftables"),
        "nftables_flushes_ruleset": nft_flushes,
    },
    "ip_forward": "",
    "docker_nat": {},
    "podman_hardening": {},
    "crowdsec_nft": {},
    "container_dns": None,
    "apps": [],
}

try:
    with open("/proc/sys/net/ipv4/ip_forward") as f:
        report["ip_forward"] = f.read().strip()
except Exception:
    pass

if docker_active:
    daemon_cfg = {}
    if os.path.exists("/etc/docker/daemon.json"):
        try:
            with open("/etc/docker/daemon.json") as f:
                daemon_cfg = json.load(f)
        except Exception:
            pass
    userland_proxy = daemon_cfg.get("userland-proxy", True)

    _, postrouting, _ = run(["iptables", "-t", "nat", "-S", "POSTROUTING"])
    _, docker_chain, _ = run(["iptables", "-t", "nat", "-S", "DOCKER"])
    has_masq = bool(re.search(r"-j\s+MASQUERADE\b", postrouting))

    _, caddy_state, _ = run(["docker", "inspect", "-f", "{{.State.Running}}", "caddy-gateway"])
    caddy_running = caddy_state == "true"
    has_dnat_80 = bool(re.search(r"--dport\s+80\b.*-j\s+DNAT\b", docker_chain))
    has_dnat_443 = bool(re.search(r"--dport\s+443\b.*-j\s+DNAT\b", docker_chain))

    report["docker_nat"] = {
        "userland_proxy": userland_proxy,
        "postrouting_masquerade": has_masq,
        "caddy_running": caddy_running,
        "caddy_dnat_80": has_dnat_80,
        "caddy_dnat_443": has_dnat_443,
    }
elif podman_active:
    _, caddy_state, _ = run(["podman", "inspect", "-f", "{{.State.Running}}", "caddy-gateway"])
    containers_conf_ok = os.path.exists("/etc/containers/containers.conf.d/99-lamo-hardening.conf")
    report["podman_hardening"] = {
        "caddy_running": caddy_state == "true",
        "containers_conf_hardened": containers_conf_ok,
    }

if runtime_bin:
    # Pick a locally cached lightweight image so we never waste bandwidth pulling during verify
    _, imgs_out, _ = run([runtime_bin, "images", "--format", "{{.Repository}}:{{.Tag}}"])
    local_imgs = [line.strip() for line in imgs_out.splitlines() if line.strip() and "<none>" not in line]

    probe_img = None
    probe_argv = None
    for img in local_imgs:
        if img.startswith("alpine:") or img.startswith("busybox:") or img.endswith("/alpine:latest"):
            probe_img = img
            probe_argv = ["sh", "-c", "nslookup registry.npmjs.org >/dev/null && nslookup pypi.org >/dev/null"]
            break
    if not probe_img:
        for img in local_imgs:
            if img.startswith("python:") or "/python:" in img:
                probe_img = img
                probe_argv = ["python3", "-c", "import socket; socket.getaddrinfo('registry.npmjs.org', 443); socket.getaddrinfo('pypi.org', 443)"]
                break
    if not probe_img:
        for img in local_imgs:
            if img.startswith("node:") or "/node:" in img:
                probe_img = img
                probe_argv = ["node", "-e", "const d=require('dns').promises; Promise.all([d.lookup('registry.npmjs.org'), d.lookup('pypi.org')]).catch(()=>process.exit(1))"]
                break
    if not probe_img:
        probe_img = "docker.io/library/alpine:latest" if runtime_bin == "podman" else "alpine:latest"
        probe_argv = ["sh", "-c", "nslookup registry.npmjs.org >/dev/null && nslookup pypi.org >/dev/null"]

    net_args = ["--network", "bridge"] if runtime_bin == "docker" else []
    rc, _, err = run([runtime_bin, "run", "--rm", *net_args, "--", probe_img, *probe_argv], timeout=15)
    report["container_dns"] = {
        "ok": rc == 0,
        "image": probe_img,
        "error": "" if rc == 0 else (err or f"exit {rc}"),
    }

if report["services"]["crowdsec_bouncer_active"]:
    rc, tables_out, err = run(["nft", "list", "tables"])
    tables = [line.strip() for line in tables_out.splitlines() if line.strip()]
    report["crowdsec_nft"] = {
        "ok": rc == 0,
        "tables": tables,
        "has_crowdsec_ip": any("table ip crowdsec" == t or t.startswith("table ip crowdsec ") for t in tables),
        "error": err,
    }

# Collect deployed Bover apps for external HTTPS E2E probing
for cfg_path in sorted(glob.glob("/opt/apps/*/app.json")):
    app_dir = os.path.dirname(cfg_path)
    app_name = os.path.basename(app_dir)
    if app_name in ("gateway", "shared", "backups") or not APP_NAME_RE.match(app_name) or ".." in app_name:
        continue
    try:
        with open(cfg_path) as f:
            cfg_data = json.load(f)
    except Exception:
        continue
    domain = (cfg_data.get("domain") or "").strip()
    if not domain:
        continue
    healthcheck = (cfg_data.get("healthcheck") or "/").strip() or "/"
    if not healthcheck.startswith("/"):
        healthcheck = "/" + healthcheck
    active_slot = ""
    for sf in (".bover-state.json", ".lamo-state.json"):
        sp = os.path.join(app_dir, sf)
        if os.path.exists(sp):
            try:
                with open(sp) as f:
                    candidate_slot = (json.load(f).get("active_slot") or "").strip()
                if candidate_slot in VALID_SLOTS:
                    active_slot = candidate_slot
                break
            except Exception:
                pass
    container_running = None
    if runtime_bin and active_slot in VALID_SLOTS:
        container_name = f"{app_name}-{active_slot}"
        _, c_state, _ = run([runtime_bin, "inspect", "-f", "{{.State.Running}}", "--", container_name])
        container_running = c_state == "true"
    report["apps"].append({
        "name": app_name,
        "domain": domain,
        "healthcheck": healthcheck,
        "active_slot": active_slot,
        "container_running": container_running,
    })

print(json.dumps(report))
"""

_HOSTNAME_RE = re.compile(
    r"^(?=.{1,253}$)(?:[a-zA-Z0-9](?:[a-zA-Z0-9-]{0,61}[a-zA-Z0-9])?\.)+[a-zA-Z]{2,63}$"
)
_SAFE_PATH_RE = re.compile(r"^/[a-zA-Z0-9._~:/?#\[\]@!$&'()*+,;=%-]{0,512}$")


def _validate_probe_target(domain, path="/"):
    """Validate domain and path for workstation-side HTTPS probing (reject IP literals, ports, userinfo, control chars)."""
    host = str(domain or "").strip().lower()
    if host.startswith("*."):
        return None, None, "wildcard domain cannot be probed directly"
    if not host or any(c in host for c in ("@", ":", "/", "\\", " ", "\t", "\r", "\n")):
        return None, None, f"invalid probe hostname: {domain!r}"
    try:
        ipaddress.ip_address(host.strip("[]"))
        return None, None, f"IP literal rejected for HTTPS probe: {domain!r}"
    except ValueError:
        pass
    if not _HOSTNAME_RE.match(host):
        return None, None, f"invalid FQDN for HTTPS probe: {domain!r}"

    clean_path = str(path or "/").strip() or "/"
    if not clean_path.startswith("/"):
        clean_path = "/" + clean_path
    if not _SAFE_PATH_RE.match(clean_path) or "://" in clean_path or clean_path.startswith("//"):
        return None, None, f"invalid healthcheck path: {path!r}"
    return host, clean_path, ""


class _SameHostHTTPSRedirectHandler(urllib.request.HTTPRedirectHandler):
    """Allow only HTTPS redirects to the exact same host (prevents workstation SSRF & HTTPS->HTTP downgrade)."""

    def __init__(self, expected_host):
        super().__init__()
        self.expected_host = expected_host.lower()

    def redirect_request(self, req, fp, code, msg, headers, newurl):
        parsed = urllib.parse.urlparse(newurl)
        if parsed.scheme.lower() != "https":
            raise urllib.error.URLError(f"Blocked non-HTTPS redirect to {parsed.scheme or 'unknown'} scheme")
        target_host = (parsed.hostname or "").lower()
        if target_host != self.expected_host:
            raise urllib.error.URLError(f"Blocked cross-host redirect to {target_host!r}")
        if parsed.port not in (None, 443):
            raise urllib.error.URLError(f"Blocked redirect to non-443 port {parsed.port}")
        return super().redirect_request(req, fp, code, msg, headers, newurl)


def probe_external_https(domain, path="/", timeout=10):
    """Perform a live external HTTPS GET probe from the operator machine through DNS, firewall, DNAT, and Caddy."""
    host, clean_path, err = _validate_probe_target(domain, path)
    if err:
        return {"url": f"https://{domain}{path}", "ok": False, "status_code": None, "error": err}

    url = f"https://{host}{clean_path}"
    req = urllib.request.Request(
        url,
        method="GET",
        headers={"User-Agent": "lamo-e2e-verify/1.0"},
    )
    opener = urllib.request.build_opener(_SameHostHTTPSRedirectHandler(host))
    try:
        with opener.open(req, timeout=timeout) as resp:
            code = getattr(resp, "status", 200)
            return {"url": url, "ok": 200 <= code < 400, "status_code": code, "error": ""}
    except urllib.error.HTTPError as exc:
        # On default '/' paths, 401/403 still confirms TLS + Caddy + app reachability;
        # explicit healthcheck paths must return 2xx/3xx; 5xx always fails.
        ok = (clean_path == "/" and 200 <= exc.code < 500)
        return {"url": url, "ok": ok, "status_code": exc.code, "error": "" if ok else f"HTTP {exc.code}"}
    except Exception as exc:
        return {"url": url, "ok": False, "status_code": None, "error": str(exc)}


def evaluate_e2e_report(remote_report, external_probes=None):
    """Evaluate remote infrastructure facts and external HTTPS probes into structured pass/fail checks."""
    checks = []
    services = remote_report.get("services") or {}
    docker_installed = bool(services.get("docker_installed"))
    docker_active = bool(services.get("docker_active"))
    docker_nat = remote_report.get("docker_nat") or {}
    crowdsec_nft = remote_report.get("crowdsec_nft") or {}

    podman_installed = bool(services.get("podman_installed"))
    podman_active = bool(services.get("podman_active"))
    podman_hardening = remote_report.get("podman_hardening") or {}

    if docker_installed:
        checks.append({
            "name": "docker.service",
            "status": "PASS" if docker_active else "FAIL",
            "detail": "active" if docker_active else "not active",
            "remediation": "" if docker_active else "sudo systemctl restart docker",
        })
    elif podman_installed:
        checks.append({
            "name": "podman.socket",
            "status": "PASS" if podman_active else "FAIL",
            "detail": "active" if podman_active else "not active",
            "remediation": "" if podman_active else "sudo systemctl restart podman.socket",
        })

    if services.get("fail2ban_installed"):
        ok = bool(services.get("fail2ban_active"))
        checks.append({
            "name": "fail2ban.service",
            "status": "PASS" if ok else "FAIL",
            "detail": "active" if ok else "not active",
            "remediation": "" if ok else "sudo systemctl restart fail2ban",
        })

    if services.get("crowdsec_installed"):
        cs_ok = bool(services.get("crowdsec_active"))
        checks.append({
            "name": "crowdsec.service",
            "status": "PASS" if cs_ok else "FAIL",
            "detail": "active" if cs_ok else "not active",
            "remediation": "" if cs_ok else "sudo systemctl restart crowdsec",
        })

    if services.get("crowdsec_bouncer_installed"):
        b_ok = bool(services.get("crowdsec_bouncer_active"))
        checks.append({
            "name": "crowdsec-firewall-bouncer.service",
            "status": "PASS" if b_ok else "FAIL",
            "detail": "active" if b_ok else "not active",
            "remediation": "" if b_ok else "sudo systemctl restart crowdsec-firewall-bouncer",
        })
        if b_ok:
            has_table = bool(crowdsec_nft.get("has_crowdsec_ip"))
            checks.append({
                "name": "crowdsec nftables table",
                "status": "PASS" if has_table else "FAIL",
                "detail": "table ip crowdsec loaded" if has_table else "table ip crowdsec missing from nft ruleset",
                "remediation": "" if has_table else "sudo systemctl restart crowdsec-firewall-bouncer",
            })

    if docker_active:
        # Guard against nftables.service flushing Docker's iptables-nft rules
        nft_hazard = (
            bool(services.get("nftables_flushes_ruleset"))
            and (bool(services.get("nftables_enabled")) or bool(services.get("nftables_active")))
        )
        checks.append({
            "name": "nftables flush-ruleset hazard",
            "status": "FAIL" if nft_hazard else "PASS",
            "detail": (
                "nftables.service is enabled/active with `flush ruleset` in /etc/nftables.conf (wipes Docker NAT!)"
                if nft_hazard
                else "nftables.service disabled/safe alongside Docker"
            ),
            "remediation": (
                "sudo systemctl disable --now nftables && sudo systemctl restart docker fail2ban crowdsec-firewall-bouncer"
                if nft_hazard
                else ""
            ),
        })

        ip_fwd_ok = str(remote_report.get("ip_forward", "")).strip() == "1"
        checks.append({
            "name": "kernel net.ipv4.ip_forward",
            "status": "PASS" if ip_fwd_ok else "FAIL",
            "detail": "net.ipv4.ip_forward = 1" if ip_fwd_ok else f"net.ipv4.ip_forward = {remote_report.get('ip_forward', '?')}",
            "remediation": "" if ip_fwd_ok else "sudo sysctl -w net.ipv4.ip_forward=1",
        })

        masq_ok = bool(docker_nat.get("postrouting_masquerade"))
        checks.append({
            "name": "Docker NAT MASQUERADE",
            "status": "PASS" if masq_ok else "FAIL",
            "detail": (
                "POSTROUTING MASQUERADE rules present"
                if masq_ok
                else "iptables -t nat POSTROUTING has NO MASQUERADE rules (containers have no outbound internet/DNS)"
            ),
            "remediation": "" if masq_ok else "sudo systemctl restart docker && sudo systemctl restart crowdsec-firewall-bouncer",
        })

        if docker_nat.get("caddy_running"):
            userland_proxy = docker_nat.get("userland_proxy", True)
            dnat_ok = bool(docker_nat.get("caddy_dnat_80")) and bool(docker_nat.get("caddy_dnat_443"))
            if not userland_proxy or dnat_ok:
                checks.append({
                    "name": "Caddy Gateway DNAT (80/443)",
                    "status": "PASS" if dnat_ok else "FAIL",
                    "detail": (
                        "ports 80 & 443 DNAT rules active"
                        if dnat_ok
                        else f"missing Docker DNAT rules (80={docker_nat.get('caddy_dnat_80')}, 443={docker_nat.get('caddy_dnat_443')}) with userland-proxy=false"
                    ),
                    "remediation": "" if dnat_ok else "sudo systemctl restart docker && sudo systemctl restart crowdsec-firewall-bouncer",
                })

        dns_info = remote_report.get("container_dns")
        if isinstance(dns_info, dict):
            dns_ok = bool(dns_info.get("ok"))
            img = dns_info.get("image", "container")
            checks.append({
                "name": "Container DNS egress (build path)",
                "status": "PASS" if dns_ok else "FAIL",
                "detail": (
                    f"resolved registry.npmjs.org & pypi.org from {img}"
                    if dns_ok
                    else f"DNS lookup failed inside {img}: {dns_info.get('error', 'unknown error')}"
                ),
                "remediation": "" if dns_ok else "sudo systemctl restart docker && sudo systemctl restart crowdsec-firewall-bouncer",
            })
    elif podman_active:
        if "containers_conf_hardened" in podman_hardening:
            hc_ok = bool(podman_hardening.get("containers_conf_hardened"))
            checks.append({
                "name": "Podman containers.conf hardening",
                "status": "PASS" if hc_ok else "FAIL",
                "detail": "99-lamo-hardening.conf present" if hc_ok else "missing /etc/containers/containers.conf.d/99-lamo-hardening.conf",
                "remediation": "" if hc_ok else "./lamo node harden",
            })
        dns_info = remote_report.get("container_dns")
        if isinstance(dns_info, dict):
            dns_ok = bool(dns_info.get("ok"))
            img = dns_info.get("image", "container")
            checks.append({
                "name": "Container DNS egress (build path)",
                "status": "PASS" if dns_ok else "FAIL",
                "detail": (
                    f"resolved registry.npmjs.org & pypi.org from {img}"
                    if dns_ok
                    else f"DNS lookup failed inside {img}: {dns_info.get('error', 'unknown error')}"
                ),
                "remediation": "" if dns_ok else "sudo systemctl restart podman.socket",
            })

    for app in remote_report.get("apps") or []:
        name = app.get("name", "app")
        if app.get("container_running") is False:
            checks.append({
                "name": f"App container ({name})",
                "status": "FAIL",
                "detail": f"{name}-{app.get('active_slot', '?')} is not running",
                "remediation": f"./lamo app restart {name}",
            })

    for probe in external_probes or []:
        url = probe.get("url", "https://?")
        p_ok = bool(probe.get("ok"))
        code = probe.get("status_code")
        err = probe.get("error", "")
        checks.append({
            "name": f"External HTTPS E2E ({url})",
            "status": "PASS" if p_ok else "FAIL",
            "detail": f"HTTP {code}" if p_ok else (err or f"HTTP {code}"),
            "remediation": "" if p_ok else "Inspect Caddy DNAT/firewall rules and container logs (./lamo node caddy logs)",
        })

    passed = all(c["status"] != "FAIL" for c in checks)
    return passed, checks


def verify_node_e2e(cfg, verbose=True):
    """Run live end-to-end verification of services, firewall/Docker NAT, container DNS, and external app HTTPS."""
    node_label = cfg.get("NODE_NAME", cfg.get("SERVER_HOSTNAME", cfg.get("SERVER_IP", "node")))
    if verbose:
        print(f"\n==================================================================")
        print(f" ==> E2E VERIFICATION HARNESS :: {node_label} ({cfg.get('SERVER_IP')})")
        print(f"==================================================================")

    ok, out, err = ssh_run("sudo python3 -", cfg, bootstrap=False, capture=True, input_str=_REMOTE_E2E_PROBE)
    if not ok or not out:
        if verbose:
            print(f"  [✗] SSH & remote probe failed: {err or 'no output'}")
        return False, [{"name": "SSH remote probe", "status": "FAIL", "detail": err or "unreachable", "remediation": "Verify SSH connectivity (./lamo node ping)"}]

    try:
        remote_report = json.loads(out)
    except Exception as exc:
        if verbose:
            print(f"  [✗] Could not parse remote verification JSON: {exc}")
        return False, [{"name": "Remote probe JSON", "status": "FAIL", "detail": str(exc), "remediation": ""}]

    external_probes = []
    for app in remote_report.get("apps") or []:
        domain = app.get("domain")
        if domain:
            external_probes.append(probe_external_https(domain, app.get("healthcheck", "/")))

    passed, checks = evaluate_e2e_report(remote_report, external_probes=external_probes)

    if verbose:
        for c in checks:
            icon = "✓" if c["status"] == "PASS" else "✗"
            print(f"  [{icon}] {c['name']:<38} {c['detail']}")
            if c["status"] == "FAIL" and c.get("remediation"):
                print(f"      └── Fix: {c['remediation']}")
        print("-" * 66)
        if passed:
            print(f" ✅ E2E VERIFICATION PASSED ({len(checks)}/{len(checks)} checks green).")
        else:
            failed_n = sum(1 for c in checks if c["status"] == "FAIL")
            print(f" ❌ E2E VERIFICATION FAILED ({failed_n}/{len(checks)} checks broken)!")
        print("=" * 66)

    return passed, checks


def execute_step(step, cfg, force=False, remote_state=None, verify=True):
    """Run a single step if needed, followed by an automatic E2E health gate for infrastructure steps."""
    local_hash = calculate_local_hash(step)
    record = remote_state.get(step["id"]) if remote_state else None
    status = get_step_status(step, local_hash, record, cfg=cfg)

    if not force and is_step_completed(status):
        print(f"==> [{step['id']}] Already completed and unchanged (hash: {local_hash}). Skipping.")
        return True

    # Validate prerequisite dependencies before running
    if remote_state is not None:
        deps_ok, dep_err = check_dependencies(step, remote_state)
        if not deps_ok:
            print(f"\nERROR: Cannot execute [{step['id']}]. {dep_err}")
            return False

    reason = "forced" if force else ("script changed" if status == "CHANGED" else "pending")
    print(f"\n------------------------------------------------------------------")
    print(f" ==> [{step['id']}] Executing {step['script']} ({reason}, hash: {local_hash})...")
    print(f"------------------------------------------------------------------")

    # 1. Upload files into an exclusive private staging directory (0700, random suffix)
    stage_dir = f"/tmp/lamo-provision-{secrets.token_hex(8)}"
    stage_q = shlex.quote(stage_dir)
    ok_mkdir, _, err_mkdir = ssh_run(
        f"umask 077 && mkdir -m 0700 -- {stage_q} && mkdir -m 0700 -- {shlex.quote(stage_dir + '/templates')}",
        cfg,
        bootstrap=step["bootstrap"],
    )
    if not ok_mkdir:
        print(f"ERROR: Failed to create private staging directory {stage_dir}: {err_mkdir}")
        return False

    try:
        main_file = SCRIPTS_DIR / step["script"]
        if not scp_upload(str(main_file), f"{stage_dir}/", cfg, bootstrap=step["bootstrap"]):
            print(f"ERROR: Failed to upload {main_file}")
            return False

        for extra in step.get("extra_files", []):
            extra_path = BASE_DIR / extra
            dest = f"{stage_dir}/templates/" if "templates" in extra else f"{stage_dir}/"
            if not scp_upload(str(extra_path), dest, cfg, bootstrap=step["bootstrap"]):
                print(f"ERROR: Failed to upload {extra_path}")
                return False

        # 2. Build safely shell-quoted command arguments
        cmd_args = [shlex.quote(str(cfg.get(arg_key, ""))) for arg_key in step.get("args", [])]
        args_str = " ".join(cmd_args)
        script_remote = shlex.quote(f"{stage_dir}/{step['script']}")
        remote_cmd = (
            f"chmod 0700 -- {stage_q}/*.sh {stage_q}/*.py 2>/dev/null || true && "
            f"sudo -- {script_remote}" + (f" {args_str}" if args_str else "")
        )

        # 3. Execute
        ok, _, _ = ssh_run(remote_cmd, cfg, bootstrap=step["bootstrap"], capture=False)
        if not ok:
            print(f"ERROR: Execution failed for {step['id']}")
            return False
    finally:
        # 4. Always clean up private staging directory
        ssh_run(f"rm -rf -- {stage_q}", cfg, bootstrap=step["bootstrap"], capture=True)

    # 5. Post-step live E2E health gate before recording step as COMPLETED
    if verify and step["id"] in E2E_VERIFY_STEPS:
        e2e_ok, _ = verify_node_e2e(cfg, verbose=True)
        if not e2e_ok:
            print(f"\nERROR: Post-step E2E verification FAILED after [{step['id']}].")
            print("       Step was NOT recorded as COMPLETED. Fix the broken checks above before continuing.")
            return False

    # 6. Update state
    step_args = {k: str(cfg.get(k, "")) for k in step.get("args", [])}
    update_remote_state(step["id"], local_hash, cfg, step_args=step_args)
    if remote_state is not None:
        remote_state[step["id"]] = {"status": "COMPLETED", "hash": local_hash, "args": step_args}
    print(f"==> [{step['id']}] Step succeeded and recorded in remote state.")
    return True


def run_pipeline(steps_filter, cfg, force=False, verify=True):
    """Run a list of steps, automatically skipping completed/unchanged ones."""
    print("==> Checking remote provisioning state...")
    remote_state = fetch_remote_state(cfg)
    steps_to_run = [s for s in ALL_STEPS if steps_filter(s)]

    executed = 0
    skipped = 0

    for step in steps_to_run:
        local_hash = calculate_local_hash(step)
        record = remote_state.get(step["id"])
        status = get_step_status(step, local_hash, record, cfg=cfg)

        if not force and is_step_completed(status):
            print(f"  [✓] {step['id']:<15} (completed & unchanged, skipping)")
            skipped += 1
            continue

        success = execute_step(step, cfg, force=force, remote_state=remote_state, verify=verify)
        if not success:
            print(f"\nABORTING pipeline due to failure in {step['id']}.")
            sys.exit(1)
        executed += 1

    print("\n" + "=" * 65)
    print(f" PIPELINE SUMMARY: {executed} executed, {skipped} skipped.")
    print("=" * 65)


def main():
    parser = argparse.ArgumentParser(description="VPS Node Provisioning State Manager")
    subparsers = parser.add_subparsers(dest="command")

    subparsers.add_parser("status", help="Show current state of all provisioning steps")
    subparsers.add_parser("verify", help="Run live E2E verification (services, Docker NAT, container DNS, external app HTTPS)")

    run_p = subparsers.add_parser("run", help="Run a specific step if pending/changed")
    run_p.add_argument("step_id", help="Step identifier (e.g. step-prompt, step-cis)")
    run_p.add_argument("--force", action="store_true", help="Force re-running even if unchanged")
    run_p.add_argument("--skip-verify", action="store_true", help="Skip automatic post-step E2E verification")

    finish_p = subparsers.add_parser("finish-setup", help="Run pending post-bootstrap steps")
    finish_p.add_argument("--force", action="store_true", help="Force re-running all steps")
    finish_p.add_argument("--skip-verify", action="store_true", help="Skip automatic post-step E2E verification")

    apply_p = subparsers.add_parser("apply", help="Run all pending/changed steps")
    apply_p.add_argument("--force", action="store_true", help="Force re-running all steps")
    apply_p.add_argument("--skip-verify", action="store_true", help="Skip automatic post-step E2E verification")

    args = parser.parse_args()
    cfg = load_config()

    if not args.command or args.command == "status":
        show_status(cfg)
    elif args.command == "verify":
        ok, _ = verify_node_e2e(cfg, verbose=True)
        sys.exit(0 if ok else 1)
    elif args.command == "run":
        target_step = next((s for s in ALL_STEPS if s["id"] == args.step_id), None)
        if not target_step:
            print(f"ERROR: Unknown step '{args.step_id}'. Valid steps:")
            for s in ALL_STEPS:
                print(f"  - {s['id']}")
            sys.exit(1)
        remote_state = fetch_remote_state(cfg)
        success = execute_step(
            target_step,
            cfg,
            force=args.force,
            remote_state=remote_state,
            verify=not args.skip_verify,
        )
        sys.exit(0 if success else 1)
    elif args.command in ("apply", "finish-setup"):
        run_pipeline(lambda s: True, cfg, force=args.force, verify=not args.skip_verify)


if __name__ == "__main__":
    main()
