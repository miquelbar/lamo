<p align="center">
  <img src="assets/lamo-logo.png" alt="L'Amo — Multi-Server Orchestrator CLI" width="49%" />
  <img src="assets/bover-logo.png" alt="Es Bover — Server Cattle Daemon" width="49%" />
</p>

<h1 align="center">lamo + bover — Zero-Dependency Multi-Server PaaS & VPS Hardening Suite</h1>

<p align="center">
  <a href=".github/workflows/ci.yml"><img src="https://img.shields.io/badge/CI-GitHub_Actions-2088FF?logo=github-actions&logoColor=white" alt="CI Status" /></a>
  <img src="https://img.shields.io/badge/OS-Debian_13_(Trixie)-A81D33?logo=debian&logoColor=white" alt="Debian 13 Trixie" />
  <img src="https://img.shields.io/badge/Python-3.11+-3776AB?logo=python&logoColor=white" alt="Python 3.11+" />
  <img src="https://img.shields.io/badge/Dependencies-Zero_(Stdlib_Only)-success" alt="Zero Dependencies" />
  <img src="https://img.shields.io/badge/Security-CIS_Hardened-gold" alt="CIS Hardened" />
</p>

Reproducible server provisioning, CIS-aligned kernel/SSH hardening, and zero-downtime Blue/Green multi-server orchestration for Linux infrastructure (**Debian 13 Trixie**). Provision and harden VPS nodes from scratch and manage containerized applications, TLS routing, encrypted secrets, [encrypted data volumes](#15e-encrypted-application-data-volumes-luks2), and per-project cron jobs from your workstation without heavyweight third-party agents.

---

## Why `lamo` and `bover`? (The Mallorcan *Possessió* & "Servers as Cattle" Philosophy)

In modern cloud engineering, servers are treated as **cattle, not pets** (*ganado, no mascotas*): reproducible worker nodes managed centrally rather than hand-crafted snowflakes.

This project takes its names and visual identity from the traditional rural estates (**possessions**) of **Mallorca** in the 19th century:

| Archetype | Role in the Mallorcan *Possessió* | Role in this Platform |
| :---: | :--- | :--- |
| <img src="assets/lamo-avatar.png" width="130" alt="L'Amo Avatar" /><br>**`lamo`**<br>*(L'Amo)* | **The Estate Overseer & Steward:** The trusted administrator who ran the entire *possessió*, planned the crops, kept the ledgers, and coordinated all field hands across the estate. | **Local Multi-Server Orchestrator CLI (`./lamo`):** Runs on your workstation. Maintains the fleet inventory (`nodes.json`), tracks SHA-256 provisioning state, opens multiplexed SSH tunnels, and dispatches commands across all your VPS nodes. |
| <img src="assets/bover-avatar.png" width="130" alt="Es Bover Avatar" /><br>**`bover`**<br>*(Es Bover)* | **The Oxen Driver & Cattle Herder (*Boyero*):** The tireless field worker who guided the yoked draft oxen (*bous*) with his staff (*agullada*) to plow the dry-stone terraces (*pedra en sec*) and haul the heavy loads. | **Server Cattle Daemon (`/usr/local/bin/bover`):** Runs as an isolated, unprivileged system worker on each VPS node. Pulls the heavy workload: builds Docker images, orchestrates zero-downtime Blue/Green switches, reloads Caddy in 0 ms, runs scheduled project crons, and ships encrypted backups. |

---

## 1. Multi-Server Architecture: `lamo` (Local) and `bover` (Server)

The platform is organized into two complementary components inspired by 19th-century Mallorcan agricultural archetypes:

```text
┌────────────────────────────────────────────────────────────────────────┐
│                      LOCAL WORKSTATION (macOS)                         │
│                                                                        │
│   CLI Orchestrator: ./lamo                                             │
│   (Inspired by L'Amo: The Estate Overseer and Administrator)           │
│   • Multi-Server Registry: manages cattle nodes (nodes.json)           │
│   • Replaces raw Make commands for daily operations                    │
│   • Transparent SSH Multiplexing with per-node sockets                 │
│   • SHA-256 state tracking and idempotency engine                      │
└───────────────────┬────────────────────────────────┬───────────────────┘
                    │                                │
    SSH (Node 1: node-1, port 2245)   SSH (Node 2: worker-2, port 2245)
                    │                                │
                    ▼                                ▼
┌──────────────────────────────────────┐  ┌──────────────────────────────┐
│       CATTLE NODE 1 (node-1)         │  │     CATTLE NODE 2 (worker-2) │
│                                      │  │                              │
│  Daemon: /usr/local/bin/bover        │  │  Daemon: /usr/local/bin/bover│
│  (Es Bover: The Oxen Driver & Worker)│  │  (Es Bover: The Oxen Driver) │
│  • Caddy Gateway ALB (TLS 1.2/1.3)   │  │  • Caddy Gateway ALB         │
│  • Blue/Green Zero-Downtime deployer │  │  • Blue/Green deployer       │
│  • Isolated Docker network routing   │  │  • Isolated Docker network   │
│  • Systemd persistence units         │  │  • Systemd persistence units │
│  • Dedicated per-node applications   │  │  • Dedicated per-node apps   │
└──────────────────────────────────────┘  └──────────────────────────────┘
```

* **`lamo` (Local Multi-Server Orchestrator):** Runs locally on your Mac (`./lamo <command>`). Reads your cattle node inventory (`nodes.json`), manages connections via multiplexed SSH sockets (`/tmp/ssh-mux-<uid>/<node>.sock`), targets specific servers (`-n <node>`), and orchestrates builds, deploys, and secrets.
* **`bover` (Server Cattle Daemon & Runtime Worker):** Installed at `/usr/local/bin/bover` on each server node. Handles local container workloads: builds images, manages Blue/Green slots with healthchecks, reloads Caddy in 0 ms, records SQLite metrics, and manages systemd boot persistence.

---

## 2. Security Philosophy and Hardening Decisions

### A. Dedicated Administrator User and Root Login Lockdown
* Direct `root` login via SSH is disabled (`PermitRootLogin no`).
* Only the configured administrator user (`ADMIN_USER`, default `admin` or as defined in `config.env`) is allowed to connect (`AllowUsers <ADMIN_USER>`).
* Passwordless `sudo` privileges are granted to this user for seamless automation.

### B. Custom SSH Port (2245)
* Changing the default SSH port removes 99.9% of automated Internet noise, brute-force bots, and port scanners.
* Drastically reduces CPU load and prevents `/var/log/auth.log` from growing excessively.
* **Debian 13 (Trixie)**: Utilizes *systemd socket activation* for SSH. Script `02-harden-ssh.sh` configures drop-in `/etc/systemd/system/ssh.socket.d/listen.conf` so port changes persist reliably across reboots and upgrades.

### C. Public Key Only Authentication
* Password and keyboard-interactive authentication are disabled (`PasswordAuthentication no`, `KbdInteractiveAuthentication no`).
* Brute-force attacks against SSH are completely mitigated.

### D. Repository Isolation with GitHub Deploy Keys
To prevent giving your entire GitHub account access to the server:
* `05-setup-deploy-keys.sh` and `lamo app add` generate **independent ed25519 SSH keys per repository** (e.g. `id_deploy_app1`, `id_deploy_app2`).
* Each key is added to GitHub as a **Read-Only Deploy Key** specifically for that repository.
* If a server is ever compromised, the attacker has **zero access to your personal GitHub account**, other private repositories, or write permissions.
* Host aliases are configured in `~/.ssh/config` on the server so `git clone` automatically resolves the right key.

### E. System and Kernel Hardening
* **Sysctl:** IP spoofing protection (`rp_filter`), TCP SYN flood mitigation (`tcp_syncookies = 1`), and disabled ICMP redirect acceptance and source routing.
* **Fail2ban:** Monitors port 2245 and bans offending IPs after 3 failed attempts for 2 hours.
* **Autonomous Security Updates (Unattended-Upgrades):** Automatically installs security patches for Debian OS, Debian stable updates, and official **Docker CE** packages (`download.docker.com`). Configured with automatic unused kernel cleanup, automatic 04:00 node-local maintenance reboots when required by kernel/libc, and post-upgrade Telegram notifications.
* **Docker Log Rotation:** Enforces a 10 MB limit (maximum 3 files) per container to prevent Docker logs from exhausting server storage.

### F. Dedicated Unprivileged Daemon User (`bover`)
* All container management, deployments, and orchestrations run under an isolated system daemon user `bover` (`bover:bover`, home `/opt/apps`), member of the `docker` group.
* Administrator commands via SSH delegate directly to `sudo -u bover bover <args>`, completely eliminating root privilege execution for daily operations.
* Systemd service units (`bover-gateway`, `bover-app@`, `bover-metrics`, `bover-autodeploy`) run with `User=bover`, `Group=bover`, `ProtectSystem=strict`, `NoNewPrivileges=true`, `PrivateTmp=true`, and explicit read-write boundaries scoped only to `/opt/apps` and `/var/run/docker.sock`.
* Sudo privileges for `bover` are strictly scoped via `/etc/sudoers.d/92-bover-privileges` to control only `bover-app@*` units and invoke `/usr/local/bin/bover-helper`. Broad root permissions (`chown`, `chmod`, `useradd`) are eliminated.

### G. Per-App System User Isolation (UID 2001-2999)
* Following the principle of least privilege, each application runs under its own distinct, unprivileged Linux system user (`app_<name>`) with an allocated UID in the range 2001 to 2999.
* Application directories in `/opt/apps/<name>` are enforced with `0750` permissions, owned by `app_<name>:bover`.
* Containers run strictly with `user: "<uid>:<uid>"`, `security_opt: ["no-new-privileges:true"]`, and `pids_limit: 256`.
* Even in the event of an application exploit or container escape, the compromised process cannot access other applications' files, databases, or environment variables due to kernel-level file permissions.

### H. Host-Salted Encrypted Vault (`/opt/apps/.vault/`)
* Infrastructure secrets (such as Telegram bot tokens and alert credentials) are stored encrypted at rest in `/opt/apps/.vault/<name>.enc`.
* Encryption uses OpenSSL AES-256-CBC with PBKDF2 (100,000 iterations).
* The master key is dynamically derived using HMAC-SHA256 from the server's unique `/etc/machine-id` and a host-specific cryptographic salt (`/opt/apps/.vault/.salt`, mode `0400`).
* The vault directory `/opt/apps/.vault/` is restricted to mode `0700` owned exclusively by `bover:bover`.
* Secrets are never mounted into containers. If a server backup or disk snapshot is copied off-site, secrets cannot be decrypted without the host machine ID and local hardware salt.

### I. Comprehensive User Activity Auditing & Storage Boundaries
* **Session Command Auditing:** Every interactive shell command executed on the server is automatically intercepted and recorded via `/etc/profile.d/99-audit-commands.sh` to `/var/log/user-activity.log` and syslog (`authpriv.notice`), capturing timestamp, user, UID, tty, working directory, and exit code.
* **Sudo Audit Trail:** Sudo actions are logged to dedicated `/var/log/sudo.log` via `/etc/sudoers.d/90-sudo-audit`.
* **SSH Authentication Logging:** OpenSSH daemon is configured with `LogLevel VERBOSE` to record connection events and public key fingerprints.
* **Configurable Retention Policy:** Audit logs are rotated daily with a default 7-day retention (`USER_AUDIT_RETENTION_DAYS="7"`) to prevent disk exhaustion on resource-constrained servers.
* **Systemd Journal Boundaries:** Bound to a persistent storage cap (default: `JOURNALD_MAX_USE_MB="150"`, `MaxRetentionSec=7day`) in `/etc/systemd/journald.conf.d/99-retention.conf`.
* **Docker Container Log Boundaries:** The Docker daemon enforces hard rotation per container (default: `DOCKER_LOG_MAX_SIZE="10m"`, `DOCKER_LOG_MAX_FILES="3"`), capping container log storage at 30 MB per container.
* **Computational Resource Boundaries:** Applications are provisioned with default computational ceilings (`cpus: 0.5`, `mem_limit: 512m`) in `app.json`, fully configurable per application via CLI flags or JSON config.
* **Smart SSH Intrusion Alerts & Fingerprint Whitelisting:** With `ExposeAuthInfo yes`, `/etc/ssh/sshrc` inspects the connecting public key fingerprint. Authorized admin key logins run completely silent with zero alerts; unauthorized keys or rogue sessions immediately dispatch an encrypted Telegram alert. In parallel, Fail2ban notifies Telegram when an external attacker is banned after 3 failed attempts.
* **Out-of-band KVM / VNC Console Login Alerts:** Directly hooked into PAM (`/etc/pam.d/login`) via `pam_exec.so` (`/usr/local/bin/bover-console-alert`). Because direct hardware console logins bypass SSH entirely, any session opened via your VPS provider's web VNC/KVM console triggers an immediate high-priority Telegram alert with the terminal (e.g. `tty1`) and authenticated user.

---

## 3. Project Structure

```text
.
├── .github/workflows/ci.yml          # GitHub Actions CI (syntax checks & unit test suite)
├── lamo                              # Local multi-server orchestrator CLI (macOS / Linux)
├── Makefile                          # Local development and test targets (make test, make clean)
├── README.md                         # Documentation and architecture reference
├── config.env.example                # Baseline node configuration template
├── nodes.json.example                # Multi-server cattle nodes registry template
├── inventory/                        # Local directory for real nodes & credentials (gitignored)
│   ├── config.env                    # Active baseline configuration & secrets (gitignored)
│   └── nodes.json                    # Active multi-server cattle registry (gitignored)
├── assets/                           # High-resolution branding suite (L'Amo & Es Bover)
│   ├── lamo-avatar.png               # 512x512 circular avatar for Telegram Bot
│   ├── lamo-logo.png                 # 800x240 slate header banner with typography
│   ├── lamo-favicon-64x64.png        # 64x64 rounded favicon for dashboards
│   ├── bover-avatar.png              # 512x512 circular avatar of Es Bover and draft oxen
│   ├── bover-logo.png                # 800x240 slate header banner for node worker
│   └── bover-favicon-64x64.png       # 64x64 rounded favicon for node worker
├── tests/                            # Automated unit test suite
│   ├── test_lamo.py                  # Tests for orchestrator, registry, and CLI routing
│   ├── test_bover.py                 # Tests for Caddyfile generation, state, and metrics
│   └── test_state.py                 # Tests for SHA-256 state tracking and idempotency
└── scripts/
    ├── 01-create-user.sh             # Creates admin user, sudoers, and authorized_keys
    ├── 02-harden-ssh.sh              # Configures port 2245, disables root and passwords
    ├── 03-harden-system.sh           # Sysctl tuning, fail2ban, unattended-upgrades
    ├── 04-install-docker.sh          # Official Docker CE and Compose plugin
    ├── 05-setup-deploy-keys.sh       # Generates isolated GitHub deploy keys
    ├── 06-custom-prompt-motd.sh      # Hostname, dynamic MOTD banner, and colored prompt
    ├── 07-tmux-vim-setup.sh          # Tmux vim-mode, infinite scroll, and Vim setup
    ├── 08-setup-app-user-and-docker-hardening.sh # Dedicated 'bover' daemon user and Docker daemon hardening
    ├── 09-cis-hardening.sh           # CIS Benchmark hardening suite (OS, SSH, Docker)
    ├── 10-setup-gateway-and-cli.sh   # Deploys Caddy ALB and installs 'bover' daemon
    ├── 11-setup-swap-and-memory.sh   # 2GB swapfile and vm.swappiness tuning
    ├── 12-setup-crowdsec.sh          # CrowdSec IPS engine + nftables bouncer (SSH & Caddy)
    ├── bover-cli.py                  # Source code for 'bover' server daemon
    ├── bover-helper.sh               # Scoped helper for per-app user and permission management
    ├── generate_branding.py          # Script generating image assets in assets/
    └── state.py                      # SHA-256 state and idempotency engine
```

---

## 4. Quick Start with `lamo`

### Provision your first node

Run the setup wizard from macOS or Linux. Have the server address and
its initial SSH login available.

```bash
./lamo setup --init
```

For a registered node, use the same inventory to check connectivity,
inspect provisioning state, or open a shell:

```bash
./lamo node ping
./lamo node status
./lamo node ssh
```

---

## 5. State Management and Idempotency (`lamo node status`)

The platform includes an automated idempotency engine based on SHA-256 checksums recorded remotely in `/etc/node-state.json`:

```bash
./lamo node status
```

* **Step States:**
  * `✅ COMPLETED`: The step has been executed and the local script has not changed.
  * `⚠️  CHANGED`: The local script was modified and requires re-execution.
  * `⏳ PENDING`: The step has not yet been executed on the server.
* **Execution Options:**
  * `./lamo node setup`: Executes **only** pending or changed steps, skipping up-to-date steps in milliseconds.
  * `./lamo node apply --force`: Forces re-execution of all steps regardless of checksums.
  * `./lamo step <name>`: Runs an individual provisioning step (e.g. `./lamo step step-swap`).

---

## 6. Multi-Server and Cattle Node Management

`lamo` manages servers as cattle nodes. Each server maintains its own isolated applications, Docker network, and Caddy reverse proxy:

### A. Server Registry (`nodes.json` and `nodes.json.example`)
`config.env` provides global baseline defaults (such as default admin user, default hardened SSH port, SSH public key path, and swap size). The multi-server inventory lives in `nodes.json`, allowing each server to define its own IP, custom port, admin user, and initial bootstrap credentials:

```json
{
  "default": "node-1",
  "nodes": {
    "node-1": {
      "name": "node-1",
      "host": "192.0.2.10",
      "port": 2245,
      "user": "admin",
      "bootstrap_user": "root",
      "bootstrap_port": 22,
      "hostname": "node-1",
      "container_runtime": "docker",
      "notes": "Primary cattle server (Docker CE)"
    },
    "worker-2": {
      "name": "worker-2",
      "host": "198.51.100.25",
      "port": 2245,
      "user": "admin",
      "bootstrap_user": "root",
      "bootstrap_port": 22,
      "hostname": "worker-2",
      "container_runtime": "podman",
      "notes": "Secondary worker node (Podman)"
    }
  }
}
```

### B. Node Management Commands (`lamo node`)
* **List all cattle servers and check connectivity:**
  ```bash
  $ ./lamo node list    # or './lamo nodes'
  ==========================================================================================================
   ESTATE SERVERS & CATTLE NODES REGISTRY :: L'Amo Fleet
  ==========================================================================================================
  NODE             HOST:PORT                USER       RUNTIME    STATUS         APPS             ROLE
  ----------------------------------------------------------------------------------------------------------
  node-1 *         192.0.2.10:2245          admin      docker     ONLINE         1 apps           Default Node
  ----------------------------------------------------------------------------------------------------------
  * Default active node. Switch with 'lamo node use <name>' or target with '-n <name>'.
  ```

* **View or update node settings (including zero-lockout live SSH port & key migration):**
  ```bash
  ./lamo node settings                       # Inspect active node settings (alias: ./lamo settings)
  ./lamo node settings --ssh-port 61420      # Safely migrate SSH port (dual-port verify + Fail2ban sync)
  ./lamo node settings --ssh-key ~/.ssh/id_ed25519 --replace-keys  # Safely migrate SSH key (Ed25519/RSA/ECDSA)
  ./lamo node settings --ssh-port 61420 --local-only  # Update inventory/nodes.json & config.env only
  ```

* **Inspect node provisioning state and checksums:**
  ```bash
  ./lamo node status
  ```

* **Inspect real-time host telemetry (CPU, RAM, Swap, Disk, Docker):**
  ```bash
  ./lamo node stats
  ```

* **List applications running on a specific node:**
  ```bash
  ./lamo node apps node-1
  ```

* **Register a new cattle node (CLI or interactive wizard):**
  ```bash
  # Interactive wizard (prompts for node name, host IP, runtime engine, and credentials)
  ./lamo node add

  # Or direct flag-based registration with custom runtime (docker or podman) and retention limits:
  ./lamo node add worker-2 198.51.100.25 --runtime podman --user admin --port 2245 --audit-retention-days 7 --journald-max-use-mb 150
  ```

* **Provision a newly registered node:**
  ```bash
  ./lamo -n worker-2 node setup
  ```

* **Switch the default active server:**
  ```bash
  ./lamo node use worker-2
  ```

* **Target a specific node for any command:**
  ```bash
  ./lamo -n node-1 app list
  ./lamo -n worker-2 app deploy myapp
  ./lamo -n worker-2 app disk
  ./lamo -n worker-2 app visits
  ./lamo -n worker-2 app logs myapp
  ./lamo -n worker-2 node ssh
  ```

---

## 7. Application Lifecycle Management (`lamo app` & `bover`)

The server runtime daemon `bover` (symlinked as `pages`, `lamo`, and `appctl`) acts as a lightweight, zero-dependency PaaS. Commands can be invoked with the namespaced syntax (`./lamo app <action>`) or legacy shorthand (`./lamo <action>`).

* **Fleet Inventory & Status:**
  ```bash
  ./lamo app list              # List applications across all cattle servers
  ./lamo app status myapp      # Container health, HTTP probe, IP, commit & traffic
  ./lamo app stats myapp       # CPU/RAM metrics & historical differential stats
  ./lamo app config myapp      # Routing, slots, build type & masked/unmasked secrets
  ```

### A. Interactive App Setup Wizard (`lamo app add <repo>`)

To add any public or private repository:

```bash
./lamo app add git@github.com:username/myapp.git
```

1. **Automatic Deploy Key Setup:** Generates a dedicated `ed25519` key and configures the host alias in `/opt/apps/.ssh/config`.
2. **Permission Guidance:** If GitHub rejects access (`Permission denied publickey`), `bover` displays the public key and direct settings URL (`https://github.com/owner/repo/settings/keys`).
3. **Stack and Port Detection:**
   * **Docker Compose:** Extracts exposed ports (`ports:` or `expose:`).
   * **Dockerfile:** Extracts `EXPOSE` directive.
   * **Go:** Detects `go.mod` (suggests port 8080).
   * **Node.js:** Detects `package.json` (suggests port 3000).
   * **Python:** Detects `pyproject.toml` or `requirements.txt` (suggests port 8000).
4. **Interactive Prompts:** Confirms domain, internal port, and Continuous Deployment toggle.
5. **Generates `app.json` and deploys immediately with zero downtime.**

### B. Declarative Service Definition (`app.json`)
Each application lives in `/opt/apps/<name>/` with an `app.json` file:

```json
{
  "name": "myapp",
  "domain": "app.example.com",
  "port": 8080,
  "repo": "git@github.com-myapp:username/myapp.git",
  "branch": "master",
  "healthcheck": "/",
  "healthcheck_timeout": 30,
  "auto_deploy": true,
  "keep_versions": 3
}
```

### C. Continuous Deployment via Git Polling
To connect an application already running on the node to a repository, preserving its routes, storage and mounted credentials:

```bash
./lamo -n my-node app config my-app --repo git@github.com:owner/repository.git --branch main --builder dockerfile --auto-deploy
```

If GitHub rejects the node's dedicated key, register the displayed public key as a read-only deploy key and repeat the command. The automatic poller builds on the node and switches traffic after the healthcheck.

When `"auto_deploy": true` is enabled, the `bover-autodeploy.timer` systemd service checks GitHub every 60 seconds using `git ls-remote` (lightweight, under 1 second). When a new commit is detected on `master`, it executes an automated Blue/Green deployment without manual intervention.

If Git reports a local permission error in its metadata or while replacing tracked files, Bover uses its scoped helper to restore group access to the relevant app-owned directories and `FETCH_HEAD`, then retries synchronization once. The helper leaves untracked directories and the data volume out of worktree permission recovery. CI reproduces these failures using separate Linux users and a real Git repository. Run the same harness with `sudo bash tests/git-permission-recovery.sh` on a disposable Linux host with Git, Python, and sudo.

### D. Zero-Downtime Blue/Green Deployment Strategy
When running `./lamo deploy <app>`:
1. **Git Sync:** Fetches latest commits with `git pull` using the isolated GitHub deploy key.
2. **Inactive Slot Target:** If the active slot is `blue`, it deploys to `green` (`<app>-green`), and vice versa.
3. **Build & Start:** Builds the Docker image and starts the container on the internal Docker network `gateway`.
4. **Automated Healthcheck:** Caddy probes the health endpoint (e.g. `http://<app>-green:8080/`) until receiving HTTP 200.
   - If healthcheck fails: the new container is safely stopped and removed. The live slot continues serving traffic untouched.
5. **Zero-Millisecond Caddy Reload:** Updates `/opt/apps/gateway/conf.d/<app>.caddy` and reloads Caddy in 0 ms.
6. **Connection Draining:** Waits 5 seconds for in-flight requests to complete before terminating the previous slot.

### E. Instant Rollback
```bash
./lamo app rollback myapp
```
Bover starts the retained containers from the previous successful revision and checks their health before switching traffic in Caddy. The current revision continues serving until that check passes. A previous slot becomes available after a successful deployment replaces an existing one. Starting another build can reuse the inactive slot. Rollback restores the containers and their revision. Persistent data and database migrations require their own recovery procedure.

---

## 8. Enterprise Caddy ALB Gateway Endpoints

Caddy is configured with enterprise security standards:
* **Restricted TLS Versions:** Enforces **TLS 1.2 and TLS 1.3** exclusively (TLS 1.0 and 1.1 are disabled).
* **Modern AEAD Cipher Suites:** Elliptic curves (`x25519`, `secp256r1`) and AEAD ciphers (ECDHE-ECDSA/RSA with AES-GCM and ChaCha20-Poly1305). Weak ciphers (CBC, 3DES, RC4) are rejected.
* **Strict SNI and HTTP/3:** Configured with `strict_sni_host` and full support for HTTP/1.1, HTTP/2, and HTTP/3 (QUIC).
* **Total Server Fingerprint Removal:**
  * Strips the `Server` header (`-Server`) on both Caddy responses and upstream reverse proxy passes.
  * Strips technology disclosure headers (`-X-Powered-By`, `-X-AspNet-Version`, `-Via`), preventing attackers from identifying underlying frameworks.
* **Security Headers:** Automatic injection of HSTS (`max-age=31536000; includeSubDomains; preload`), `X-Content-Type-Options: nosniff`, `X-Frame-Options: SAMEORIGIN`, and `Referrer-Policy: strict-origin-when-cross-origin`.

---

## 9. Docker Image Retention and Pruning Lifecycle

To prevent old Docker layers and images from exhausting disk space over time, `bover` enforces an automated retention policy (`"keep_versions": 3` by default in `app.json`):
* After each build, the image is tagged immutably with its commit hash (`<app>:<commit>`) and slot.
* `bover` keeps exactly the latest `N` compiled versions, enabling instant rollback without rebuilding.
* Older images not currently in use by active containers are pruned automatically (`docker rmi`).
* Intermediary build layers are reclaimed with `docker image prune -f`.
* Manual cleanup can be triggered with `./lamo prune [app]`.

---

## 10. Deployment Audit History and Telegram Notifications

`bover` logs all deployment events to its SQLite database (`/opt/apps/stats.db`):
* Total deployment count and success rate per application.
* Commit hash and commit message deployed.
* Slot utilized (`blue` or `green`).
* Build and healthcheck duration in seconds.
* Exact error logs in case of failed deployment or rollback.

View deployment history:
```bash
./lamo app history            # Global deployment history
./lamo app history myapp      # History for a specific application
```

### Telegram Notifications
Configure alerts for successful deployments, failures, or preventive rollbacks:
```bash
./lamo telegram --token "<BOT_TOKEN>" --chat-id "<CHAT_ID>" --test
```

Enable monitoring with `./lamo node settings --uptime-monitor on` on a node running the updated Bover worker. This enables three independent checks. The HTTPS watchdog checks the configured health endpoint every five minutes. The metrics sampler checks Caddy logs every two minutes for three or more 5xx responses from the same app within five minutes, even when the health endpoint returns 200. Telegram receives one warning per incident and a recovery after five minutes without another recorded 5xx. Recovery describes the observed traffic, including periods with no requests. The alert contains the node, app and count. It omits request data. The dashboard can be closed. Use `--uptime-monitor off` to disable all three checks.

Every two minutes Bover resolves configured primary domains and redirect aliases. Only when at least one address belongs to [Cloudflare’s published ranges](https://api.cloudflare.com/client/v4/ips) does it download the five public operator lists from [¿Hay ahora fútbol?](https://hayahora.futbol/). It caches the ranges for a day and can reuse them for up to seven days on lookup failure. DNS hosting alone does not trigger a list query. Bover matches addresses locally and sends one Telegram warning per affected app with domains, counts and operators. It sends a recovery when all matches clear and the data is complete. Unavailable DNS or operator lists older than ten minutes cannot confirm recovery. A match suggests a possible regional block. It cannot prove the cause or the impact on every user.

For apps whose Uvicorn server honors `FORWARDED_ALLOW_IPS`, set `"trust_caddy_proxy": true`
to supply only Caddy's addresses on the gateway network when Bover creates a container.
Set `"access_log_skip_paths"` to a list of literal paths or wildcard path patterns for endpoints
whose URLs contain credentials. Caddy excludes those requests and omits Referer headers from
that application's access logs after a deployment or gateway sync. This applies to future logs.

For GitHub repositories that deploy only after CI, set `"ci_failure_alerts": true` in the app's
`app.json` and keep automatic deployments enabled. A GitHub Actions `workflow_run` listener can
publish a lightweight tag named `bover-ci-failure/<phase>/<run-id>/<attempt>/<pr-number>` when
validation, auto-merge, or production promotion fails. Use `validation`, `merge`, or `production`
for the phase and `0` when there is no PR. Bover reads the tags with the app's existing Git deploy
key and sends each failure once to the configured Telegram chat, with a link to the Actions run.

An application can limit its automatic dependency deployments with
`"dependency_deploy_window": {"timezone": "Europe/Madrid", "start": "03:00", "end": "04:00"}`.
The auto-merge workflow adds `Bover-Deploy: dependencies` as a Git commit trailer to each
automated dependency merge. Outside the window, Bover defers a candidate if it includes a
marked commit or a commit authored by Dependabot that is still pending, even when a later commit
was pushed manually. The time window controls when an automatic deployment starts. A manual
`lamo app deploy` can override it.

---

## 11. Storage Monitoring and Historical Differentials (`lamo app disk`)

For storage-intensive applications with SQLite databases and persistent volumes:

* **Granular Breakdown:**
  * **Data / DB:** Database files (`.db`, `.sqlite`) and persistent files in `/opt/apps/<app>/data`.
  * **Code / Git:** Cloned repositories, Git objects, and build artifacts.
  * **Docker Images:** Actual disk footprint of active and retained Docker images.
* **Time Differentials:** Computes storage deltas relative to **1 hour, 24 hours, 7 days, and 30 days ago** using historical samples stored in SQLite.
* **Trend Analysis:** Identifies whether growth is stable (`STABLE`), growing (`GROWING (+X.X MB/d)`), or shrinking (`SHRINKING`).
* **Host Capacity:** Displays used and free capacity on the root partition (`/`).

```bash
./lamo app disk               # Global disk usage across all apps
./lamo app disk myapp         # Detailed breakdown for specific application
```

---

## 12. HTTP Traffic Analytics in Caddy (`lamo app visits`)

Caddy logs incoming HTTP requests to JSON log files rotated per application (`/opt/apps/gateway/logs/<app>-access.log`). `bover` parses these logs in real time:

* **All-time total requests**.
* **Requests in the last 24 hours**.
* **Requests today**.
* **Unique visitors (unique IPs in 24 hours)**.
* **HTTP status code breakdown** (`2xx`, `4xx`, `5xx`).
* **Top requested endpoints and transferred bandwidth**.

```bash
./lamo app visits             # Overview across all applications
./lamo app visits myapp       # Detailed route analysis for specific application
```

---

## 13. Environment Variables and Secrets Hierarchy (`lamo app env`)

To keep secrets secure and prevent applications from reading credentials from neighboring services:

1. **Shared Server Secrets (`/opt/apps/shared/.env`):**
   * Shared global variables across all apps on that server node (e.g. `TZ=Europe/Madrid`, `NODE_ENV=production`).
   * Permissions: `chmod 640` owned by `app:app`.
2. **Isolated App Secrets (`/opt/apps/<app>/.env`):**
   * App-specific secrets (e.g. `DATABASE_URL`, `JWT_SECRET`, API keys).
   * Permissions: `chmod 600` (readable only by the service owner).
   * **Real Container Isolation:** Each container runs in its own process and mount namespace. No container can mount or inspect files from `/opt/apps/<another_app>`. Application variables override shared variables on name collision.

```bash
./lamo app env shared                                   # View shared variables
./lamo app env myapp                                    # View merged variables for myapp
./lamo app env myapp --set "JWT_SECRET=key" --set "W=4" # Set secrets
./lamo app env myapp --unset "JWT_SECRET"               # Unset variable
```

---

### Managed credentials and wildcard TLS

Use node-encrypted credentials for application keyrings and gateway DNS tokens. The values live in root-only, host-bound systemd credentials. Bover materializes them to `/run/bover/credentials` at boot. Application credentials are exposed as read-only files owned by the application UID, and gateway DNS credentials are available only to Caddy and node administrators.

```bash
./lamo -n my-node node update
./lamo -n my-node node secret install
./lamo -n my-node node secret set my-app app-keyring < /path/to/private/keyring
./lamo -n my-node node secret set gateway my-app-dns --prompt
./lamo -n my-node node secret status gateway my-app-dns
```

For recovery on a replacement node, use a portable encrypted backup. Install `age` with native post-quantum support on the source node and on the machine that runs the restore. Generate the age recovery identity off-node, keep it separate from the archive and give Lamo only the public recipient for backup.

```bash
./lamo -n my-node node secret backup my-app app-keyring \
  --recipient "$RECOVERY_RECIPIENT" --output /secure-export/app-keyring.age

./lamo -n replacement node secret restore my-app app-keyring \
  --identity /offline/recovery.identity --archive /secure-export/app-keyring.age
```

Backup encrypts on the source node and creates an archive with mode `0600` without replacing existing files. Restore authenticates the complete archive before sending the secret over SSH. Bover binds the restored secret to the replacement node and refuses to replace an existing credential. Restore the application configuration separately, including any identifier for the active encryption key.

Add the secret references and DNS provider to your `app.json`:

```json
{
  "domain": "example.com",
  "mounted_secrets": ["app-keyring"],
  "wildcard_tls": {
    "wildcard": false,
    "provider": "cloudflare",
    "secret": "my-app-dns"
  }
}
```

Redeploy the app to mount `/run/secrets/app-keyring`. When the Cloudflare token scoped to the application zone is configured, install the DNS-capable gateway and enable the wildcard route. Caddy issues and renews the certificate through Let's Encrypt DNS-01. Verify TLS against the origin before publishing the wildcard DNS record.

```bash
./lamo -n my-node node caddy dns-install
./lamo -n my-node app route my-app --enable-wildcard
curl --resolve clinic.example.com:443:ORIGIN_IP https://clinic.example.com/
./lamo -n my-node app wildcard-dns my-app
```

The DNS command creates one proxied wildcard CNAME to the app's domain. It leaves conflicting records untouched. Renew a gateway token by importing its replacement, then running `node caddy dns-install` so Caddy starts with the new token. Redeploy an app after rotating a credential mounted as a file.

## 14. Multiple Applications on the Same Internal Port

In Docker, two containers cannot bind the same host port (`ports: ["8080:8080"]`). In this platform:
* **Caddy is the only process listening on host ports 80 and 443.**
* All applications communicate exclusively through the internal Docker bridge network `gateway`.
* When deploying, `bover` generates an override with `ports: !reset []` and `expose: ["<port>"]`.
* Multiple applications can listen on the exact same internal port (e.g. `app1` on 8080 and `app2` on 8080) with zero collision. Caddy routes traffic using Docker DNS (`app1-blue:8080`, `app2-blue:8080`).

---

## 15. Safe Application Decommissioning (`lamo app remove`)

To decommission an application cleanly without leaving orphaned containers, stale routing, or losing data:
1. Stops and removes active containers (`blue` and `green`).
2. Removes `/opt/apps/gateway/conf.d/<app>.caddy` and reloads Caddy in 0 ms.
3. Disables and removes `bover-app@<app>.service` in systemd.
4. Prunes Docker images associated with the app.
5. **Creates an automated backup archive** in `/opt/apps/backups/<app>-pre-decommission-<timestamp>.tar.gz` before deleting files.
6. Deletes `/opt/apps/<app>` (or preserves `/opt/apps/<app>/data` when `--keep-data` is supplied).
7. Sends a Telegram confirmation notification with the backup path.

```bash
./lamo app remove myapp               # Interactive confirmation
./lamo app remove myapp --force       # Non-interactive removal
./lamo app remove myapp --keep-data   # Decommission but preserve data volume
```

---

## 15.B. Per-Project Cron Jobs & Execution Audit Registry (`lamo app cron`)

Each application can define scheduled tasks (`crons`) that are guaranteed to execute on time, isolated under the application's dedicated UID (`2001-2999`), with full SQLite execution history (`cron_executions`) and Telegram alerting.

### A. Execution Modes (`exec` vs `run`)
* **`exec` (Default):** Runs the command inside the currently active Blue/Green slot container (`docker exec -u <uid>:<uid> <app>-<slot> sh -c "<command>"`). Automatically follows slot switches during zero-downtime deployments.
* **`run` (Ephemeral Container):** Launches a clean, isolated ephemeral container (`docker run --rm`) using the app's deployed image, CPU/RAM limits, `.env` secrets, and persistent `/data` volume, removing the container immediately upon completion.

### B. Declarative Definition (`app.json` or repo `crons.json`)
You can define crons in `/opt/apps/<app>/app.json` or commit a `crons.json` (or `bover.json`) file in the root of your Git repository (automatically synchronized on every `lamo app deploy`):

```json
{
  "crons": [
    {
      "id": "daily-cleanup",
      "schedule": "0 3 * * *",
      "command": "python manage.py cleartokens",
      "mode": "exec",
      "timeout": 300,
      "enabled": true,
      "notify": "on_failure",
      "allow_overlap": false,
      "description": "Clean expired session tokens every night at 03:00"
    }
  ]
}
```

### C. Guaranteed Execution & Overlap Protection
* Driven by `bover-cron.timer` (systemd timer ticking every minute with `Persistent=true` and `AccuracySec=1s`).
* Tracks minute slots in SQLite (`cron_state`) with a 15-minute catch-up window: if a server is briefly busy or rebooting at the scheduled minute, `bover` catches up automatically (`triggered_by="catchup"`) and guarantees the task never double-fires within the same minute.
* Protects against overlapping runs per job via `flock` (`/opt/apps/<app>/.bover-cron-<id>.lock`) unless `--overlap` is enabled.

### D. CLI Management & Audit Inspection
```bash
# Add or update a cron job for an app
./lamo app cron add myapp daily-cleanup "0 3 * * *" "python manage.py cleartokens"
./lamo app cron add myapp heavy-report "@hourly" "python report.py" --mode run --timeout 600 --notify on_failure

# List all configured cron jobs and their last run status & duration
./lamo app cron list
./lamo app cron list myapp

# Trigger a cron job manually right now and stream its output
./lamo app cron run myapp daily-cleanup

# Pause / resume / remove a cron job
./lamo app cron disable myapp daily-cleanup
./lamo app cron enable myapp daily-cleanup
./lamo app cron remove myapp daily-cleanup

# Inspect execution audit history (status, exit code, duration in seconds, trigger)
./lamo app cron history
./lamo app cron history myapp --job daily-cleanup -n 20

# Inspect full metadata and captured stdout/stderr for a specific execution ID
./lamo app cron show 42
```

---

## 15.C. Automated Cloudflare R2 Backups & Integrity Verification (`lamo app backup`)

The platform includes a built-in automated backup and disaster recovery engine driven by `bover-backup.timer` (running daily at 03:00 UTC) with zero third-party pip dependencies:

### A. Non-Blocking Hot Backup & Pre-Flight Verification
* **Consistent Hot Copy:** For SQLite databases, `bover` leverages the native `sqlite3.backup` API, taking a consistent snapshot without stopping live containers or causing downtime.
* **Pre-Flight Integrity Gate:** Before packaging, `bover` runs `PRAGMA integrity_check` on the database replica. If corruption is detected, the upload is aborted immediately and an alert is dispatched to Telegram.
* **Complete State Packaging:** Includes persistent `/data` volumes, `app.json`, `.env` application secrets, server-wide `shared.env`, and a self-documenting `backup-metadata.json` manifest.
* **Ownership Self-Healing:** After every backup run, file ownership in `/opt/apps/<app>/data` is strictly reconciled to `app_<name>:bover` (mode `0770`/`0660`), preventing WAL/SHM file locking issues.

### B. Remote Cloudflare R2 / S3 Storage (AWS SigV4)
* Direct encrypted upload over HTTPS to Cloudflare R2 or Amazon S3 using pure standard-library AWS Signature Version 4.
* Credentials (`account_id`, `access_key`, `secret_key`, `bucket`) are stored in the host-salted vault (`/opt/apps/.vault/s3.json`, mode `0600`).

### C. Disaster Recovery & Deep Integrity Verification (`verify`)
You can inspect and verify any remote backup in a sandboxed temporary directory to guarantee that what was uploaded is genuine, uncorrupted, and 100% recoverable:

```bash
# List all remote backup archives stored in Cloudflare R2
./lamo app backup list
./lamo app backup list myapp

# Download latest backup from R2 and perform deep sandbox verification
./lamo app backup verify myapp
./lamo app backup verify billing-api

# Trigger immediate backup for one or all applications
./lamo app backup run myapp
./lamo app backup all

# Configure Cloudflare R2 credentials
./lamo app backup config
```

What `verify` tests:
1. **Archive & Checksum:** Validates gzip stream integrity, decompression, and computes SHA-256.
2. **Configuration & Secrets:** Verifies `app.json` syntax and presence of `.env` secret keys.
3. **SQLite PRAGMA Integrity Check:** Connects to each extracted database and executes `PRAGMA integrity_check;` (ensuring `ok`).
4. **Relational Constraints:** Executes `PRAGMA foreign_key_check;` to verify relational consistency.
5. **Schema & Table Record Breakdown:** Queries `sqlite_master` and counts rows across all application tables.

### D. Local Rolling Retention & Disk Protection (`prune`)
To prevent backups from accumulating indefinitely and exhausting VPS disk space:
* **Off-Site vs Local Storage:** Cloudflare R2 retains the remote archives. A rolling copy of recent backups is kept on the VPS in `/opt/apps/backups/<app>/` for instant recovery without network round-trips.
* **Automatic Rotation (Default: 5 Days):** Every backup run automatically rotates the local archive folder, removing files older than 5 days (`keep_local_backups_days`).
* **Safety Lock:** The rotation engine guarantees that at least the most recent backup is always preserved on disk, even if all backups exceed the retention threshold.
* **On-Demand Pruning:** You can manually prune local backups across all apps or for a specific app:

```bash
# Rotate local backups for all applications retaining the last 5 days
./lamo app backup prune

# Rotate with a custom retention window (e.g. 3 days) for a specific app
./lamo app backup prune myapp --days 3
```

### E. Resilient Backup Retries (3 Attempts Spaced 1 Hour Apart)
Transient Cloudflare R2 timeouts, rate limits, or network blips no longer leave the node without backups:
* **SQLite-Backed Retry State:** Failed automated backups are enqueued in `backup_retries` table in `stats.db`. No sleeping processes or blocking systemd units.
* **1-Hour Exponential Spacing:** The minute-tick scheduler (`bover-cron.timer`) checks pending retries. If an attempt fails, it retries up to 3 times spaced 1 hour apart (attempt 1/3 at +1h, 2/3 at +2h, 3/3 at +3h).
* **Crash & Reboot Resilient:** If the node reboots or restarts during the 3-hour retry window, the pending retry state survives and triggers immediately upon reboot.
* **Intelligent Telegram Alerts:**
  * When a failure occurs, notifies the operator with the scheduled next retry time (`HH:MM UTC`).
  * If a retry succeeds, sends a recovery confirmation.
  * If all 3 retries fail over 3 hours, dispatches a critical abandonment alert requiring manual intervention.

```bash
# Inspect active and historical backup retry queue across nodes
./lamo app backup retries
```

---

### F. Opt-in encrypted backup sets (v2)

Bover can copy selected SQLite databases and directories from one or more
LUKS2-backed binds. An app with a v2 `backup` block starts with scheduling
disabled. Apps without the block continue to use their existing `auto_backup`
setting. A v2 block takes precedence over that setting, including when disabled.
Before converting an app that uses v1, record its previous schedule and verify
the final v1 copy. To return to v1, disable the v2 schedule, remove the block
and explicitly set `auto_backup` to the desired value.

Update Bover with `./lamo node update`. Run configuration on the operator's
workstation. The v2 configuration command installs `age` and `zstd` on the node
if needed. Bover's vault can hold a default public recipient. An app can set
`backup.age_recipient` to its own public X25519 recipient. That recipient
takes precedence and Bover encrypts the data and manifest for it alone.

```sh
age-keygen -o backup-identity.txt
./lamo app backup config --v2
```

Keep the private identity on encrypted operator storage with an offline
recovery copy. Retain old identities until all backups encrypted for those
recipients have expired. Configure the bucket separately. For an EU
jurisdiction bucket, choose `eu` in the prompt. Set R2 Lifecycle expiration
to 3 days for `intraday/` and 30 days for `daily/`. Older v1 keys retain their
existing policy. For a separate bucket and retention policy, run
`./lamo app backup config --v2 --destination archive` and set
`"destination": "archive"` inside the app's `backup` block. Both tiers then
use the named bucket and its own vault credentials. Recovery uses an access
file for that bucket. Omitting `destination` uses the shared bucket.

Add the following block to `app.json` on the node. Paths are relative to the
encrypted bind identified by the container target. Ensure the `bover` account
can read the sources and create private staging directories at the volume
roots. Existing deployments commonly grant access via POSIX ACLs.

```json
{
  "backup": {
    "enabled": false,
    "sources": [
      {"target": "/data", "sqlite": ["main.sqlite"], "dirs": ["blobs"]}
    ],
    "intraday": {"enabled": true, "interval_minutes": 30, "include_dirs": false},
    "daily": {"enabled": true, "time_utc": "03:00", "include_dirs": true}
  }
}
```

Run a manual copy and restore it before enabling systemd scheduling. A
manual run leaves scheduling untouched. Disable stops future automatic
runs and leaves uploaded copies available. Run `sudo bover backup reconcile`
on the node after editing schedules of active apps directly in the manifest.

```sh
./lamo app backup run demo --tier daily
./lamo app backup status demo
./lamo app backup enable demo
./lamo app backup disable demo
```

A copy is published when its encrypted manifest is uploaded. An interrupted
run can leave partial objects until their Lifecycle expiration. The daily
example includes attachments. The intraday example includes SQLite only.
Each SQLite snapshot is consistent independently. Directories are copied as
they are read. Applications that require consistency across files or databases
need coordinated capture outside this flow. Estimate retained storage as
compressed set size times copies per day times retention days for each tier.
Intraday supports 15, 20 or 30 minutes. At 30 minutes with the suggested
retention, expect about 144 intraday and 30 daily sets per app.

For recovery after losing the node, keep a separate read-only R2 credential,
the private identity and the application's rebuild configuration and secrets.
On the workstation, install `age` and `zstd` and create an operator-owned
mode-0600 JSON file with `endpoint_url`, `bucket`, `access_key` and `secret_key`.
Use encrypted local storage for verification and restoration. The restore
destination must be a new directory. Restored paths are grouped by their
container bind target. Restore data while the app is stopped and apply its
required ownership and permissions before starting it.

```sh
./lamo app backup list demo --tier daily --access-file r2-readonly.json
./lamo app backup verify demo --tier daily --access-file r2-readonly.json \
  --identity backup-identity.txt --work-dir ./encrypted-work
./lamo app backup restore demo --tier daily --access-file r2-readonly.json \
  --identity backup-identity.txt --output ./encrypted-work/recovered
```

Use `--key` to verify or restore a specific manifest from the listing. Existing
`list` and `verify` commands without `--tier` continue to read v1 backups.

#### Pilot checklist and troubleshooting

1. Keep `backup.enabled` set to `false` while preparing the app. Record the
   encrypted bind targets, which restore points need attachments, and the
   applicable retention policy. The backup includes only the declared sources.
   Keep the app manifest, deploy configuration, and secrets in separate
   recovery storage.
2. Take a manual copy of each planned tier and restore it from an operator
   workstation. Test that the app can use the restored data. Record the
   elapsed backup and restore times and monitor free space, memory, and WAL
   growth. Bover sends each artifact with a single upload, so test the largest
   expected database and directory archive before enabling the timers.
3. Use `backup status` after enabling to confirm the next scheduled run.
   If a scheduled copy fails, check the last error and inspect the
   corresponding node service journal. Repeat verification after the first
   successful scheduled copy. Use `backup disable` to pause scheduling.

```sh
# On the node, using a fictitious app name
sudo journalctl -u bover-backup-v2-demo-intraday.service --since today
sudo journalctl -u bover-backup-v2-demo-daily.service --since today
```

In the status output, a completed upload means Bover published the manifest.
Use workstation verification to confirm the objects can be read, decrypted,
and validated. If the bucket is unreachable or the LUKS2 bind is closed,
check the named destination or volume status before retrying. If listing
finds no manifest for an interrupted upload, use the previous completed copy.

Run `make test` for the regression suite. On disposable Linux with
`cryptsetup`, `age`, `zstd`, ext4 tools, and loop-device support, run
`sudo bash tests/e2e-backup-luks.sh`. The latter test uses real LUKS2 and
`age` with a simulated object store.


## 15.D. Application Security & Container CVE Auditor (`lamo app audit`)

Containerized applications run isolated libraries and base images that standard host `apt upgrade` cannot patch. The built-in vulnerability auditor inspects active containers and git repositories:

* **Trivy Vulnerability Scanner Integration:** Uses standalone `/usr/local/bin/trivy` to scan container images for known vulnerabilities.
* **Zero Noise (`--ignore-unfixed`):** Only alerts for `CRITICAL` and `HIGH` CVEs that have an actual vendor fix or patched version available.
* **Upstream Git Freshness:** Automatically verifies if the application's local repository in `/opt/apps/<app>` is behind `origin/main`.
* **Daily Automated Security Sweep:** `bover-audit.timer` runs daily at 05:00 UTC and dispatches a consolidated Telegram alert if CVEs or updates are detected.

```bash
# Audit all deployed applications on the current node
./lamo app audit

# Audit a specific application
./lamo app audit myapp

# Audit and dispatch Telegram alert if vulnerabilities are found
./lamo app audit myapp --notify
```

---

## 15.E. Encrypted application data volumes (LUKS2)

Protect individual app bind mounts with file-backed LUKS2. Lamo enrolls a
separate boot key, installs the volume configuration, and registers the
bind in the app manifest. systemd unlocks the volume before Docker starts,
using a host-encrypted credential. Keep an independent recovery key off-node.

### Manage encrypted volumes with Lamo

Update an existing node with `./lamo node update` to install the volume
helper and systemd template. The node needs Docker, cryptsetup, systemd
encrypted credentials, and ext4 utilities. Install rsync for migration.

```bash
./lamo app volume create example --target /data --size-gib 10
./lamo app volume migrate example --target /data --size-gib 10
./lamo app volume migrate example --target /data --size-gib 10 --apply
./lamo app volume status example
```

Use **create** for a new or empty bind directory. **Migrate** shows a plan
until `--apply` is supplied. Both commands operate on one app-owned bind
directory. Other mounts, such as a cache, keep their current configuration.
The commands use an interactive recovery passphrase and enroll a separate
boot key. Keep the passphrase outside the node.

Back up the app before a migration. Applying it stops the containers using
the bind, verifies the copied data, switches the mount, and checks that
restarted containers see the encrypted device. If a failure occurs before
the new bind is activated, Lamo attempts to restore the previous directory
and restart the original containers. Once the new bind is active, it keeps
both copies for recovery in case the application has already written new
data. The previous directory is preserved under the hidden path printed
after migration. Treat it as unencrypted until your retention process
retires it.

If interrupted during cutover, use `volume status` to locate the mapper and
maintenance marker. Verify the manifest, mounted device, original copy,
and any writes made after the switch. Restore the original bind or finish
mounting the encrypted volume using the [recovery steps](#verify-boot-and-recovery). Remove the
reported marker only once the intended bind is in place and the app can be
safely restarted. Keep both data copies until recovery is verified.

### Adopt an existing LUKS2 image

Use `adopt` when a LUKS2 image is already mounted at the app's bind
source. Review the plan, then add `--apply`. Lamo checks that the specified
image backs the mounted mapper, tests the existing recovery passphrase,
enrolls a separate boot key, and registers the mount. The current mount,
data, and recovery key are preserved.

```bash
./lamo app volume adopt example --target /data \
  --image /var/lib/encrypted-volumes/example.luks --mapper example-data
./lamo app volume adopt example --target /data \
  --image /var/lib/encrypted-volumes/example.luks --mapper example-data --apply
```

The image must be a private root-owned file on the node. The underlying
mount directory must be root-owned with mode `000` to prevent the non-root
container from writing there if automatic unlock fails. For an existing
binary recovery key, pass `--recovery-key-file` with the path to a private
root-owned file on the node, then return the key to offline storage.

Lamo adds the selected host path to `encrypted_volumes` in `app.json`.
Bover checks the mount before starting, deploying, restarting, rolling
back, running cron, or taking a backup. Use `./lamo app config example --json`
for machine-readable mount status.

### Monitor capacity and grow a volume

Bover checks disk space about every two minutes. It measures the node's
main storage filesystems, the filesystems holding mounted LUKS2 images,
and the mounted volumes themselves. At 80% used it logs a warning, at
95% it escalates to critical, and below 75% it reports recovery. If Telegram
is configured, it sends each alert once and retries failed deliveries on
the next sample. Check the latest log entries with
`journalctl -u bover-metrics.service` on the node.

```bash
./lamo app volume status example
./lamo app volume grow example --target /data --size-gib 20
./lamo app volume grow example --target /data --size-gib 20 --apply
```

`--size-gib` is the new **total image size**. Back up the data before
applying. Lamo checks that the registered volume is mounted from the
expected image and requires room for the increase plus 1 GiB on the host
filesystem. It grows the image, LUKS2 mapper, and ext4 filesystem in place.
The application can keep running. If the command is interrupted, retry
with the same size to complete the remaining steps. Shrinking is unsupported.

### Verify boot and recovery

Test the offline recovery key before a supervised reboot. After the reboot,
check that `./lamo app volume status example` reports `mounted, boot enabled`,
that `./lamo app status example` shows a healthy app, and that the application
can read its data. If unlock fails, inspect the boot unit's journal with
`journalctl -b -u bover-boot-volume@<mapper>.service` on the node.

If automatic unlock fails and the volume is still closed, open it with
the offline recovery key. The following commands prompt for a recovery
passphrase. For a binary recovery key, use `cryptsetup open --key-file`
with the file from trusted storage.

```bash
sudo cryptsetup open --type luks2 /var/lib/encrypted-volumes/example.luks example-data
sudo mount -o nodev,nosuid /dev/mapper/example-data /opt/apps/example/data
findmnt --mountpoint /opt/apps/example/data
sudo systemctl start bover-app@example.service
./lamo app status example
```

When a container has already started with the empty underlying directory
bound, restart that container after confirming the mount.

### What the local key protects

Keep the credential, host-key file, and host configuration outside
application images and application backups. Host-key encryption protects
the credential from unprivileged processes and separates it from the
LUKS2 image. Root or an equivalent host administrator can recover it.
A whole-host snapshot can contain both the host key and the encrypted
credential. Use TPM-backed or external key custody when the threat
includes that snapshot.

## 16. Cinematic Visual Identity Suite (`assets/`)

The platform branding is based on 19th-century Mallorcan agricultural archetypes in the Serra de Tramuntana:

* **L'Amo (The Estate Administrator / Local Multi-Server CLI):**
  Represents estate stewardship, foresight, and high-level orchestration. Depicted walking through plowed terraced fields, wearing a wide-brimmed dark hat, white linen shirt, red sash (*faixa roja*), and shoulder bag, sowing seeds from a wicker basket with the historic stone *possessió* farmhouse in the background.
  * `assets/lamo-avatar.png` (512x512 px): Circular badge avatar with double gold border for Telegram Bot (`@BotFather`).
  * `assets/lamo-logo.png` (800x240 px): Slate banner with circular badge and modern typography.
  * `assets/lamo-favicon-64x64.png`: 64x64 rounded icon for browser dashboards.

* **Es Bover (The Oxen Driver / Server Cattle Daemon):**
  Represents steady, tireless labor and heavy runtime workloads. Depicted with his traditional red cap (*barretina*), rustic wool vest (*armilla*), rope-tied trousers, espadrilles, and long ox-goad staff (*agullada*), driving two draft oxen with a wooden yoke along dry-stone terraces (*pedra en sec*).
  * `assets/bover-avatar.png` (512x512 px): Circular badge avatar with bronze and amber border.
  * `assets/bover-logo.png` (800x240 px): Slate banner for server daemon documentation.
  * `assets/bover-favicon-64x64.png`: 64x64 rounded icon for node monitoring dashboards.

---

## 17. Automated Test Suite

The platform includes comprehensive automated unit tests covering all core components:

```bash
make test
```

The deployment integration test starts a disposable Ubuntu node with systemd, its own Docker daemon, and a loopback SSH port. Chromium registers the node in the dashboard, rejects and retries an incorrect SSH fingerprint, and deploys a sample app from a fixture Git repository. The test verifies the active revision and the response from Caddy over HTTPS using the fixture CA. It also checks Caddy log migration, Dockerfile and Compose deployments, failed health checks, systemd recovery, rollback, and HTTPS after a restart.

CI runs the same test. Local runs require Docker with permission to run a privileged test container, OpenSSH, Node.js, and Playwright's Chromium.

```bash
npm install --no-save --package-lock=false playwright@1.65.1
npx playwright install chromium
python3 tests/e2e-deploy-docker.py
```

### Test Coverage
* `tests/test_lamo.py`: Tests base configuration loading, cattle nodes registry initialization, active node resolution (default and explicit `-n`), node actions (`add`, `use`, `remove`), per-node SSH multiplexing socket paths, CLI argument parsing, and namespace normalization.
* `tests/test_bover.py`: Tests Caddyfile route generation (TLS 1.2/1.3 enforcement, security headers, Server fingerprint header removal), byte parsing and human-readable formatting, declarative `app.json` validation, state persistence, and SQLite database schema initialization.
* `tests/test_state.py`: Tests SHA-256 script checksum calculation, step status resolution (`COMPLETED`, `CHANGED`, `PENDING`), and idempotency predicates.

---

## 18. Command Quick Reference

```bash
# Multi-Server & Cattle Node Management
./lamo node list                 # List all cattle servers, connectivity status, and apps
./lamo node maintenance          # Node package changes, reboots and incidents (also --json)
./lamo node status               # Inspect node provisioning state and checksums
./lamo node stats                # Display host system telemetry (CPU, RAM, Disk, Docker)
./lamo node setup                # Execute pending or changed provisioning steps
./lamo node step <name>          # Execute a single step (e.g. step-swap)
./lamo node ping                 # Test SSH connectivity to target node
./lamo node ssh                  # Open interactive SSH session
./lamo node caddy status         # Inspect live Caddy reverse proxy health, ports & routing
./lamo node caddy stats          # Inspect Caddy CPU/RAM consumption and historical metrics
./lamo node caddy reload         # Hot-reload Caddy configuration with 0 downtime
./lamo node update               # Push latest 'bover' CLI binary to target node
./lamo node use <name>           # Switch default active server node
./lamo node add <name> <ip>      # Register a new cattle server node
./lamo -n <server> <command>     # Direct any command to a specific cattle server

# Application Lifecycle Management
./lamo app list                  # List active applications, domains, and health status
./lamo app status <app>          # Live container health check & HTTP probe
./lamo app stats <app>           # CPU/RAM metrics & historical differential stats
./lamo app config <app>          # Inspect app routing, slots and configuration
./lamo app volume --help         # Create, migrate, adopt, grow or inspect LUKS2 app volumes
./lamo app deploy <app>          # Deploy app with git pull, build, and zero downtime
./lamo app rollback <app>        # Instant rollback to previous slot
./lamo app restart <app>         # Restart active slot with zero downtime
./lamo app logs <app> -f         # Stream live container logs
./lamo app disk                  # Display disk footprints and growth differentials
./lamo app visits                # Display Caddy HTTP requests and analytics
./lamo app env <app>             # Manage application secrets and environment variables
./lamo app history <app>         # View deployment and rollback audit history
./lamo app cron list [app]       # List per-project cron jobs, schedules & last status
./lamo app cron add <app> ...    # Add or update a scheduled cron job (exec or run mode)
./lamo app cron run <app> <id>   # Manually execute a cron job immediately
./lamo app cron history [app]    # View cron execution audit log, exit codes & durations
./lamo app cron show <run_id>    # View full captured stdout/stderr for a cron execution
./lamo app backup                # Run automated backup for all apps
./lamo app backup run <app>      # Trigger immediate backup for specific app(s)
./lamo app backup list [app]     # List remote backup archives stored in Cloudflare R2
./lamo app backup verify <app>   # Deep integrity test (SQLite PRAGMA, schema, secrets & files)
./lamo app backup prune [app]    # Rotate and prune local backups on disk (default: 5 days)
./lamo app backup config         # Configure Cloudflare R2 / S3 vault credentials
./lamo app prune                 # Enforce version retention lifecycle and prune old images
./lamo app autodeploy            # Poll remote git repos and auto-deploy new commits
./lamo app add <repo-url>        # Interactive wizard to clone and configure an app
./lamo app remove <app>          # Decommission and safely remove an application

# Alerts & Notifications
./lamo telegram config           # Configure automated Telegram deployment alerts
./lamo telegram test             # Dispatch a test notification alert

# Local Development & Testing
make test                        # Run automated unit tests
make clean                       # Clean bytecode, pycache and temporary files
```

## Local operations dashboard

Run this from the checkout on your Mac with Python 3 and your existing SSH setup:

```bash
python3 lamo dashboard
```

Open the loopback link printed by Lamo. It contains a fresh access token for this run. The browser removes the token from the URL after loading and keeps it in the tab so reloads work. The first snapshot is collected after the authorized tab connects. The browser refreshes it every minute by default. Choose 2 minutes, 5 minutes, or pause in the toolbar. **Actualizar** requests a snapshot immediately. Use `--port 8766` for another local port, `--demo` for synthetic telemetry, or `--demo-nodes 100` to explore a larger fleet. Demo mode disables app operations and node enrollment. Collection runs in parallel, with at most 16 concurrent SSH sessions.

The dashboard uses the Lamo inventory and each node's SSH identity. It connects in batch mode and requires a verified SSH host key and permission to run Bover as the `bover` user through noninteractive sudo. Update existing nodes with `./lamo -n <node> node update` before using application operations. The update also repairs permissions on existing Caddy access logs while the gateway keeps running.

### Add a node from the dashboard

1. In **Nodos**, choose **Nuevo nodo**. Enter an inventory name such as `vps-demo`, an IP address or hostname, the SSH user and port, and your container runtime. Select **Comprobar conexión**. Lamo uses your workstation's SSH configuration and keys.
2. For a first connection, copy the server key's SHA256 fingerprint from a trusted source such as the provider's console. Paste it into the assistant and check the connection again.
3. Select **Añadir a la flota**. The assistant confirms SSH again, saves the node in the local inventory, and refreshes the fleet. If Bover or its sudo permissions need attention, you can still register the node and check its status again after fixing them.

Use the [node provisioning commands](#provision-your-first-node) to install and configure Bover on a new server. Once the fleet can read the node's telemetry, it can be selected in the app assistant.

### Deploy from the dashboard

1. In **Aplicaciones**, choose **Nueva aplicación**. Select a connected node and enter an app name, a GitHub SSH URL such as `git@github.com:example/demo-app.git`, and the branch. Select **Comprobar repositorio**.
2. For a private repository, add the displayed key in GitHub as a read-only deploy key and check the repository again. Lamo detects a root-level `Dockerfile` or `docker-compose.yml` and suggests a port and health path. With Compose, select the service that should receive web traffic.
3. Point your public hostname at the node. Enter that hostname, confirm the port and health path, then select **Registrar y desplegar**. The checklist shows the build, container health, Caddy route, active revision, and public HTTPS check. Open the URL shown with the result.
4. Open an app row to deploy a newer revision, read its container logs, or return to an available previous revision. The operation panel also shows the build log and a suggested next step after a failure.

Bover polls container health before switching traffic and keeps the active slot live if the candidate fails. If a Caddy reload fails during a dashboard deployment, Bover rechecks candidate health and retries the reload once, then restores the previous route file if the retry fails. After a successful switch, the dashboard retries the public health endpoint up to three times with normal TLS verification. If DNS, TLS or HTTP is still pending, **Volver a comprobar URL** repeats that check without rebuilding. The dashboard checks the configured health path and shows the app's base URL.

Dashboard operation logs are kept in memory while the local process runs. Reloading the tab recovers the execution. Bover's deployment history remains on the node. If an SSH connection drops during a write, refresh the fleet to check the active revision before repeating the operation.

### Node maintenance

Run `./lamo -n demo node update` to install the updated Bover worker on an existing node. In the localhost dashboard, open **Mantenimiento** or follow a node's maintenance link. Choose a node, search package names or versions, and filter by operation. The panel shows the latest 50 events and flags samples older than 15 minutes. Use `./lamo node maintenance demo` or add `--json` for the complete retained history. The CLI uses UTC and the dashboard uses browser time.

Bover samples every five minutes and after success or failure of `apt-daily-upgrade.service`. The first sample imports available APT and dpkg records (current and up to two rotations), visible journal boots and the current boot without replaying old package alerts. SQLite stores confirmed changes, versions and origin when known. A user request is recorded only when APT provides attribution. The hourly pending count uses local APT candidate origins with the Debian-Security label or a suite ending in `-security`. It can lag repository changes and is unknown without Python APT or package indexes. A package update alone does not establish that it fixed a vulnerability.

With Telegram configured, Bover reports changed package batches, changes in pending security counts, required reboots and confirmed schedules. After boot it checks Caddy and active containers. A scheduled time close to boot is a correlation. Each detected boot has its own ID. Bover reports failures and recovery of the daily APT unit, log access and post-boot services. Undelivered messages remain queued for retry. A lost acknowledgement can cause a repeat. The dashboard can stay closed.

If the sample is stale, check `systemctl status bover-upgrades-notify.timer bover-upgrades-notify.service` on the node. For startup alerts check `systemctl status bover-boot-notify.service`. Bover needs read access to APT history and dpkg logs. The restricted unattended-upgrades log is unnecessary.

### Monitor the fleet

The collector reads the existing Bover SQLite database and application state.

- **Incidents** link to the affected node, app, or infrastructure. Application health comes from the active Docker container and its health check when configured. Caddy health checks the admin API inside its container.
- **Resources** show a live host snapshot and observed per-app means for CPU, RAM, and disk footprint over 1 hour, 24 hours, or 7 days. App CPU uses Docker's scale, where 100% is one logical core. Gaps represent missing samples.
- **HTTP** shows the newest available 24-hour Caddy snapshot from Bover, including 4xx and 5xx classes. The snapshot covers Caddy access logs read by the Bover sampler. A dash means no recent sample.
- **Investigate 5xx responses** by selecting a nonzero fleet or application count. Choose an app to see responses grouped by status, method and normalized path. Expand a request to check Docker diagnostics by timestamp. The dashboard reads up to 100 recent errors from the current Caddy log and retained rotations (including gzip) for the sampled day. Rotation or missing logs can leave gaps. It omits query strings and headers and replaces common identifiers in paths. Treat paths as private. Docker lookups check both slots for the request duration (up to 60 seconds) plus five seconds on either side. They show recognized error signatures from up to 100 lines per slot, without forwarding full messages. Time overlap alone cannot establish cause. The HTTPS uptime probe and HTTP degradation alerts have separate incident states.
- **Deployments and CVEs** show the active revision, latest deployment attempt, and latest stored Bover audit. The interface flags audits older than the active deployment. The expanded app row lists each CVE with severity, affected package, installed version, and fixed version. The dashboard reads existing reports without starting a scan.
- **Infrastructure** lists each configured domain with its app and route type. It compares observed Linux LUKS2 mounts with Bover declarations to identify mounts that are active without a manifest entry. CrowdSec reports cumulative firewall packet drops from the bouncer metrics on the node. It reads the localhost Prometheus endpoint or falls back to the installed `cscli` when the SSH user has noninteractive sudo access. This counter can reset. The CrowdSec section lets you select a node and see packet totals, IP decisions, and the breakdown by origin when `cscli` provides it. The activity view queries a selected node on demand, with 24-hour and 7-day windows and up to 100 recent alerts. It ranks IPs and ranges by alert count when CrowdSec records a ban decision. Expand an alert to see its scenario and the recorded HTTP or SSH context. A domain is associated with an app when it matches the node's configured domains. The active local decision list and the firewall packet counters are separate data sources. Packet drops and logged HTTP requests have different units. Fail2ban shows current and total SSH bans for the `sshd` jail when the SSH user can query it with noninteractive sudo.

The HTTP server binds only to `127.0.0.1`. Keep the access link private. The API requires the per-run token even for connections from another local process. Restart the dashboard to invalidate the previous token. The collector disables SSH agent, X11, tunnel, and port forwarding, uses existing verified host keys, and limits response size and request time. A malformed response marks the affected node as having incomplete telemetry. The dashboard is designed for local access.
