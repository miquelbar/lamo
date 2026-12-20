"""Run Lamo, Bover and Caddy on a disposable SSH node with nested Docker.

Run python3 tests/e2e-deploy-docker.py on a development machine with Docker
and OpenSSH. The fixture uses a privileged Docker-in-Docker container with
its own daemon, no host mounts, and one SSH port bound to localhost.
"""
import json
import os
from pathlib import Path
import re
import secrets
import shlex
import shutil
import socket
import subprocess
import sys
import tempfile
import time

ROOT = Path(__file__).resolve().parents[1]
NODE = "vps-demo-" + secrets.token_hex(4)
BASE_IMAGE = "caddy:2.11.7-alpine"
NODE_IMAGE = f"{NODE}:fixture"
DASHBOARD_APP = "demo-dashboard"
DASHBOARD_DOMAIN = "dashboard-app.example.net"


def run(*command, capture=False, check=True, **options):
    return subprocess.run(command, text=True, capture_output=capture, check=check, **options)


def docker(*command, **options):
    return run("docker", *command, **options)


def remote(*command, **options):
    return docker("exec", "-i", NODE, *command, **options)


def write_remote(path, content):
    remote("sh", "-ec", 'cat > "$1"', "fixture", path, input=content)


def read_remote(*command):
    return remote(*command, capture=True).stdout.strip()


def expect_failure(result, *messages):
    output = (result.stdout or "") + (result.stderr or "")
    if result.returncode == 0 or not any(message in output for message in messages):
        raise AssertionError(output)
    print("Observed expected failure:", next(message for message in messages if message in output), flush=True)


def ready(*command, limit=120):
    for _ in range(limit):
        result = remote(*command, capture=True, check=False)
        if result.returncode == 0:
            return
        time.sleep(1)
    raise RuntimeError(f"Fixture did not become ready: {command[0]}")


def exercise_dashboard(lab, environment, ssh_port, fingerprint):
    with socket.socket() as sock:
        sock.bind(("127.0.0.1", 0))
        panel_port = sock.getsockname()[1]
    launcher = """
import runpy
import sys
from pathlib import Path
from unittest.mock import patch

sys.argv = ["lamo", *sys.argv[1:]]
with patch.object(Path, "home", return_value=Path.cwd()):
    runpy.run_path("lamo", run_name="__main__")
"""
    with subprocess.Popen(
        [sys.executable, "-c", launcher, "dashboard", "--port", str(panel_port)],
        env=environment, cwd=lab, stdout=subprocess.PIPE, text=True,
    ) as panel:
        try:
            url = panel.stdout.readline().strip().removeprefix("Lamo · ")
            assert "#access=" in url, "Dashboard did not start"
            run("node", str(ROOT / "tests/fixtures/dashboard-browser.cjs"), input=json.dumps({
                "url": url, "node": NODE, "port": ssh_port, "fingerprint": fingerprint,
                "app": DASHBOARD_APP, "domain": DASHBOARD_DOMAIN,
            }), timeout=180)
        finally:
            panel.terminate()
            panel.wait(timeout=10)


def revision(repository, body, healthy=True):
    write_remote(f"{repository}/index.html", body)
    if healthy:
        write_remote(f"{repository}/health", "ok\n")
    else:
        remote("rm", "-f", f"{repository}/health")
    remote("sudo", "-u", "bover", "git", "-C", repository, "add", "-A")
    remote("sudo", "-u", "bover", "git", "-C", repository, "-c", "user.name=Demo Fixture", "-c", "user.email=demo@example.net",
           "-c", "commit.gpgsign=false", "commit", "-qm", body)
    return read_remote("sudo", "-u", "bover", "git", "-C", repository, "rev-parse", "--short", "HEAD")


def state(app):
    return json.loads(read_remote("cat", f"/opt/apps/{app}/.bover-state.json"))


def body_at(domain):
    return read_remote("curl", "--max-time", "8", "--retry", "4", "--retry-connrefused", "--retry-delay", "1",
                       "--fail", "--silent", "--show-error",
                       "--cacert", "/opt/fixture-root.crt", "--resolve", f"{domain}:443:127.0.0.1",
                       f"https://{domain}/")


def prepare_repository(app, builder, domain, *, dashboard=False):
    repository = f"/opt/fixture-{app}"
    remote("install", "-d", repository)
    remote("git", "-C", repository, "init", "-qb", "main")
    write_remote(f"{repository}/Dockerfile", f'''FROM {BASE_IMAGE}
WORKDIR /srv
COPY . /srv/
EXPOSE 8080
ENTRYPOINT ["caddy", "file-server", "--listen", ":8080", "--root", "/srv"]
''')
    write_remote(f"{repository}/.dockerignore", ".git\napp.json\n.env\n.bover-*\n.lamo-*\n")
    if builder == "compose":
        write_remote(f"{repository}/docker-compose.yml",
                     f"services:\n  web:\n    build: .\n  helper:\n    image: {BASE_IMAGE}\n")
    remote("chown", "-R", "bover:bover", repository)
    if dashboard:
        return repository
    remote("install", "-d", "-o", "bover", "-g", "bover", f"/opt/apps/{app}")
    config = {"name": app, "domain": domain, "port": 8080, "healthcheck": "/health",
              "healthcheck_timeout": 5, "repo": repository, "branch": "main", "type": builder}
    if builder == "compose":
        config["service"] = "web"
    write_remote(f"/opt/apps/{app}/app.json", json.dumps(config))
    remote("chown", "bover:bover", f"/opt/apps/{app}/app.json")
    return repository


def verify_legacy_logs(lamo, app, domain):
    logs = "/opt/apps/gateway/logs"
    current = f"{logs}/{app}-access.log"
    rotated = f"{logs}/{app}-access-previous.log.gz"
    write_remote(rotated, "previous event")
    started = read_remote("docker", "inspect", "--format", "{{.State.StartedAt}}", "caddy-gateway")
    remote("chown", "bover:bover", logs, current, rotated)
    remote("chmod", "0755", logs)
    remote("chmod", "0600", current, rotated)
    for _ in range(2):
        lamo("node", "update")
        # The app unit runs recovery in this test. Keep the periodic poller out of that race.
        remote("systemctl", "stop", "bover-autodeploy.timer")
        assert read_remote("stat", "-c", "%U:%G:%a", logs) == "root:bover:2750"
        assert read_remote("stat", "-c", "%U:%G:%a", current, rotated) == "root:bover:640\nroot:bover:640"
        assert read_remote("sudo", "-u", "bover", "cat", rotated) == "previous event"
        assert body_at(domain) == "revision one"
        assert read_remote("docker", "inspect", "--format", "{{.State.StartedAt}}", "caddy-gateway") == started
    print("Legacy log migration passed twice while HTTPS remained available", flush=True)


def wait_for_revision(app, commit):
    for _ in range(40):
        if state(app)["commit"] == commit:
            return
        time.sleep(1)
    remote("journalctl", "--no-pager", "-n", "25", "-u", f"bover-app@{app}.service")
    raise AssertionError(f"systemd did not recover {app}")


def exercise(lamo, builder):
    app = f"demo-{builder}"
    domain = f"{app}.example.net"
    repo = prepare_repository(app, builder, domain)
    v1 = revision(repo, "revision one")
    lamo("app", "deploy", app)
    remote("sh", "-ec", "docker exec caddy-gateway cat /data/caddy/pki/authorities/local/root.crt >/opt/fixture-root.crt")
    assert body_at(domain) == "revision one"
    remote("sudo", "-u", "bover", "test", "-r", f"/opt/apps/gateway/logs/{app}-access.log")
    live = state(app)
    assert live["commit"] == v1
    if builder == "dockerfile":
        verify_legacy_logs(lamo, app, domain)

    revision(repo, "broken revision", healthy=False)
    expect_failure(lamo("app", "deploy", app, check=False, capture=True), "failed healthcheck")
    assert state(app)["commit"] == v1 and body_at(domain) == "revision one"

    v2 = revision(repo, "revision two")
    crash = """import os, signal, bover_cli
bover_cli._persist_active_deployment = lambda *a, **k: os.kill(os.getpid(), signal.SIGTERM)
bover_cli.deploy_app(%r)
""" % app
    expect_failure(remote("sudo", "-u", "bover", "env", "PYTHONPATH=/usr/local/lib/bover", "python3", "-u", "-c",
                          crash, capture=True, check=False), "preserving deployment journal")
    journal_file = f"/opt/apps/{app}/.bover-deploy-journal.json"
    journal = json.loads(read_remote("cat", journal_file))
    assert journal["route_backup"] is True and journal["phase"] == "switch_traffic"
    assert state(app)["commit"] == v1 and body_at(domain) == "revision two"

    remote("docker", "stop", journal["target_container"])
    expect_failure(lamo("app", "deploy", app, check=False, capture=True), "failed its health check before resuming")
    assert state(app)["commit"] == v1 and body_at(domain) == "revision one"
    assert json.loads(read_remote("cat", journal_file))["deploy_id"] == journal["deploy_id"]

    remote("docker", "start", journal["target_container"])
    remote("systemctl", "start", f"bover-app@{app}.service")
    wait_for_revision(app, v2)
    ready("test", "!", "-e", journal_file, limit=30)
    assert state(app)["commit"] == v2 and body_at(domain) == "revision two"
    assert remote("test", "!", "-e", journal_file, check=False).returncode == 0
    assert remote("test", "!", "-e", f"/opt/apps/gateway/conf.d/.{app}.caddy-before-switch", check=False).returncode == 0
    lamo("app", "rollback", app)
    assert body_at(domain) == "revision one" and state(app)["commit"] == v1
    remote("systemctl", "restart", f"bover-app@{app}.service")
    assert body_at(domain) == "revision one"
    print(f"{builder}: deploy, interrupted switch, systemd recovery and rollback passed", flush=True)


def main():
    with socket.socket() as sock:
        sock.bind(("127.0.0.1", 0))
        port = sock.getsockname()[1]
    with tempfile.TemporaryDirectory(prefix="lamo-node-fixture-") as directory:
        lab = Path(directory).resolve()
        try:
            dockerfile = ROOT / "tests/fixtures/deploy-node.Dockerfile"
            docker("build", "-t", NODE_IMAGE, "-", input=dockerfile.read_text())
            docker("run", "-d", "--privileged", "--cgroupns=private", "--tmpfs", "/run", "--tmpfs", "/run/lock",
                   "--name", NODE, "--publish", f"127.0.0.1:{port}:22", NODE_IMAGE)
            ready("docker", "info")
            remote("docker", "compose", "version")
            remote("systemctl", "is-active", "docker.service")
            write_remote("/etc/ssh/sshd_config.d/00-fixture.conf",
                         "PasswordAuthentication no\nKbdInteractiveAuthentication no\nPermitRootLogin no\nAllowUsers demo-admin\n")
            remote("ssh-keygen", "-A")
            remote("systemctl", "start", "ssh.service")
            if docker("image", "inspect", BASE_IMAGE, capture=True, check=False).returncode:
                docker("pull", BASE_IMAGE)
            with subprocess.Popen(["docker", "save", BASE_IMAGE], stdout=subprocess.PIPE) as image:
                result = subprocess.run(["docker", "exec", "-i", NODE, "docker", "load"], stdin=image.stdout)
                image.stdout.close()
                if image.wait() != 0 or result.returncode != 0:
                    raise RuntimeError("Could not load the fixture base image")
            shutil.copy2(ROOT / "lamo", lab / "lamo")
            shutil.copytree(ROOT / "scripts", lab / "scripts", ignore=shutil.ignore_patterns("__pycache__"))
            shutil.copytree(ROOT / "templates", lab / "templates")
            shutil.copytree(ROOT / "dashboard", lab / "dashboard")
            (lab / "assets").mkdir()
            shutil.copy2(ROOT / "assets/lamo-favicon-64x64.png", lab / "assets")
            (lab / "inventory").mkdir()
            (lab / "inventory" / "config.env").write_text("ADMIN_USER=demo-admin\n")
            run("ssh-keygen", "-q", "-t", "ed25519", "-N", "", "-f", str(lab / "identity"))
            write_remote("/home/demo-admin/.ssh/authorized_keys", (lab / "identity.pub").read_text())
            remote("chown", "demo-admin:demo-admin", "/home/demo-admin/.ssh/authorized_keys")
            remote("chmod", "0600", "/home/demo-admin/.ssh/authorized_keys")
            fingerprint = read_remote("ssh-keygen", "-lf", "/etc/ssh/ssh_host_ed25519_key.pub").split()[1]
            config = lab / "ssh_config"
            config.write_text(f"""Host 127.0.0.1
    StrictHostKeyChecking yes
    UserKnownHostsFile {lab / '.ssh/known_hosts'}
    GlobalKnownHostsFile /dev/null
    IdentityFile {lab / 'identity'}
    IdentitiesOnly yes
    BatchMode yes
""")
            wrappers = lab / "bin"
            wrappers.mkdir()
            for tool in ("ssh", "scp"):
                wrapper = wrappers / tool
                binary = shutil.which(tool)
                wrapper.write_text(f'#!/bin/sh\nexec {shlex.quote(binary)} -F {shlex.quote(str(config))} -o ControlMaster=no -o ControlPath=none "$@"\n')
                wrapper.chmod(0o700)
            environment = {**os.environ, "PATH": f"{wrappers}:{os.environ['PATH']}"}

            def lamo(*args, **options):
                return run(sys.executable, str(lab / "lamo"), *args, cwd=lab, env=environment, **options)

            gateway = "/opt/apps/gateway"
            remote("install", "-d", "-o", "bover", "-g", "bover", "/opt/apps/shared")
            remote("install", "-d", "/tmp/bootstrap/templates/gateway", "/tmp/bootstrap/templates/systemd")
            for file in ("10-setup-gateway-and-cli.sh", "bover-cli.py", "bover_build.py", "bover-helper.sh",
                         "bover_volume.py", "bover_maintenance.py", "bover_backup.py", "mount-boot-volume.sh"):
                write_remote(f"/tmp/bootstrap/{file}", (ROOT / "scripts" / file).read_text())
            for file in (ROOT / "templates").glob("*/*"):
                write_remote(f"/tmp/bootstrap/templates/{file.parent.name}/{file.name}", file.read_text())
            remote("docker", "tag", BASE_IMAGE, "caddy:2-alpine")
            remote("bash", "/tmp/bootstrap/10-setup-gateway-and-cli.sh", "demo-admin", capture=True)
            remote("install", "-m", "0755", "/tmp/bootstrap/bover-helper.sh", "/usr/local/bin/bover-helper")
            remote("sudo", "-u", "bover", "/usr/local/bin/bover", "--help", capture=True)
            template = ROOT / "templates/gateway"
            caddyfile = re.sub(r"\(tls-security\) \{.*?\n\}", "(tls-security) {\n\ttls internal\n}",
                               (template / "Caddyfile").read_text(), flags=re.S)
            caddyfile = caddyfile.replace("{\n", "{\n\tskip_install_trust\n", 1)
            write_remote(f"{gateway}/Caddyfile", caddyfile)
            remote("systemctl", "stop", "bover-autodeploy.timer")
            repository = prepare_repository(DASHBOARD_APP, "dockerfile", DASHBOARD_DOMAIN, dashboard=True)
            commit = revision(repository, "dashboard fixture")
            remote("git", "config", "--system", f"url.file://{repository}.insteadOf",
                   f"git@github.com-{DASHBOARD_APP}:example/{DASHBOARD_APP}.git")
            exercise_dashboard(lab, environment, port, fingerprint)
            remote("sh", "-ec", "docker exec caddy-gateway cat /data/caddy/pki/authorities/local/root.crt >/opt/fixture-root.crt")
            assert state(DASHBOARD_APP)["commit"] == commit
            assert body_at(DASHBOARD_DOMAIN) == "dashboard fixture"
            print("The application installed from the dashboard served the expected revision over verified HTTPS", flush=True)
            lamo("node", "ping")
            lamo("node", "update")
            exercise(lamo, "dockerfile")
            exercise(lamo, "compose")
            docker("restart", NODE)
            for builder in ("dockerfile", "compose"):
                remote_unit = f"bover-app@demo-{builder}.service"
                ready("systemctl", "is-active", remote_unit)
                assert body_at(f"demo-{builder}.example.net") == "revision one"
            print("Both applications returned through HTTPS after the systemd node restarted", flush=True)
        except Exception as failure:
            if isinstance(failure, subprocess.CalledProcessError):
                print(failure.stdout or "", failure.stderr or "", file=sys.stderr)
            docker("logs", "--tail", "35", NODE, check=False)
            raise
        finally:
            docker("rm", "-fv", NODE, check=False)
            docker("image", "rm", NODE_IMAGE, check=False)


if __name__ == "__main__":
    main()
