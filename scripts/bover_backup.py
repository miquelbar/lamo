"""Encrypted backup sets and their operator-side recovery."""
import contextlib
import fcntl
import json
import os
from pathlib import Path, PurePosixPath
import re
import shutil
import signal
import sqlite3
import stat
import subprocess
import sys
import tarfile
import tempfile
import time
from datetime import datetime, timezone
from uuid import uuid4

TIERS = ("intraday", "daily")
RUN_ID = r"[0-9]{8}T[0-9]{6}Z-[a-f0-9]{32}"
WORK_PREFIX = ".bover-backup-v2-"
RESERVE = 64 * 1024 * 1024
MANIFEST_LIMIT = 1024 * 1024
DIRECTORY = os.O_DIRECTORY | os.O_NOFOLLOW
LOCK = Path("/run/lamo-backup.lock")


def scheduled(cfg):
    if "backup" not in cfg:
        return bool(cfg.get("auto_backup"))
    try:
        return configuration(cfg)[0]
    except ValueError:
        return False


def relative_path(value):
    if not isinstance(value, str) or any(ord(char) < 32 or ord(char) == 127 for char in value):
        raise ValueError("Invalid backup path")
    path = PurePosixPath(value)
    if not path.parts or path.is_absolute() or ".." in path.parts or str(path) != value:
        raise ValueError(f"Expected a canonical relative backup path: {value!r}")
    if any(part.startswith(WORK_PREFIX) for part in path.parts):
        raise ValueError("Backup work directories cannot be selected")
    return path


def boolean(mapping, key, default=False):
    value = mapping.get(key, default)
    if type(value) is not bool:
        raise ValueError(f"backup.{key} must be a boolean")
    return value


def configuration(cfg):
    value = cfg.get("backup")
    if not isinstance(value, dict):
        raise ValueError("backup must be an object")
    enabled = boolean(value, "enabled")
    destination_name(value.get("destination", "default"))
    if "age_recipient" in value and not is_age_recipient(value["age_recipient"]):
        raise ValueError("backup.age_recipient must be a public age X25519 recipient")
    sources = value.get("sources")
    if not isinstance(sources, list) or not sources:
        raise ValueError("backup.sources must be a nonempty array")
    targets = set()
    for source in sources:
        if not isinstance(source, dict):
            raise ValueError("Invalid backup source")
        target = source.get("target", "")
        if not isinstance(target, str) or not target.startswith("/") or target == "/":
            raise ValueError("Backup target must identify a container bind")
        relative_path(target[1:])
        if target in targets:
            raise ValueError("Duplicate backup target")
        targets.add(target)
        paths = []
        for kind in ("sqlite", "dirs"):
            entries = source.get(kind, [])
            if not isinstance(entries, list):
                raise ValueError(f"backup {kind} must be an array")
            paths.extend(relative_path(entry) for entry in entries)
        if not paths or any(
            a == b or a in b.parents or b in a.parents
            for index, a in enumerate(paths) for b in paths[index + 1:]
        ):
            raise ValueError("Backup sources must be nonempty and cannot overlap")

    tiers = {}
    for tier in TIERS:
        if tier not in value:
            continue
        options = value[tier]
        if not isinstance(options, dict):
            raise ValueError(f"backup.{tier} must be an object")
        include_dirs = boolean(options, "include_dirs", tier == "daily")
        scheduled = boolean(options, "enabled")
        if tier == "intraday":
            interval = options.get("interval_minutes", 30)
            if type(interval) is not int or interval not in (15, 20, 30):
                raise ValueError("Backup interval must be 15, 20 or 30 minutes")
            calendar = f"*-*-* *:00/{interval}:00 UTC"
        else:
            hour = options.get("time_utc", "03:00")
            if not isinstance(hour, str) or not re.fullmatch(r"(?:[01][0-9]|2[0-3]):[0-5][0-9]", hour):
                raise ValueError("Daily backup time must be HH:MM UTC")
            calendar = f"*-*-* {hour}:00 UTC"
        if not any(s.get("sqlite") or (include_dirs and s.get("dirs")) for s in sources):
            raise ValueError(f"Backup tier {tier} has no data sources")
        tiers[tier] = (scheduled, include_dirs, calendar)
    if enabled and not any(options[0] for options in tiers.values()):
        raise ValueError("Enable at least one backup tier")
    return enabled, sources, tiers


def legacy_scheduled(cfg):
    return "backup" not in cfg and cfg.get("auto_backup") in (True, "yes", "true", 1)


@contextlib.contextmanager
def lock(apps_dir, timeout=90):
    # Alternate app roots are used by the local harness.
    path = LOCK if apps_dir == Path("/opt/apps") else apps_dir / ".backup.lock"
    flags = os.O_RDONLY | os.O_NOFOLLOW
    if path != LOCK:
        flags |= os.O_CREAT
    fd = os.open(path, flags, 0o600)
    try:
        if not stat.S_ISREG(os.fstat(fd).st_mode):
            raise ValueError("Invalid backup lock")
        end = time.monotonic() + timeout
        while True:
            try:
                fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
                break
            except BlockingIOError:
                if time.monotonic() >= end:
                    raise TimeoutError("Another backup is running. Backup lock wait expired.")
                time.sleep(0.1)
        yield
    finally:
        os.close(fd)


def remote_options(api, cfg):
    endpoint = cfg.get("endpoint_url")
    if not endpoint:
        account = cfg.get("account_id", "")
        zone = ".eu" if cfg.get("jurisdiction") == "eu" else ""
        if not re.fullmatch(r"[a-zA-Z0-9-]+", account):
            raise ValueError("Invalid R2 account ID")
        endpoint = f"https://{account}{zone}.r2.cloudflarestorage.com"
    if api._validate_s3_endpoint(endpoint)[2]:
        raise ValueError("Invalid HTTPS backup endpoint")
    result = {"endpoint_url": endpoint}
    for key in ("bucket", "access_key", "secret_key"):
        value = cfg.get(key)
        if not isinstance(value, str) or not value:
            raise ValueError(f"Missing backup setting {key}")
        result[key] = value
    return result


def destination_name(value):
    if not isinstance(value, str) or not re.fullmatch(r"[a-z0-9][a-z0-9-]{0,31}", value):
        raise ValueError("Invalid backup destination name")
    return value


def destination_secret(name):
    name = destination_name(name)
    return "s3" if name == "default" else f"s3-backup-{name}"


def is_age_recipient(value):
    return isinstance(value, str) and re.fullmatch(r"age1[0-9a-z]+", value) is not None


def encryption(api, app_cfg):
    policy = app_cfg["backup"]
    name = policy.get("destination", "default")
    if name == "default":
        cfg = api.load_s3_config() or {}
    else:
        cfg = api.load_vault_secret(destination_secret(name))
        if not isinstance(cfg, dict):
            raise ValueError(f"Configure backup destination {name} before using it")
    options = remote_options(api, cfg)
    recipient = policy.get("age_recipient", cfg.get("age_recipient"))
    if not is_age_recipient(recipient):
        raise ValueError("Configure a public age recipient first")
    return options, recipient


def validate_recipient(recipient):
    if not is_age_recipient(recipient):
        raise ValueError("Expected a public age X25519 recipient")
    subprocess.run(["age", "-r", recipient], input=b"", stdout=subprocess.DEVNULL,
                   check=True, timeout=10)


def bind_paths(cfg, volumes, sources):
    result = []
    for source in sources:
        matches = [spec.split(":")[0] for spec in volumes if spec.split(":")[1] == source["target"]]
        declared = cfg.get("encrypted_volumes")
        if len(matches) != 1 or not isinstance(declared, dict) or matches[0] not in declared:
            raise ValueError(f"Backup target {source['target']} must identify one encrypted bind")
        root = Path(matches[0])
        if not root.is_absolute() or any(ord(char) < 32 or ord(char) == 127 for char in str(root)):
            raise ValueError("Invalid encrypted bind path")
        result.append(root)
    return result


def source_mounts(api, cfg, sources):
    volumes = api.declared_app_volumes(cfg, cfg["_app_dir"])
    roots = bind_paths(cfg, volumes, sources)
    declared = api.encrypted_volume_states(cfg, volumes)
    mounts = []
    for root, source in zip(roots, sources):
        states = [item for item in declared if item["source"] == str(root)]
        if len(states) != 1 or not states[0]["ready"]:
            raise ValueError(f"Backup target {source['target']} has no ready LUKS2 bind")
        mounts.append((root, states[0]["mapper"], source))
    return mounts


def fd_path(fd):
    return Path("/proc/self/fd" if Path("/proc/self/fd").is_dir() else "/dev/fd") / str(fd)


def mount_id(fd):
    info = Path(f"/proc/self/fdinfo/{fd}")
    if info.exists():
        for line in info.read_text().splitlines():
            if line.startswith("mnt_id:"):
                return line.split()[1]
    return os.fstat(fd).st_dev


@contextlib.contextmanager
def source_fd(root_fd, path, directory=False):
    with contextlib.ExitStack() as stack:
        parent = root_fd
        root_mount = mount_id(root_fd)
        fd = root_fd
        for index, part in enumerate(path.parts):
            flags = DIRECTORY if directory or index < len(path.parts) - 1 else os.O_NOFOLLOW | os.O_NONBLOCK
            fd = os.open(part, os.O_RDONLY | flags, dir_fd=parent)
            stack.callback(os.close, fd)
            if mount_id(fd) != root_mount:
                raise ValueError(f"Nested mount inside backup path {path}")
            if index < len(path.parts) - 1:
                parent = fd
        if not directory and not stat.S_ISREG(os.fstat(fd).st_mode):
            raise ValueError(f"Not a regular backup file: {path}")
        yield parent, fd


def check_database(conn):
    if conn.execute("PRAGMA integrity_check").fetchall() != [("ok",)]:
        raise ValueError("SQLite integrity check failed")
    if conn.execute("PRAGMA foreign_key_check").fetchone():
        raise ValueError("SQLite foreign key check failed")


def snapshot(root_fd, path, destination):
    with source_fd(root_fd, path) as (parent, original):
        if shutil.disk_usage(destination.parent).free < RESERVE + 2 * os.fstat(original).st_size:
            raise OSError("Insufficient space for SQLite snapshot")
        if Path("/proc/self/fd").is_dir():
            anchor = fd_path(parent)
        else:
            # F_GETPATH on macOS, where /dev/fd does not support traversal.
            anchor = Path(os.fsdecode(fcntl.fcntl(parent, 50, bytes(1024)).split(b"\0", 1)[0]))
        siblings = (path.name, path.name + "-wal", path.name + "-shm", path.name + "-journal")

        def check_paths():
            for name in siblings:
                try:
                    current = os.stat(name, dir_fd=parent, follow_symlinks=False)
                except FileNotFoundError:
                    if name == path.name:
                        raise
                    continue
                if not stat.S_ISREG(current.st_mode):
                    raise ValueError("Invalid SQLite file or sidecar")
                if name == path.name and not os.path.samestat(current, os.fstat(original)):
                    raise ValueError("SQLite file was replaced during backup")

        check_paths()
        deadline = time.monotonic() + 120

        def progress(*_):
            if time.monotonic() >= deadline:
                raise TimeoutError("SQLite snapshot exceeded its time limit")

        uri = (anchor / path.name).as_uri() + "?mode=ro"
        # MEMORY keeps any SQLite query scratch data within the process.
        with contextlib.closing(sqlite3.connect(uri, uri=True, timeout=2)) as source, \
                contextlib.closing(sqlite3.connect(destination)) as output:
            output.execute("PRAGMA temp_store=MEMORY")
            source.backup(output, pages=128, progress=progress, sleep=0.05)
            check_paths()
            check_database(output)


def archive(root_fd, path, output):
    def append(archive_file, directory_fd, name, member):
        with source_fd(directory_fd, PurePosixPath(name), directory=False) as (_, fd):
            entry = tarfile.TarInfo(member)
            info = os.fstat(fd)
            entry.size = info.st_size
            entry.mode = stat.S_IMODE(info.st_mode) & 0o777
            with os.fdopen(os.dup(fd), "rb") as stream:
                archive_file.addfile(entry, stream)

    def visit(archive_file, directory_fd, prefix=""):
        if prefix:
            entry = tarfile.TarInfo(prefix)
            entry.type = tarfile.DIRTYPE
            entry.mode = 0o700
            archive_file.addfile(entry)
        with os.scandir(directory_fd) as entries:
            for entry in entries:
                member = f"{prefix}/{entry.name}" if prefix else entry.name
                relative_path(member)
                if entry.is_dir(follow_symlinks=False):
                    with source_fd(directory_fd, PurePosixPath(entry.name), directory=True) as (_, child):
                        visit(archive_file, child, member)
                else:
                    append(archive_file, directory_fd, entry.name, member)

    with source_fd(root_fd, path, directory=True) as (_, fd), tarfile.open(fileobj=output, mode="w|") as tar:
        visit(tar, fd)


@contextlib.contextmanager
def process(command, **kwargs):
    child = subprocess.Popen(command, **kwargs)
    try:
        yield child
        if child.wait():
            raise RuntimeError(f"{command[0]} failed")
    finally:
        if child.poll() is None:
            child.kill()
            child.wait()


def encode(destination, recipient, producer):
    limit = shutil.disk_usage(destination.parent).free - RESERVE
    if limit <= 0:
        raise OSError("Insufficient space on backup volume")

    limited_age = [
        sys.executable, "-c",
        "import os, resource, sys; size = int(sys.argv[1]); "
        "resource.setrlimit(resource.RLIMIT_FSIZE, (size, size)); os.execvp('age', sys.argv[2:])",
        str(limit), "age", "-r", recipient,
    ]
    with destination.open("xb") as output, process(
        limited_age, stdin=subprocess.PIPE, stdout=output,
    ) as age, process(
        ["zstd", "--single-thread", "-3", "-q", "-c"], stdin=subprocess.PIPE, stdout=age.stdin,
    ) as zstd:
        age.stdin.close()
        with zstd.stdin as stream:
            producer(stream)


@contextlib.contextmanager
def work_area(api, root, mapper):
    fd = os.open(root, DIRECTORY)
    try:
        anchor = fd_path(fd) if Path("/proc/self/fd").is_dir() else root
        if not api.is_luks2_mount(str(root), mapper) or root.stat().st_dev != os.fstat(fd).st_dev:
            raise ValueError("Backup volume changed before staging")
        for entry in anchor.iterdir():
            if re.fullmatch(re.escape(WORK_PREFIX) + r"[a-z0-9_]{8}", entry.name):
                info = entry.lstat()
                if stat.S_ISDIR(info.st_mode) and info.st_uid == os.geteuid() and info.st_mode & 0o777 == 0o700:
                    shutil.rmtree(entry)
        with tempfile.TemporaryDirectory(prefix=WORK_PREFIX, dir=anchor) as temporary:
            yield fd, Path(temporary)
    finally:
        os.close(fd)


def file_digest(api, path):
    return {"size": path.stat().st_size, "sha256": api._sha256_file(path)}


def publish(api, app, cfg, tier):
    _, sources, tiers = configuration(cfg)
    if tier not in tiers:
        raise ValueError(f"Backup tier {tier} is not configured")
    options, recipient = encryption(api, cfg)
    validate_recipient(recipient)
    started = datetime.now(timezone.utc)
    run = started.strftime("%Y%m%dT%H%M%SZ") + "-" + uuid4().hex
    prefix = f"{tier}/{app}/{run}/"
    include_dirs = tiers[tier][1]
    artifacts = []

    def upload(path, key):
        ok, error = api.s3_sigv4_put(key=key, data=path, **options)
        if not ok:
            raise RuntimeError(f"Backup upload failed: {error}")

    mounts = source_mounts(api, cfg, sources)
    first_root, first_mapper, _ = mounts[0]
    for index, (root, mapper, spec) in enumerate(mounts, 1):
        with work_area(api, root, mapper) as (root_fd, work):
            for kind, field, suffix in (("sqlite", "sqlite", "sqlite"), ("directory", "dirs", "tar")):
                if kind == "directory" and not include_dirs:
                    continue
                for number, name in enumerate(spec.get(field, []), 1):
                    path = relative_path(name)
                    raw = work / "snapshot"
                    encoded = work / "encoded"
                    key = f"{prefix}source-{index:02d}/{kind}-{number:02d}.{suffix}.zst.age"
                    if kind == "sqlite":
                        snapshot(root_fd, path, raw)

                        def producer(stream):
                            with raw.open("rb") as data:
                                shutil.copyfileobj(data, stream)
                    else:
                        def producer(stream):
                            archive(root_fd, path, stream)
                    encode(encoded, recipient, producer)
                    artifacts.append({"kind": kind, "target": spec["target"], "path": name,
                                      "key": key, **file_digest(api, encoded)})
                    upload(encoded, key)
                    encoded.unlink()
                    raw.unlink(missing_ok=True)
    manifest = {"version": 2, "app": app, "tier": tier, "run": run,
                "started_at": started.isoformat(), "completed_at": datetime.now(timezone.utc).isoformat(),
                "include_dirs": include_dirs, "artifacts": artifacts}
    raw_manifest = json.dumps(manifest).encode()
    if len(raw_manifest) > MANIFEST_LIMIT:
        raise ValueError("Backup manifest exceeds its size limit")
    key = prefix + "manifest.json.age"
    with work_area(api, first_root, first_mapper) as (_, work):
        encoded = work / "manifest.age"
        with encoded.open("xb") as output:
            subprocess.run(["age", "-r", recipient], input=raw_manifest, stdout=output, check=True, timeout=30)
        upload(encoded, key)
    return key, sum(item["size"] for item in artifacts)


def state_path(api, app, tier):
    return api.VAULT_DIR / f"backup-v2-{app}-{tier}.json"


def read_state(api, app, tier):
    try:
        return json.loads(state_path(api, app, tier).read_text())
    except FileNotFoundError:
        return {}


@contextlib.contextmanager
def execution_deadline(seconds):
    def interrupted(signum, _frame):
        raise TimeoutError("Backup execution interrupted or exceeded its time limit")

    previous = {sig: signal.signal(sig, interrupted) for sig in (signal.SIGALRM, signal.SIGTERM)}
    signal.alarm(seconds)
    try:
        yield
    finally:
        signal.alarm(0)
        for sig, handler in previous.items():
            signal.signal(sig, handler)


def run(api, app, tier, automated=False, retry=False):
    api.validate_app_name(app)
    with lock(api.APPS_DIR):
        cfg = api.load_app_config(app)
        if cfg is None or "backup" not in cfg:
            if automated:
                return
            raise ValueError(f"No v2 backup configured for {app}")
        enabled, _, tiers = configuration(cfg)
        if automated and (not enabled or not tiers.get(tier, (False,))[0]):
            return
        state = read_state(api, app, tier)
        generation = cfg["backup"].get("schedule_generation")
        if state.get("schedule_generation") != generation:
            state.update(incident=False, attempts=0, retry_at=0)
        if retry and not 0 < state.get("retry_at", 0) <= time.time():
            return
        failure = None
        try:
            with execution_deadline(720):
                with api.app_volume_lock(app):
                    key, size = publish(api, app, cfg, tier)
        except (OSError, ValueError, RuntimeError, sqlite3.Error, subprocess.SubprocessError) as exc:
            failure = str(exc)
        notified = state.get("incident", False)
        now = int(time.time())
        if failure is None:
            state.update(last_complete=key, completed_at=now, incident=False, retry_at=0, attempts=0)
        else:
            state.update(last_error=failure, failed_at=now)
            if automated:
                attempts = state.get("attempts", 0) + 1 if retry else 0
                state.update(incident=True, attempts=attempts,
                             retry_at=now + 120 if attempts < 2 else 0)
        state["schedule_generation"] = generation
        current = api.load_app_config(app) or {}
        current_policy = current.get("backup")
        same_schedule = isinstance(current_policy, dict) and current_policy.get("schedule_generation") == generation
        if not same_schedule:
            state.update(incident=False, attempts=0, retry_at=0)
        api._atomic_write_text(state_path(api, app, tier), json.dumps(state), mode=0o600)
        if same_schedule and ((failure and automated and not notified) or (not failure and notified)):
            api.notify_backup_result(app, failure is None, destination_key=None if failure else key,
                                     file_size_bytes=0 if failure else size,
                                     error=f"{tier}: {failure}" if failure else None,
                                     integrity_summary=f"Backup v2 {tier}")
        if failure is not None:
            raise RuntimeError(failure)
        print(key)


def process_retries(api, now):
    for app, _, cfg in api.iter_valid_app_configs():
        if "backup" not in cfg:
            continue
        try:
            enabled, _, tiers = configuration(cfg)
            if not enabled:
                continue
            for tier, (scheduled, _, _) in tiers.items():
                state = read_state(api, app, tier)
                if (scheduled and cfg["backup"].get("schedule_generation") == state.get("schedule_generation")
                        and 0 < state.get("retry_at", 0) <= now):
                    try:
                        run(api, app, tier, automated=True, retry=True)
                    except (OSError, ValueError, RuntimeError) as exc:
                        print(f"Backup retry for {app}/{tier}: {exc}")
                    return
        except (OSError, ValueError) as exc:
            print(f"Invalid backup configuration for {app}: {exc}")


def check_activation(api, cfg, sources):
    _, recipient = encryption(api, cfg)
    validate_recipient(recipient)
    if not shutil.which("zstd"):
        raise ValueError("Install zstd to enable backups")
    for root, _, source in source_mounts(api, cfg, sources):
        fd = os.open(root, DIRECTORY)
        try:
            if not os.access(root, os.W_OK):
                raise ValueError(f"Bover cannot stage backups on {root}")
            for field in ("sqlite", "dirs"):
                for name in source.get(field, []):
                    with source_fd(fd, relative_path(name), directory=field == "dirs"):
                        pass
        finally:
            os.close(fd)


def set_enabled(api, app, enabled):
    cfg = api.load_app_config(app)
    if cfg is None:
        raise ValueError(f"Unknown application {app}")
    if "backup" not in cfg:
        cfg["auto_backup"] = enabled
    elif enabled:
        if not isinstance(cfg["backup"], dict):
            raise ValueError("Repair the malformed backup block before enabling it")
        if not cfg["backup"].get("enabled", False):
            cfg["backup"]["schedule_generation"] = uuid4().hex
        cfg["backup"]["enabled"] = True
        _, sources, _ = configuration(cfg)
        check_activation(api, cfg, sources)
        cfg["auto_backup"] = False
    else:
        if not isinstance(cfg["backup"], dict):
            raise ValueError("Repair the malformed backup block before enabling it")
        if cfg["backup"].get("enabled", False):
            cfg["backup"]["schedule_generation"] = uuid4().hex
        cfg["backup"]["enabled"] = False
        cfg["auto_backup"] = False
    if not enabled and "backup" in cfg:
        api.save_app_config(app, cfg, disable_invalid_backup=True)
    else:
        api.save_app_config(app, cfg)
    if not enabled:
        for tier in TIERS:
            state = read_state(api, app, tier)
            if state.get("retry_at"):
                state.update(retry_at=0, attempts=0, incident=False)
                api._atomic_write_text(state_path(api, app, tier), json.dumps(state), mode=0o600)


def render_service(description, command, roots, timeout):
    writable = ["/opt/apps"]
    for path in sorted(roots):
        path = str(path).replace("%", "%%").replace("\\", "\\\\").replace('"', '\\"')
        writable.append(f'"-{path}"')
    return f"""[Unit]
Description={description}
After=network.target

[Service]
Type=oneshot
User=bover
Group=bover
ExecStart=/usr/local/bin/bover backup {command}
PrivateTmp=true
ProtectSystem=strict
ProtectHome=read-only
ReadWritePaths={' '.join(writable)}
Nice=15
NoNewPrivileges=true
MemoryMax=256M
TimeoutStartSec={timeout}
"""


def render_timer(description, stem, calendar, random_delay):
    return f"""[Unit]
Description={description}

[Timer]
OnCalendar={calendar}
Persistent=true
RandomizedDelaySec={random_delay}
Unit={stem}.service

[Install]
WantedBy=timers.target
"""


def render_units(app, tier, calendar, roots):
    stem = f"bover-backup-v2-{app}-{tier}"
    service = render_service(f"Bover encrypted backup for {app} ({tier})",
                             f"run {app} --tier {tier} --scheduled", roots, "14min")
    timer = render_timer(f"Bover backup schedule for {app} ({tier})", stem, calendar, "2m")
    return {f"{stem}.service": service, f"{stem}.timer": timer}


def reconcile(iter_configs, write_text, resolve_volumes, units=Path("/etc/systemd/system")):
    desired = {}
    retry_roots = set()
    for app, config_path, cfg in iter_configs():
        if "backup" not in cfg:
            continue
        try:
            enabled, sources, tiers = configuration(cfg)
            if not enabled:
                continue
            roots = bind_paths(cfg, resolve_volumes(cfg, config_path.parent), sources)
        except ValueError as exc:
            print(f"Invalid backup configuration for {app}: {exc}")
            continue
        retry_roots.update(roots)
        for tier, (scheduled, _, calendar) in tiers.items():
            if scheduled:
                desired.update(render_units(app, tier, calendar, roots))
    if desired:
        stem = "bover-backup-v2-retry"
        desired[f"{stem}.service"] = render_service("Bover encrypted backup retries",
                                                   "retry-v2", retry_roots, "14min")
        desired[f"{stem}.timer"] = render_timer("Check Bover encrypted backup retries",
                                               stem, "*-*-* *:*:00 UTC", "0")
    existing = {p.name for p in units.glob("bover-backup-v2-*")
                if re.fullmatch(r"bover-backup-v2-(retry|[a-zA-Z0-9_.-]+-(intraday|daily))\.(service|timer)", p.name)}

    def systemctl(*args):
        subprocess.run(["systemctl", *args], check=True, timeout=30)

    for name in sorted(existing - desired.keys()):
        if name.endswith(".timer"):
            systemctl("disable", "--now", name)
    for name in existing - desired.keys():
        (units / name).unlink()
    for name, content in desired.items():
        path = units / name
        if path.is_symlink() or not path.exists() or path.read_text() != content:
            write_text(path, content, mode=0o644)
    if existing or desired:
        systemctl("daemon-reload")
    for name in sorted(desired):
        if name.endswith(".timer"):
            systemctl("enable", "--now", name)


def status(api, app):
    cfg = api.load_app_config(app)
    if cfg is None:
        raise ValueError(f"Unknown application {app}")
    if "backup" not in cfg:
        print(json.dumps({"version": 1, "enabled": legacy_scheduled(cfg)}))
        return
    enabled, _, tiers = configuration(cfg)
    result = {}
    for tier, (scheduled, _, _) in tiers.items():
        timer = f"bover-backup-v2-{app}-{tier}.timer"
        item = {"enabled": enabled and scheduled, **read_state(api, app, tier)}
        if item["enabled"]:
            result_time = subprocess.run(
                ["systemctl", "show", "-p", "NextElapseUSecRealtime", "--value", timer],
                capture_output=True, text=True, timeout=5,
            )
            item["next"] = result_time.stdout.strip()
        result[tier] = item
    print(json.dumps({"version": 2, "enabled": enabled, "tiers": result}, indent=2))


def manifest_keys(api, remote, app, tier):
    prefix = f"{tier}/{app}/"
    ok, objects = api.s3_sigv4_list(prefix=prefix, **remote)
    if not ok:
        raise RuntimeError(objects)
    pattern = re.escape(prefix) + RUN_ID + r"/manifest\.json\.age"
    return sorted((entry["key"] for entry in objects if re.fullmatch(pattern, entry["key"])), reverse=True)


def operator_remote(api, settings):
    info = settings.stat()
    if not stat.S_ISREG(info.st_mode) or info.st_uid != os.geteuid() or info.st_mode & 0o077:
        raise ValueError("Backup access file must belong to the operator and have mode 0600")
    return remote_options(api, json.loads(settings.read_text()))


def extract_archive(archive_path, destination):
    destination.mkdir(mode=0o700, parents=True)
    with tarfile.open(archive_path, mode="r|") as archive_file:
        for member in archive_file:
            target = destination / relative_path(member.name)
            if member.isdir():
                target.mkdir(mode=0o700, parents=True, exist_ok=True)
            elif member.isfile():
                target.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
                with target.open("xb") as output, archive_file.extractfile(member) as data:
                    shutil.copyfileobj(data, output)
            else:
                raise ValueError("Unsupported archive member")


def restore(api, remote, app, tier, key, identity, destination):
    base = f"{tier}/{app}/"
    if key is None:
        keys = manifest_keys(api, remote, app, tier)
        if not keys:
            raise ValueError(f"No published backup for {app}/{tier}")
        key = keys[0]
    if not re.fullmatch(re.escape(base) + RUN_ID + r"/manifest\.json\.age", key):
        raise ValueError("Invalid v2 manifest key")
    prefix = key.removesuffix("manifest.json.age")
    run_id = prefix.rstrip("/").rsplit("/", 1)[1]
    if destination.exists() or destination.is_symlink():
        raise ValueError("Choose a new destination directory")

    with tempfile.TemporaryDirectory(prefix=".bover-restore-", dir=destination.parent) as temp:
        work = Path(temp)
        recovered = work / "data"
        recovered.mkdir(mode=0o700)
        encrypted = work / "encrypted"
        decoded = work / "decoded"

        def get(remote_key, limit):
            with encrypted.open("wb") as stream:
                ok, error = api.s3_sigv4_get(key=remote_key, destination=stream, limit=limit, **remote)
            if not ok:
                raise RuntimeError(error)

        def decrypt(output, unzip=False):
            command = ["age", "-d", "-i", str(identity), str(encrypted)]
            with output.open("wb") as stream:
                if unzip:
                    with process(command, stdout=subprocess.PIPE) as age:
                        with age.stdout:
                            subprocess.run(["zstd", "-d", "-q", "-c", "-M64MB"],
                                           stdin=age.stdout, stdout=stream, check=True, timeout=720)
                else:
                    subprocess.run(command, stdout=stream, check=True, timeout=30)

        get(key, MANIFEST_LIMIT + 65536)
        decrypt(decoded)
        if decoded.stat().st_size > MANIFEST_LIMIT:
            raise ValueError("Manifest is too large")
        manifest = json.loads(decoded.read_bytes())
        if (manifest["version"], manifest["app"], manifest["tier"], manifest["run"]) != (2, app, tier, run_id):
            raise ValueError("Manifest does not match the requested backup")
        if not isinstance(manifest["artifacts"], list) or not manifest["artifacts"]:
            raise ValueError("Manifest contains no artifacts")
        seen = set()
        for item in manifest["artifacts"]:
            kind, target, name, remote_key = (item[field] for field in ("kind", "target", "path", "key"))
            suffix = {"sqlite": "sqlite", "directory": "tar"}.get(kind)
            if not suffix or not re.fullmatch(
                re.escape(prefix) + rf"source-[0-9]+/{kind}-[0-9]+\.{suffix}\.zst\.age", remote_key,
            ) or remote_key in seen or not target.startswith("/"):
                raise ValueError("Invalid backup manifest artifact")
            seen.add(remote_key)
            target_path = recovered / relative_path(target[1:]) / relative_path(name)
            if type(item["size"]) is not int or item["size"] <= 0 or not re.fullmatch(r"[a-f0-9]{64}", item["sha256"]):
                raise ValueError("Invalid artifact size or checksum")
            get(remote_key, item["size"])
            if file_digest(api, encrypted) != {field: item[field] for field in ("size", "sha256")}:
                raise ValueError("Artifact size or checksum mismatch")
            decrypt(decoded, unzip=True)
            if kind == "sqlite":
                with contextlib.closing(sqlite3.connect(decoded.as_uri() + "?mode=ro", uri=True)) as db:
                    db.execute("PRAGMA trusted_schema=OFF")
                    check_database(db)
                target_path.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
                os.link(decoded, target_path)
                decoded.unlink()
            else:
                extract_archive(decoded, target_path)
        destination.mkdir(mode=0o700)
        try:
            for entry in recovered.iterdir():
                entry.rename(destination / entry.name)
        except OSError:
            shutil.rmtree(destination)
            raise
    print(f"Verified {app}/{tier} backup {run_id}")
