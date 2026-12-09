"""Privileged LUKS2 provisioning for app-owned Docker bind directories."""
import getpass
import hashlib
import html
import json
import os
import re
import secrets
import shutil
import socket
import stat
import subprocess
import sys
import tempfile
import time
from pathlib import Path

VOLUME_ROOT = Path("/var/lib/bover/volumes")
VOLUME_CONFIG = Path("/etc/bover/volumes")
GIB = 1024 ** 3


def volume_parser(parent, *, name="volume"):
    sub = parent.add_parser(name, help="Provision or inspect encrypted app volumes")
    actions = sub.add_subparsers(dest="volume_action", required=True)
    for action in ("create", "migrate", "adopt", "grow", "status"):
        command = actions.add_parser(action)
        command.add_argument("app")
        if action == "status":
            continue
        command.add_argument("--target", default="/data", help="App container bind destination")
        if action == "adopt":
            command.add_argument("--image", required=True, help="Absolute path of the existing LUKS2 image on the node")
            command.add_argument("--mapper", required=True, help="Name of the mounted LUKS2 mapper")
            command.add_argument("--recovery-key-file", help="Private root-owned binary recovery key on the node")
            command.add_argument("--apply", action="store_true", help="Enroll a boot key and register the mounted volume")
            continue
        command.add_argument("--size-gib", type=int, required=True)
        if action == "migrate":
            command.add_argument("--apply", action="store_true", help="Execute the migration and stop writers")
        if action == "grow":
            command.add_argument("--apply", action="store_true", help="Grow the mounted ext4 volume to the total requested size")


def volume_bind(b, cfg, target):
    app_dir = cfg["_app_dir"]
    volumes = b.declared_app_volumes(cfg, app_dir)
    if not volumes and target == "/data" and not cfg.get("volumes") and not cfg.get("data_dir"):
        volumes = [f"{app_dir}/data:/data"]
    matches = [spec.split(":") for spec in volumes if spec.split(":")[1].strip() == target]
    if len(matches) != 1:
        raise ValueError(f"{target!r} must identify exactly one configured bind")
    source = Path(matches[0][0].strip())
    if (not source.is_absolute() or source.resolve() != source or source.parent != app_dir
            or source.name.startswith(".")):
        raise ValueError("Provisioning requires a direct, app-owned directory without symlinks")
    if os.path.lexists(source) and not source.is_dir():
        raise ValueError("Bind source must be a directory")
    return source, volumes


def volume_plan(b, cfg, target, size_gib, *, migrating):
    source, volumes = volume_bind(b, cfg, target)
    if str(source) in cfg.get("encrypted_volumes", {}):
        raise ValueError("This bind already has an encrypted volume declaration")
    if size_gib < 1:
        raise ValueError("--size-gib must be positive")
    if migrating and not source.is_dir():
        raise ValueError("The source directory does not exist")
    if not migrating and source.exists() and any(source.iterdir()):
        raise ValueError("The source contains data. Use volume migrate.")
    suffix = hashlib.sha256(f"{cfg['name']}:{target}".encode()).hexdigest()[:10]
    mapper = f"bover-{cfg['name'].replace('.', '-')}-{suffix}"
    return source, mapper, volumes


def mounted_tree(b, source):
    mounts = b.run_cmd(["findmnt", "--json", "--list", "--output", "TARGET"], capture=True)
    return any(Path(row["target"]) == source or source in Path(row["target"]).parents
               for row in json.loads(mounts)["filesystems"])


def bind_users(b, app, source):
    ids = b.run_cmd(["docker", "ps", "-q"], capture=True).split()
    if not ids:
        return []
    containers = json.loads(b.run_cmd(["docker", "inspect", *ids], capture=True))
    users = []
    for container in containers:
        binds = [Path(m["Source"]).resolve() for m in container.get("Mounts", [])
                 if m.get("Type") == "bind" and m.get("Source")]
        if any(source in bind.parents or bind in source.parents for bind in binds):
            raise ValueError("A running container has an overlapping bind; stop it before migrating")
        if source not in binds:
            continue
        slot_names = {f"{app}-blue", f"{app}-green"}
        labels = container["Config"].get("Labels") or {}
        if (container.get("Name", "").lstrip("/") not in slot_names
                and labels.get("com.docker.compose.project") not in slot_names):
            raise ValueError("A container outside this app is using the bind source")
        user = container["Config"].get("User", "").split(":")[0]
        host = container["HostConfig"]
        if not user.isdecimal() or int(user) == 0 or host.get("Privileged"):
            raise ValueError("Encrypted binds require non-root, unprivileged containers")
        if (host.get("RestartPolicy") or {}).get("Name") == "always":
            raise ValueError("Set the bind user's Docker restart policy to unless-stopped before migrating")
        users.append(container["Id"])
    return users


def unlock_test(image, key):
    subprocess.run(["cryptsetup", "open", "--test-passphrase", "--key-file", "-", str(image)],
                   input=key, check=True)


def add_boot_key(image, secret, key):
    """Provide the recovery key through stdin and the new key through a memfd."""
    fd = os.memfd_create("bover-volume-key", os.MFD_CLOEXEC)
    try:
        os.write(fd, key)
        os.lseek(fd, 0, os.SEEK_SET)
        subprocess.run(["cryptsetup", "luksAddKey", "--batch-mode", "--key-file", "-",
                        str(image), f"/proc/self/fd/{fd}"],
                       input=secret, pass_fds=(fd,), check=True)
    finally:
        os.close(fd)
    unlock_test(image, key)


def save_boot_key(credential, key):
    with tempfile.TemporaryDirectory(dir=credential.parent) as stage:
        staged = Path(stage) / "volume-key"
        subprocess.run(["systemd-creds", "encrypt", "--with-key=host", "--name=volume-key",
                        "-", str(staged)], input=key, check=True)
        staged.chmod(0o600)
        os.link(staged, credential)


def enroll_keys(image, secret, credential):
    subprocess.run(["cryptsetup", "luksFormat", "--type", "luks2", "--batch-mode",
                    "--key-file", "-", str(image)], input=secret, check=True)
    unlock_test(image, secret)
    key = secrets.token_bytes(64)
    save_boot_key(credential, key)
    add_boot_key(image, secret, key)
    return key


def private_directory(directory):
    directory.mkdir(mode=0o700, parents=True, exist_ok=True)
    if directory.resolve() != directory or directory.stat().st_uid != 0 or directory.stat().st_mode & 0o077:
        raise ValueError(f"{directory} must be a private root-owned directory")


def private_file(path):
    if (not path.is_absolute() or path.resolve() != path or not path.is_file()
            or path.stat().st_uid != 0 or path.stat().st_mode & 0o077):
        raise ValueError(f"{path} must be a private root-owned regular file without symlinks")
    for parent in path.parents:
        owner = parent.stat()
        if owner.st_uid != 0 or owner.st_mode & 0o022:
            raise ValueError(f"{path} must be under root-owned directories without group or public write access")


def mounted_loop(b, source):
    mounts = b.run_cmd(["findmnt", "-rn", "-o", "MAJ:MIN,FSROOT", "--mountpoint", str(source)], capture=True)
    if not re.fullmatch(r"[0-9]+:[0-9]+ /", mounts):
        raise ValueError("Expected the root of exactly one mounted filesystem at the bind source")
    device = mounts.split()[0]
    slaves = list((Path("/sys/dev/block") / device / "slaves").glob("loop*"))
    if len(slaves) != 1 or not re.fullmatch(r"loop[0-9]+", slaves[0].name):
        raise ValueError("The mounted mapper must use a single loop device")
    image = Path((slaves[0] / "loop/backing_file").read_text().rstrip("\n"))
    return Path("/dev") / slaves[0].name, image


def verify_image_mount(b, source, mapper, image):
    if not b.is_luks2_mount(str(source), mapper):
        raise ValueError("The bind must already be mounted from the specified LUKS2 mapper")
    loop, backing = mounted_loop(b, source)
    if backing != image:
        raise ValueError("The mounted mapper must use the specified loop-backed image")
    return loop


def verify_closed_bind(b, source):
    with tempfile.TemporaryDirectory(prefix="bover-volume-", dir="/run") as directory:
        b.run_cmd(["mount", "--bind", str(source.parent), directory])
        try:
            underlying = (Path(directory) / source.name).lstat()
            if underlying.st_uid != 0 or underlying.st_mode & 0o777 or not stat.S_ISDIR(underlying.st_mode):
                raise ValueError("The unmounted bind directory must be root-owned with mode 000")
        finally:
            b.run_cmd(["umount", directory])


def adopt_volume(b, cfg, source, volumes, args):
    image = Path(args.image)
    mapper = args.mapper
    private_file(image)
    verify_image_mount(b, source, mapper, image)
    verify_closed_bind(b, source)
    bind_users(b, cfg["name"], source)
    private_directory(VOLUME_CONFIG)
    credential = VOLUME_CONFIG / f"{mapper}.cred"
    settings = VOLUME_CONFIG / f"{mapper}.conf"
    unit = f"bover-boot-volume@{mapper}.service"
    expected = f"IMAGE={image}\nMAPPER={mapper}\nMOUNT_POINT={source}\n"
    if os.path.lexists(settings):
        private_file(settings)
        if settings.read_text() != expected:
            raise ValueError("Existing boot configuration differs; inspect it before adopting")
    if os.path.lexists(credential):
        private_file(credential)
        key = subprocess.check_output(["systemd-creds", "decrypt", "--name=volume-key", str(credential), "-"])
        if len(key) != 64:
            raise ValueError("Existing boot credential does not contain a Lamo volume key")
    else:
        key = None
    if key is None or subprocess.run(
            ["cryptsetup", "open", "--test-passphrase", "--key-file", "-", str(image)],
            input=key, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL).returncode:
        if args.recovery_key_file:
            recovery = Path(args.recovery_key_file)
            private_file(recovery)
            with recovery.open("rb") as stream:
                secret = stream.read(8193)
            if not 0 < len(secret) <= 8192:
                raise ValueError("Recovery key file must contain 1–8192 bytes")
        else:
            if not sys.stdin.isatty():
                raise ValueError("An interactive terminal is required for the existing recovery passphrase")
            secret = getpass.getpass("Existing offline recovery passphrase: ").encode()
        unlock_test(image, secret)
        if key is None:
            key = secrets.token_bytes(64)
            save_boot_key(credential, key)
        add_boot_key(image, secret, key)
    if not settings.exists():
        with tempfile.TemporaryDirectory(dir=settings.parent) as stage:
            staged = Path(stage) / "settings"
            staged.write_text(expected)
            staged.chmod(0o600)
            os.link(staged, settings)
    b.run_cmd(["systemctl", "enable", "--now", unit])
    record_manifest(cfg, source, mapper, volumes)
    print(f"Registered {source} using {mapper}.")


def grow_volume(b, source, mapper, size):
    settings = VOLUME_CONFIG / f"{mapper}.conf"
    credential = VOLUME_CONFIG / f"{mapper}.cred"
    private_file(settings)
    private_file(credential)
    lines = settings.read_text().splitlines()
    if (len(lines) != 3 or not lines[0].startswith("IMAGE=")
            or lines[1:] != [f"MAPPER={mapper}", f"MOUNT_POINT={source}"]):
        raise ValueError("Boot configuration does not match the declared bind")
    image = Path(lines[0].removeprefix("IMAGE="))
    private_file(image)
    loop = verify_image_mount(b, source, mapper, image)
    if b.run_cmd(["findmnt", "-rn", "-o", "FSTYPE", "--mountpoint", str(source)], capture=True) != "ext4":
        raise ValueError("Online expansion requires an ext4 filesystem")
    current = image.stat().st_size
    if size < current:
        raise ValueError("Shrinking encrypted volumes is not supported")
    extra = size - current
    if extra:
        available = shutil.disk_usage(image.parent).free
        if available < extra + GIB:
            raise ValueError("Not enough free space for expansion while retaining 1 GiB on the host filesystem")
    loop_sysfs = Path("/sys/class/block") / loop.name
    if any((loop_sysfs / "loop" / setting).read_text().strip() != "0" for setting in ("offset", "sizelimit")):
        raise ValueError("Online expansion requires an unrestricted loop device")
    key = subprocess.check_output(["systemd-creds", "decrypt", "--name=volume-key", str(credential), "-"])
    unlock_test(image, key)
    try:
        if extra:
            b.run_cmd(["fallocate", "--offset", str(current), "--length", str(extra), str(image)])
        b.run_cmd(["losetup", "--set-capacity", str(loop)])
        if int((loop_sysfs / "size").read_text()) * 512 != size:
            raise OSError("The loop device did not adopt the requested size")
        subprocess.run(["cryptsetup", "resize", "--key-file", "-", mapper], input=key, check=True)
        b.run_cmd(["resize2fs", f"/dev/mapper/{mapper}"])
    except (OSError, subprocess.SubprocessError) as exc:
        raise RuntimeError("Expansion did not finish. Retry with the same target size; do not truncate the image.") from exc
    print(f"Expanded {source} to a {size // GIB} GiB image ({capacity_text(source)}).")


def capacity_text(path):
    usage = filesystem_usage(path)
    if usage is None:
        return "capacity unavailable"
    percent, remaining = usage
    return f"{percent:.0f}% used, {remaining / GIB:.2f} GiB free"


def filesystem_usage(path):
    try:
        counts = os.statvfs(path)
    except OSError:
        return None
    used = counts.f_blocks - counts.f_bfree
    total = used + counts.f_bavail
    if total > 0:
        return used * 100 / total, counts.f_bavail * counts.f_frsize


def storage_targets(b):
    roots = [Path("/"), b.APPS_DIR, Path("/var/lib/docker"), Path("/var/lib/containers"), VOLUME_ROOT.parent]
    encrypted = []
    mount_targets = None
    for app, config, cfg in b.iter_valid_app_configs():
        try:
            volumes = b.encrypted_volume_states(cfg, b.declared_app_volumes(cfg, config.parent))
        except (OSError, ValueError):
            continue
        for volume in volumes:
            if not volume["ready"]:
                continue
            source = Path(volume["source"])
            encrypted.append((source, f"{app} encrypted volume {source}"))
            try:
                _, backing = mounted_loop(b, source)
            except (OSError, ValueError, subprocess.SubprocessError):
                continue
            if backing.is_absolute():
                # Even when the image directory is private, its filesystem's mount point can be inspected.
                if mount_targets is None:
                    try:
                        mounts = json.loads(b.run_cmd(["findmnt", "--json", "--list", "-o", "TARGET"], capture=True))
                        mount_targets = [Path(row["target"]) for row in mounts["filesystems"]]
                    except (OSError, ValueError, subprocess.SubprocessError):
                        mount_targets = []
                roots.append(max((path for path in mount_targets if path in backing.parents),
                                 key=lambda path: len(path.parts), default=Path("/")))

    devices = set()
    for path, label in [(path, f"host filesystem {path}") for path in roots] + encrypted:
        try:
            device = path.stat().st_dev
        except OSError:
            continue
        if device not in devices:
            devices.add(device)
            yield path, label


def storage_alert_level(percent, previous):
    if percent >= 95:
        return 2
    if percent >= 80:
        return max(1, previous)
    if percent >= 75:
        return previous
    return 0


def sample_storage_pressure(b):
    with b.get_db() as conn:
        recorded = {path: (level, notified) for path, level, notified in
                    conn.execute("SELECT path, level, notified FROM storage_alerts")}
    node = socket.gethostname()
    for path, label in storage_targets(b):
        usage = filesystem_usage(path)
        if usage is None:
            continue
        percent, free = usage
        previous, notified = recorded.get(str(path), (0, 0))
        level = storage_alert_level(percent, previous)
        if level == previous == notified:
            continue
        status = ("Disk space recovered", "Disk space warning", "Disk space critical")[level]
        message = f"{status} on {node}: {label} ({percent:.1f}% used, {free / GIB:.2f} GiB free)"
        if level != previous:
            print(f"[Storage] {message}", file=sys.stderr)
        if level != notified and b.send_telegram(html.escape(message)):
            notified = level
        with b.get_db() as conn:
            conn.execute("""
                INSERT INTO storage_alerts (path, level, notified) VALUES (?, ?, ?)
                ON CONFLICT(path) DO UPDATE SET level=excluded.level, notified=excluded.notified
            """, (str(path), level, notified))


def copy_data(b, source, stage):
    for options in (["-aHAX", "--numeric-ids", "--one-file-system", "--no-devices", "--no-specials"],
                    ["-aHAXnc", "--numeric-ids", "--one-file-system", "--no-devices",
                     "--no-specials", "--itemize-changes"]):
        result = b.run_cmd(["rsync", *options, "--", f"{source}/", f"{stage}/"], capture=True)
        if "--itemize-changes" in options and result:
            raise RuntimeError("The staged copy did not match the source")


def record_manifest(cfg, source, mapper, volumes):
    update = dict(cfg, volumes=volumes, encrypted_volumes={
        **cfg.get("encrypted_volumes", {}), str(source): mapper,
    })
    path = cfg["_config_path"]
    owner = path.stat()
    document = {key: value for key, value in update.items() if not key.startswith("_")}
    fd, staged = tempfile.mkstemp(prefix=".bover-volume-manifest-", dir=path.parent)
    try:
        with os.fdopen(fd, "w") as stream:
            os.fchown(stream.fileno(), owner.st_uid, owner.st_gid)
            os.fchmod(stream.fileno(), 0o640)
            json.dump(document, stream, indent=2)
            stream.flush()
            os.fsync(stream.fileno())
        os.replace(staged, path)
    finally:
        Path(staged).unlink(missing_ok=True)


def container_bind_uses_device(container, source, device):
    state = container["State"]
    if not state["Running"] or not state["Pid"]:
        return False
    destinations = {m["Destination"] for m in container.get("Mounts", [])
                    if m.get("Type") == "bind" and Path(m["Source"]).resolve() == source}
    try:
        table = Path(f"/proc/{int(state['Pid'])}/mountinfo").read_text()
    except OSError:
        return False
    actual = {re.sub(r"\\([0-7]{3})", lambda m: chr(int(m[1], 8)), mountpoint)
              for _, _, number, _, mountpoint, *_ in [line.split() for line in table.splitlines()]
              if number == device}
    return bool(destinations) and destinations <= actual


def verify_users(b, cfg, containers, source):
    if not containers:
        return
    deadline = time.monotonic() + int(cfg.get("healthcheck_timeout", 30))
    active = b.load_app_state(cfg["name"]).get("container")
    device = b.run_cmd(["findmnt", "-rn", "-o", "MAJ:MIN", "--mountpoint", str(source)], capture=True)
    while time.monotonic() < deadline:
        running = json.loads(b.run_cmd(["docker", "inspect", *containers], capture=True))
        if (len(running) == len(containers)
                and all(container_bind_uses_device(info, source, device) for info in running)
                and (not active or b.probe_app_health(
                    active, cfg["port"], cfg.get("healthcheck", "/"))["responding"])):
            return
        time.sleep(1)
    raise RuntimeError("The migrated containers did not become healthy")


def apply_volume(b, cfg, source, mapper, volumes, size_gib, *, migrating):
    image = VOLUME_ROOT / f"{mapper}.luks"
    settings = VOLUME_CONFIG / f"{mapper}.conf"
    credential = VOLUME_CONFIG / f"{mapper}.cred"
    rollback_dir = source.parent / f".{mapper}.original"
    if mounted_tree(b, source):
        raise ValueError("Refusing to move an existing mount or a directory containing mounts")
    if any(os.path.lexists(p) for p in (image, settings, credential, rollback_dir, Path("/dev/mapper") / mapper)):
        raise ValueError(f"Existing artifacts for {mapper}; inspect them before retrying")
    if not sys.stdin.isatty():
        raise ValueError("An interactive terminal is required to set the recovery passphrase")
    phrase = getpass.getpass("Offline recovery passphrase: ")
    if len(phrase) < 16 or phrase != getpass.getpass("Repeat recovery passphrase: "):
        raise ValueError("Recovery passphrases must match and be at least 16 characters")
    containers = bind_users(b, cfg["name"], source)
    if containers and not migrating:
        raise ValueError("Containers are using this bind. Use volume migrate.")
    for directory in (VOLUME_ROOT, VOLUME_CONFIG):
        private_directory(directory)
    unit = f"bover-boot-volume@{mapper}.service"
    device = f"/dev/mapper/{mapper}"
    marker = source.parent / ".bover-volume-maintenance"
    stopped = False
    switched = False
    committed = False
    try:
        os.close(os.open(image, os.O_CREAT | os.O_EXCL | os.O_WRONLY, 0o600))
        b.run_cmd(["fallocate", "-l", f"{size_gib}G", str(image)])
        key = enroll_keys(image, phrase.encode(), credential)
        subprocess.run(["cryptsetup", "open", "--type", "luks2", "--key-file", "-", str(image), mapper],
                       input=key, check=True)
        b.run_cmd(["mkfs.ext4", "-L", "bover-data", device])
        _, app_uid = b.get_or_create_app_user(cfg["name"])
        stage = Path(tempfile.mkdtemp(prefix="bover-volume-", dir="/run"))
        try:
            b.run_cmd(["mount", "-o", "nodev,nosuid", device, str(stage)])
            try:
                containers = bind_users(b, cfg["name"], source)
                if containers and not migrating:
                    raise RuntimeError("Containers started using this bind during provisioning")
                if containers:
                    stopped = True
                    b.run_cmd(["docker", "stop", *containers])
                if migrating:
                    if bind_users(b, cfg["name"], source):
                        raise RuntimeError("Some containers are still using the source")
                    copy_data(b, source, stage)
                else:
                    if source.exists() and any(source.iterdir()):
                        raise RuntimeError("The bind directory is no longer empty")
                    os.chown(stage, app_uid, app_uid)
                    os.chmod(stage, 0o750)
            finally:
                b.run_cmd(["umount", str(stage)])
        finally:
            stage.rmdir()

        with marker.open("x") as marker_file:
            marker_file.write(f"{mapper} {source}\n")
            marker_file.flush()
            os.fsync(marker_file.fileno())
        switched = True
        if source.exists():
            rollback_dir.mkdir(mode=0o700)
            source.rename(rollback_dir / "data")
        source.mkdir(mode=0)
        settings.write_text(f"IMAGE={image}\nMAPPER={mapper}\nMOUNT_POINT={source}\n")
        settings.chmod(0o600)
        b.run_cmd(["systemctl", "enable", "--now", unit])
        if not b.is_luks2_mount(str(source), mapper):
            raise RuntimeError("The target is not mounted from the expected mapper")
        record_manifest(cfg, source, mapper, volumes)
        committed = True
        if containers:
            b.run_cmd(["docker", "start", *containers])
        verify_users(b, cfg, containers, source)
        marker.unlink()
    except BaseException:
        if not switched:
            if stopped:
                b.run_cmd(["docker", "start", *containers], check=False)
            b.run_cmd(["cryptsetup", "close", mapper], check=False)
        elif not committed:
            try:
                b.run_cmd(["systemctl", "disable", unit], check=False)
                if b.is_luks2_mount(str(source), mapper):
                    b.run_cmd(["umount", str(source)])
                if (rollback_dir / "data").exists():
                    if source.exists():
                        source.rmdir()
                    (rollback_dir / "data").rename(source)
                    rollback_dir.rmdir()
                b.run_cmd(["cryptsetup", "close", mapper], check=False)
                if stopped:
                    b.run_cmd(["docker", "start", *containers])
                marker.unlink()
            except Exception:
                print(f"Rollback needs attention for {mapper}; retained all volume data.", file=sys.stderr)
        else:
            if containers:
                b.run_cmd(["docker", "stop", *containers], check=False)
            print(f"New bind activated. Inspect {source}, {image}, and {rollback_dir}; "
                  "the previous copy may not include new writes.", file=sys.stderr)
        raise
    print(f"Mounted {source} using {mapper}.")
    if rollback_dir.exists():
        print(f"Original directory preserved in {rollback_dir}.")


def verify_tools(tools):
    if os.geteuid() != 0:
        raise ValueError("Provisioning requires root")
    for tool in tools:
        if not shutil.which(tool):
            raise ValueError(f"Missing required node tool: {tool}")
    if not Path("/usr/local/libexec/bover-mount-boot-volume").is_file() or not Path(
            "/etc/systemd/system/bover-boot-volume@.service").is_file():
        raise ValueError("Install the current node CLI with lamo node update")


def manage(b, args):
    app = b.validate_app_name(args.app)
    cfg = b.load_app_config(app)
    if not cfg:
        raise ValueError(f"No manifest for {app!r}")
    if args.volume_action == "status":
        for volume in b.encrypted_volume_states(cfg, b.declared_app_volumes(cfg, cfg["_app_dir"])):
            enabled = b.run_cmd(["systemctl", "is-enabled", f"bover-boot-volume@{volume['mapper']}.service"],
                                capture=True, check=False) == "enabled"
            print(f"{volume['source']} -> {volume['mapper']}: "
                  f"{'mounted' if volume['ready'] else 'blocked'}, boot {'enabled' if enabled else 'disabled'}"
                  f"{', ' + capacity_text(volume['source']) if volume['ready'] else ''}")
        marker = cfg["_app_dir"] / ".bover-volume-maintenance"
        if marker.exists():
            print(f"Cutover needs operator review: {marker.read_text().strip()}")
            print(f"Application operations are blocked by {marker}.")
        elif not cfg.get("encrypted_volumes"):
            print("No encrypted bind sources declared.")
        return
    if args.volume_action == "adopt":
        source, _ = volume_bind(b, cfg, args.target)
        if not re.fullmatch(r"[a-zA-Z0-9][a-zA-Z0-9_-]{0,126}", args.mapper):
            raise ValueError("Invalid LUKS2 mapper name")
        if not Path(args.image).is_absolute() or not all(
                re.fullmatch(r"/[a-zA-Z0-9_./-]+", str(path)) for path in (args.image, source)):
            raise ValueError("Use simple absolute image and bind paths without spaces or special characters")
        print(f"Adopt {source} -> {args.mapper} ({args.image})")
        if not args.apply:
            print("Plan only. Apply checks the mount, enrolls a boot key, and registers the bind.")
            return
        verify_tools(("cryptsetup", "systemd-creds", "findmnt", "mount", "umount", "systemctl", "docker"))
        with b.app_volume_lock(app, exclusive=True):
            cfg = b.load_app_config(app)
            source, volumes = volume_bind(b, cfg, args.target)
            if not re.fullmatch(r"/[a-zA-Z0-9_./-]+", str(source)):
                raise ValueError("Use a simple absolute bind path without spaces or special characters")
            current = cfg.get("encrypted_volumes", {}).get(str(source))
            if current is not None and current != args.mapper:
                raise ValueError("The bind already declares a different mapper")
            adopt_volume(b, cfg, source, volumes, args)
        return
    if args.volume_action == "grow":
        if args.size_gib < 1:
            raise ValueError("--size-gib must be positive")
        source, _ = volume_bind(b, cfg, args.target)
        print(f"Grow {source} to a {args.size_gib} GiB LUKS2 image")
        if not args.apply:
            print("Plan only. Apply checks capacity and grows the mounted ext4 filesystem in place.")
            return
        verify_tools(("cryptsetup", "systemd-creds", "findmnt", "fallocate", "losetup", "resize2fs"))
        with b.app_volume_lock(app, exclusive=True):
            cfg = b.load_app_config(app)
            source, _ = volume_bind(b, cfg, args.target)
            if (source.parent / ".bover-volume-maintenance").exists():
                raise ValueError("Resolve the pending volume cutover before growing the bind")
            mapper = cfg.get("encrypted_volumes", {}).get(str(source), "")
            if not re.fullmatch(r"[a-zA-Z0-9][a-zA-Z0-9_-]{0,126}", mapper):
                raise ValueError("The bind must first be registered as an encrypted volume")
            grow_volume(b, source, mapper, args.size_gib * GIB)
        return
    migrating = args.volume_action == "migrate"
    source, mapper, volumes = volume_plan(b, cfg, args.target, args.size_gib, migrating=migrating)
    print(f"{args.volume_action.title()} {source} -> {mapper} ({args.size_gib} GiB)")
    if migrating and not args.apply:
        print("Plan only. Apply will stop bind users, verify the copy, and preserve the original directory.")
        return
    verify_tools(("cryptsetup", "systemd-creds", "fallocate", "mkfs.ext4", "findmnt", "mount",
                  "umount", "systemctl", "docker", *(("rsync",) if migrating else ())))
    with b.app_volume_lock(app, exclusive=True):
        cfg = b.load_app_config(app)
        source, mapper, volumes = volume_plan(b, cfg, args.target, args.size_gib, migrating=migrating)
        apply_volume(b, cfg, source, mapper, volumes, args.size_gib, migrating=migrating)
