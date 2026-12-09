"""Privileged LUKS2 provisioning for app-owned Docker bind directories."""
import getpass
import hashlib
import json
import os
import re
import secrets
import shutil
import subprocess
import sys
import tempfile
import time
from pathlib import Path

VOLUME_ROOT = Path("/var/lib/bover/volumes")
VOLUME_CONFIG = Path("/etc/bover/volumes")


def volume_parser(parent, *, name="volume"):
    sub = parent.add_parser(name, help="Provision or inspect encrypted app volumes")
    actions = sub.add_subparsers(dest="volume_action", required=True)
    for action in ("create", "migrate", "status"):
        command = actions.add_parser(action)
        command.add_argument("app")
        if action == "status":
            continue
        command.add_argument("--target", default="/data", help="App container bind destination")
        command.add_argument("--size-gib", type=int, required=True)
        if action == "migrate":
            command.add_argument("--apply", action="store_true", help="Execute the migration and stop writers")


def volume_plan(b, cfg, target, size_gib, *, migrating):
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


def enroll_keys(image, secret, credential):
    """Provide passphrases through pipes and the generated key through a memfd."""
    key = secrets.token_bytes(64)
    subprocess.run(["cryptsetup", "luksFormat", "--type", "luks2", "--batch-mode",
                    "--key-file", "-", str(image)], input=secret, check=True)
    fd = os.memfd_create("bover-volume-key", os.MFD_CLOEXEC)
    try:
        os.write(fd, key)
        os.lseek(fd, 0, os.SEEK_SET)
        subprocess.run(["cryptsetup", "luksAddKey", "--batch-mode", "--key-file", "-",
                        str(image), f"/proc/self/fd/{fd}"],
                       input=secret, pass_fds=(fd,), check=True)
    finally:
        os.close(fd)
    for test_key in (key, secret):
        subprocess.run(["cryptsetup", "open", "--test-passphrase", "--key-file", "-", str(image)],
                       input=test_key, check=True)
    subprocess.run(["systemd-creds", "encrypt", "--with-key=host", "--name=volume-key",
                    "-", str(credential)], input=key, check=True)
    os.chmod(credential, 0o600)
    return key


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
        directory.mkdir(mode=0o700, parents=True, exist_ok=True)
        if directory.resolve() != directory or directory.stat().st_uid != 0 or directory.stat().st_mode & 0o077:
            raise ValueError(f"{directory} must be a private root-owned directory")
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
                  f"{'mounted' if volume['ready'] else 'blocked'}, boot {'enabled' if enabled else 'disabled'}")
        marker = cfg["_app_dir"] / ".bover-volume-maintenance"
        if marker.exists():
            print(f"Cutover needs operator review: {marker.read_text().strip()}")
            print(f"Application operations are blocked by {marker}.")
        elif not cfg.get("encrypted_volumes"):
            print("No encrypted bind sources declared.")
        return
    migrating = args.volume_action == "migrate"
    source, mapper, volumes = volume_plan(b, cfg, args.target, args.size_gib, migrating=migrating)
    print(f"{args.volume_action.title()} {source} -> {mapper} ({args.size_gib} GiB)")
    if migrating and not args.apply:
        print("Plan only. Apply will stop bind users, verify the copy, and preserve the original directory.")
        return
    if os.geteuid() != 0:
        raise ValueError("Provisioning requires root")
    for tool in ("cryptsetup", "systemd-creds", "fallocate", "mkfs.ext4", "findmnt", "mount",
                 "umount", "systemctl", "docker", *(("rsync",) if migrating else ())):
        if not shutil.which(tool):
            raise ValueError(f"Missing required node tool: {tool}")
    if not Path("/usr/local/libexec/bover-mount-boot-volume").is_file() or not Path(
            "/etc/systemd/system/bover-boot-volume@.service").is_file():
        raise ValueError("Install the current node CLI with lamo node update")
    with b.app_volume_lock(app, exclusive=True):
        cfg = b.load_app_config(app)
        source, mapper, volumes = volume_plan(b, cfg, args.target, args.size_gib, migrating=migrating)
        apply_volume(b, cfg, source, mapper, volumes, args.size_gib, migrating=migrating)
