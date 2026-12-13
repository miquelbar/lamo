#!/usr/bin/env bash
set -euo pipefail

# Run as root on a disposable Linux host with device-mapper and loop support.
repo_dir="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
[[ "$(uname -s)" == Linux && "${EUID}" == 0 ]]
for tool in age age-keygen cryptsetup findmnt mkfs.ext4 mount python3 zstd; do
    command -v "${tool}" >/dev/null
done

scratch="$(mktemp -d)"
mapper="lamo-backup-e2e-$(basename "${scratch}" | tr -cd '[:alnum:]')"
volume="${scratch}/mounted-volume"
mounted=false
opened=false
cleanup() {
    if "${mounted}"; then umount "${volume}"; fi
    if "${opened}"; then cryptsetup close "${mapper}"; fi
    rm -rf -- "${scratch}"
}
trap cleanup EXIT
mkdir "${volume}"
chmod 0700 "${scratch}"
age-keygen -o "${scratch}/unlock-identity.txt"
unlock_recipient="$(age-keygen -y "${scratch}/unlock-identity.txt")"
head -c 64 /dev/urandom | age -r "${unlock_recipient}" -o "${scratch}/volume-key.age"
truncate -s 256M "${scratch}/volume.img"
age -d -i "${scratch}/unlock-identity.txt" "${scratch}/volume-key.age" |
    cryptsetup luksFormat --batch-mode --type luks2 --pbkdf pbkdf2 --pbkdf-force-iterations 1000 \
        --key-file - "${scratch}/volume.img"
age -d -i "${scratch}/unlock-identity.txt" "${scratch}/volume-key.age" |
    cryptsetup open --type luks2 --key-file - "${scratch}/volume.img" "${mapper}"
opened=true
mkfs.ext4 -q "/dev/mapper/${mapper}"
mount -o nodev,nosuid "/dev/mapper/${mapper}" "${volume}"
mounted=true
cd "${repo_dir}"
LAMO_TEST_LUKS_MOUNT="${volume}" LAMO_TEST_LUKS_MAPPER="${mapper}" \
    PYTHONDONTWRITEBYTECODE=1 python3 -m unittest discover -s tests -p test_backup_v2.py \
    -k test_real_luks_and_application_age_round_trip -v
