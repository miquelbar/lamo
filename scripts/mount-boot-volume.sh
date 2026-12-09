#!/usr/bin/env bash
set -euo pipefail

: "${IMAGE:?}" "${MAPPER:?}" "${MOUNT_POINT:?}" "${CREDENTIALS_DIRECTORY:?}"
if [[ ! "$MAPPER" =~ ^[a-zA-Z0-9][a-zA-Z0-9_-]*$ || "$MOUNT_POINT" == / ||
    "$IMAGE" != /* || "$MOUNT_POINT" != /* ||
    "$(realpath -e -- "$IMAGE")" != "$IMAGE" ||
    "$(realpath -e -- "$MOUNT_POINT")" != "$MOUNT_POINT" ||
    ! -f "$IMAGE" || ! -d "$MOUNT_POINT" ]]; then
    echo "Invalid encrypted volume configuration" >&2
    exit 1
fi

device=/dev/mapper/$MAPPER
if source=$(findmnt -rn --mountpoint "$MOUNT_POINT" -o SOURCE); then
    if [[ -b "$device" && "$source" -ef "$device" ]]; then exit 0; fi
    echo "A different volume is already mounted at the target" >&2
    exit 1
fi

opened=no
if [[ ! -b "$device" ]]; then
    cryptsetup open --type luks2 --batch-mode --key-file "$CREDENTIALS_DIRECTORY/volume-key" "$IMAGE" "$MAPPER"
    opened=yes
fi
if ! mount -o nodev,nosuid -- "$device" "$MOUNT_POINT"; then
    if [[ "$opened" == yes ]]; then cryptsetup close "$MAPPER"; fi
    exit 1
fi
