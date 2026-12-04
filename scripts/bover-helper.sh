#!/usr/bin/env bash
set -euo pipefail

# bover-helper: Scoped privileged helper for Es Bover daemon
# Restricts per-app user lifecycle and permissions strictly to /opt/apps/
# Must be executed as root via sudo by 'bover'

ACTION="${1:-}"
APP_NAME="${2:-}"

# Strict validation: app name must start with alphanumeric and contain only 1-32 chars
if [[ -z "${APP_NAME}" ]] || [[ ! "${APP_NAME}" =~ ^[a-zA-Z0-9][a-zA-Z0-9_.-]{0,31}$ ]] || [[ "${APP_NAME}" == *".."* ]]; then
    echo "ERROR: Invalid application name '${APP_NAME}'" >&2
    exit 1
fi

CLEAN_NAME="$(echo "${APP_NAME}" | tr -cd 'a-zA-Z0-9_' | cut -c1-18 | tr '[:upper:]' '[:lower:]')"
APP_USER="app_${CLEAN_NAME}"
APP_DIR="/opt/apps/${APP_NAME}"

share_worktree_permissions() {
    # Git replaces tracked files by unlinking them in their parent directories.
    # Run both discovery and chmod as the app user. Leave the data volume,
    # untracked directories and paths with symlink components untouched.
    runuser -u "${APP_USER}" -- bash -euo pipefail -c '
        app_dir=$1
        app_user=$2
        cd "$app_dir"
        git ls-files -z | (
            declare -A directories=()
            while IFS= read -r -d "" file; do
                case "$file" in data/*) continue ;; esac
                while [[ "$file" == */* ]]; do
                    file=${file%/*}
                    directories["$file"]=1
                done
            done
            for directory in "${!directories[@]}"; do
                path="$app_dir/$directory"
                if [[ -d "$path" && "$(realpath -e -- "$path")" == "$path" ]]; then
                    find "$path" -maxdepth 0 -type d -user "$app_user" -group bover \
                        ! -perm -2070 -exec chmod g+rws -- {} +
                fi
            done
        )
    ' -- "${APP_DIR}" "${APP_USER}"
}

share_git_permissions() {
    local git_dir="${APP_DIR}/.git"
    if [[ ! -L "${APP_DIR}" && -d "${git_dir}" && ! -L "${git_dir}" ]]; then
        # Fetch runs as bover even after the app user takes ownership.
        # Keep existing directories writable and inherit the bover group.
        runuser -u "${APP_USER}" -- find "${git_dir}" -xdev -type d \
            -user "${APP_USER}" -group bover ! -perm -2070 -exec chmod g+rws {} +
        # Git opens FETCH_HEAD in place instead of replacing it with a lockfile.
        runuser -u "${APP_USER}" -- find "${git_dir}" -maxdepth 1 -type f -name FETCH_HEAD \
            -user "${APP_USER}" -group bover -links 1 ! -perm -0060 -exec chmod g+rw {} +
        share_worktree_permissions
    fi
}

case "${ACTION}" in
    git-permissions)
        if [[ -L "${APP_DIR}" || ! -d "${APP_DIR}/.git" || -L "${APP_DIR}/.git" ]]; then
            echo "ERROR: Expected an application checkout at '${APP_DIR}'." >&2
            exit 1
        fi
        share_git_permissions
        ;;

    user-create)
        UID_VAL="${3:-}"
        # Validate UID is an integer in 2001-2999 range
        if [[ ! "${UID_VAL}" =~ ^[0-9]+$ ]] || [ "${UID_VAL}" -lt 2001 ] || [ "${UID_VAL}" -gt 2999 ]; then
            echo "ERROR: Invalid UID '${UID_VAL}' (must be 2001-2999)" >&2
            exit 1
        fi

        # Create unprivileged system user if it does not exist
        if ! id "${APP_USER}" >/dev/null 2>&1; then
            useradd -r -s /usr/sbin/nologin -d "${APP_DIR}" -u "${UID_VAL}" -G bover "${APP_USER}" 2>/dev/null || true
        else
            usermod -a -G bover "${APP_USER}" 2>/dev/null || true
        fi

        # Ensure directory exists within /opt/apps
        mkdir -p "${APP_DIR}"

        # Strictly set ownership and permissions (group write allows bover daemon state & config tracking)
        chown -R "${APP_USER}:bover" "${APP_DIR}"
        chmod 770 "${APP_DIR}"
        share_git_permissions
        if [[ -d "${APP_DIR}/data" ]]; then
            chmod 2770 "${APP_DIR}/data"
            find "${APP_DIR}/data" -type f -exec chmod 660 {} + 2>/dev/null || true
            find "${APP_DIR}/data" -type d -exec chmod 2770 {} + 2>/dev/null || true
        fi
        if [[ -f "${APP_DIR}/app.json" ]]; then
            chmod 660 "${APP_DIR}/app.json"
        fi
        echo "OK: User '${APP_USER}' (UID ${UID_VAL}) configured for '${APP_DIR}'."
        ;;

    user-delete)
        if id "${APP_USER}" >/dev/null 2>&1; then
            userdel "${APP_USER}" 2>/dev/null || true
            echo "OK: User '${APP_USER}' removed."
        fi
        ;;

    chown-app)
        # Safely re-chown app directory to app_<clean_name>:bover
        if [[ -d "${APP_DIR}" ]]; then
            # Ensure user is in bover group
            if id "${APP_USER}" >/dev/null 2>&1; then
                usermod -a -G bover "${APP_USER}" 2>/dev/null || true
            fi
            chown -R "${APP_USER}:bover" "${APP_DIR}"
            chmod 770 "${APP_DIR}"
            share_git_permissions
            if [[ -d "${APP_DIR}/data" ]]; then
                chmod 2770 "${APP_DIR}/data"
                find "${APP_DIR}/data" -type f -exec chmod 660 {} + 2>/dev/null || true
                find "${APP_DIR}/data" -type d -exec chmod 2770 {} + 2>/dev/null || true
            fi
            if [[ -f "${APP_DIR}/app.json" ]]; then
                chmod 660 "${APP_DIR}/app.json"
            fi
            # Allow bover group read-write access to deployment lock and state files
            for f in "${APP_DIR}"/.*lock* "${APP_DIR}"/.*state* "${APP_DIR}"/.bover* "${APP_DIR}"/app.json; do
                if [[ -e "${f}" ]]; then
                    chmod 660 "${f}" 2>/dev/null || true
                fi
            done
            echo "OK: Ownership refreshed on '${APP_DIR}'."
        fi
        ;;

    *)
        echo "Usage: $0 {user-create <app> <uid>|user-delete <app>|chown-app <app>|git-permissions <app>}" >&2
        exit 1
        ;;
esac
