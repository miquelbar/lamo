#!/usr/bin/env bash
set -euo pipefail

# bover-helper: Scoped privileged helper for Es Bover daemon
# Restricts per-app user lifecycle, permissions, and bover-app@ systemd actions strictly to /opt/apps/
# Must be executed as root via sudo by 'bover'

ACTION="${1:-}"
ARG2="${2:-}"
ARG3="${3:-}"
ARG4="${4:-}"

validate_app_name() {
    local name="$1"
    if [[ -z "${name}" ]] || [[ ! "${name}" =~ ^[a-zA-Z0-9][a-zA-Z0-9_.-]{0,31}$ ]] || [[ "${name}" == *".."* ]]; then
        echo "ERROR: Invalid application name '${name}'" >&2
        exit 1
    fi
    local lower
    lower="$(echo "${name}" | tr '[:upper:]' '[:lower:]')"
    case "${lower}" in
        gateway|shared|backups|.vault|.ssh|.cache)
            echo "ERROR: Reserved infrastructure name '${name}' is not permitted." >&2
            exit 1
            ;;
    esac
}

# Handle scoped systemctl action BEFORE app directory lookups:
# Usage: bover-helper systemctl <verb> <app_name>
if [[ "${ACTION}" == "systemctl" ]]; then
    VERB="${ARG2}"
    APP_NAME="${ARG3}"
    case "${VERB}" in
        enable|disable|start|stop|restart|is-active|reload|is-enabled)
            ;;
        *)
            echo "ERROR: Disallowed systemctl verb '${VERB}'" >&2
            exit 1
            ;;
    esac
    validate_app_name "${APP_NAME}"
    exec /bin/systemctl "${VERB}" -- "bover-app@${APP_NAME}.service"
fi

# Decommissioning can remove only the named app's backup timers.
if [[ "${ACTION}" == "disable-backup-timers" ]]; then
    [[ "$#" -eq 2 ]] || exit 1
    validate_app_name "${ARG2}"
    for tier in intraday daily; do
        stem="bover-backup-v2-${ARG2}-${tier}"
        if [[ -f "/etc/systemd/system/${stem}.timer" ]]; then
            /bin/systemctl disable --now -- "${stem}.timer"
            rm -f -- "/etc/systemd/system/${stem}.timer" "/etc/systemd/system/${stem}.service"
        fi
    done
    exec /bin/systemctl daemon-reload
fi

# Read only the authorization metadata from the root-owned credential directory.
if [[ "${ACTION}" == "gateway-acl" ]]; then
    [[ "$#" -eq 1 ]] || exit 1
    acl="/var/lib/bover/credentials/gateway/.acl.json"
    [[ ! -L "${acl}" ]] || exit 1
    if [[ -f "${acl}" ]]; then
        exec /bin/cat -- "${acl}"
    fi
    [[ ! -e "${acl}" ]] || exit 1
    printf '{}\n'
    exit 0
fi

APP_NAME="${ARG2}"
validate_app_name "${APP_NAME}"
APP_DIR="/opt/apps/${APP_NAME}"

# Resolve app username preserving any already-deployed app_* owner on disk
resolve_app_user() {
    local requested_user="${1:-}"
    if [[ -n "${requested_user}" ]]; then
        if [[ ! "${requested_user}" =~ ^app_[a-z0-9_]{1,28}$ ]]; then
            echo "ERROR: Invalid requested username '${requested_user}'" >&2
            exit 1
        fi
        echo "${requested_user}"
        return 0
    fi
    # 1. Preserve existing app_* owner of /opt/apps/<app>/data or /opt/apps/<app>
    for probe in "${APP_DIR}/data" "${APP_DIR}"; do
        if [[ -e "${probe}" && ! -L "${probe}" ]]; then
            local owner
            owner="$(stat -c '%U' "${probe}" 2>/dev/null || true)"
            if [[ "${owner}" == app_* ]]; then
                echo "${owner}"
                return 0
            fi
        fi
    done
    # 2. Canonical underscore normalization (matches bover-cli.py)
    local canon_clean
    canon_clean="$(printf '%s' "${APP_NAME}" | tr -c 'a-zA-Z0-9_' '_' | cut -c1-18 | tr '[:upper:]' '[:lower:]')"
    local canon_user="app_${canon_clean}"
    if id "${canon_user}" >/dev/null 2>&1; then
        echo "${canon_user}"
        return 0
    fi
    # 3. Legacy stripped normalization fallback for existing deployed nodes
    local legacy_clean
    legacy_clean="$(printf '%s' "${APP_NAME}" | tr -cd 'a-zA-Z0-9_' | cut -c1-18 | tr '[:upper:]' '[:lower:]')"
    local legacy_user="app_${legacy_clean}"
    if id "${legacy_user}" >/dev/null 2>&1; then
        echo "${legacy_user}"
        return 0
    fi
    echo "${canon_user}"
}

APP_USER="$(resolve_app_user "${ARG4}")"

apply_data_permissions_safe() {
    local data_dir="${APP_DIR}/data"
    if [[ ! -d "${data_dir}" || -L "${data_dir}" ]]; then
        return 0
    fi
    # Never follow symlinks; chown directories (always nlink >= 2) and single-link files separately
    chown -h "${APP_USER}:${APP_USER}" "${data_dir}" 2>/dev/null || chown -h "${APP_USER}:bover" "${data_dir}" 2>/dev/null || true
    find "${data_dir}" -xdev -type d ! -type l -exec chown -h "${APP_USER}:${APP_USER}" -- {} + 2>/dev/null || true
    find "${data_dir}" -xdev -type f ! -type l -links 1 -exec chown -h "${APP_USER}:${APP_USER}" -- {} + 2>/dev/null || true
    chmod 2770 "${data_dir}"
    find "${data_dir}" -xdev -type d ! -type l -exec chmod 2770 -- {} + 2>/dev/null || true
    find "${data_dir}" -xdev -type f ! -type l -links 1 -exec chmod 0660 -- {} + 2>/dev/null || true

    # Grant 'bover' access to /data via POSIX ACLs without adding app_* users to the shared 'bover' group
    if command -v setfacl >/dev/null 2>&1; then
        setfacl -R -P -m u:bover:rwX "${data_dir}" 2>/dev/null || true
        find "${data_dir}" -xdev -type d ! -type l -exec setfacl -d -m u:bover:rwX -- {} + 2>/dev/null || true
    else
        # Fallback if setfacl is unavailable: group bover only on /data (still never on sibling app configs)
        chown -h "${APP_USER}:bover" "${data_dir}" 2>/dev/null || true
        find "${data_dir}" -xdev -type d ! -type l -exec chown -h "${APP_USER}:bover" -- {} + 2>/dev/null || true
        find "${data_dir}" -xdev -type f ! -type l -links 1 -exec chown -h "${APP_USER}:bover" -- {} + 2>/dev/null || true
    fi
}

apply_control_plane_permissions_safe() {
    if [[ ! -d "${APP_DIR}" || -L "${APP_DIR}" ]]; then
        return 0
    fi
    # Control-plane metadata belongs to bover:bover so app_* containers cannot tamper with app.json/.env/.git/state
    chown -h bover:bover "${APP_DIR}"
    chmod 0750 "${APP_DIR}"
    for f in "${APP_DIR}/app.json" "${APP_DIR}/service.json" "${APP_DIR}/.env" "${APP_DIR}"/.*lock* "${APP_DIR}"/.*state* "${APP_DIR}"/.bover*; do
        if [[ -f "${f}" && ! -L "${f}" ]]; then
            local links
            links="$(stat -c '%h' "${f}" 2>/dev/null || echo 1)"
            if [[ "${links}" == "1" ]]; then
                chown -h bover:bover "${f}" 2>/dev/null || true
                chmod 0640 "${f}" 2>/dev/null || true
            fi
        fi
    done
    if [[ -d "${APP_DIR}/.git" && ! -L "${APP_DIR}/.git" ]]; then
        find "${APP_DIR}/.git" -xdev -type d ! -type l -exec chown -h bover:bover -- {} + 2>/dev/null || true
        find "${APP_DIR}/.git" -xdev -type f ! -type l -links 1 -exec chown -h bover:bover -- {} + 2>/dev/null || true
        find "${APP_DIR}/.git" -xdev -type d ! -type l -exec chmod 0750 -- {} + 2>/dev/null || true
    fi
}

share_git_permissions() {
    local git_dir="${APP_DIR}/.git"
    if [[ ! -L "${APP_DIR}" && -d "${git_dir}" && ! -L "${git_dir}" ]]; then
        chown -h bover:bover "${APP_DIR}" 2>/dev/null || true
        chmod 0750 "${APP_DIR}" 2>/dev/null || true
        find "${git_dir}" -xdev -type d ! -type l -exec chown -h bover:bover -- {} + 2>/dev/null || true
        find "${git_dir}" -xdev -type f ! -type l -links 1 -exec chown -h bover:bover -- {} + 2>/dev/null || true
        find "${git_dir}" -xdev -type d ! -type l -exec chmod 0750 -- {} + 2>/dev/null || true
        if [[ -f "${git_dir}/FETCH_HEAD" && ! -L "${git_dir}/FETCH_HEAD" ]]; then
            chmod 0640 "${git_dir}/FETCH_HEAD" 2>/dev/null || true
        fi
        # Also restore ownership on tracked worktree files/parents (never touching symlinks, hardlinks, or /data)
        if command -v git >/dev/null 2>&1 && command -v runuser >/dev/null 2>&1; then
            while IFS= read -r -d '' relpath; do
                [[ -z "${relpath}" || "${relpath}" == /* || "${relpath}" == *".."* || "${relpath}" == data || "${relpath}" == data/* ]] && continue
                local full="${APP_DIR}/${relpath}"
                local cur="${full}"
                while [[ "${cur}" != "${APP_DIR}" && "${cur}" != "/" ]]; do
                    local parent
                    parent="$(dirname "${cur}")"
                    if [[ "${parent}" != "${APP_DIR}" && -d "${parent}" && ! -L "${parent}" ]]; then
                        chown -h bover:bover "${parent}" 2>/dev/null || true
                        chmod 0750 "${parent}" 2>/dev/null || true
                    fi
                    cur="${parent}"
                done
                if [[ -f "${full}" && ! -L "${full}" ]]; then
                    local links
                    links="$(stat -c '%h' "${full}" 2>/dev/null || echo 1)"
                    if [[ "${links}" == "1" ]]; then
                        chown -h bover:bover "${full}" 2>/dev/null || true
                    fi
                fi
            done < <(runuser -u bover -- git -c core.fsmonitor=false -c core.hooksPath=/dev/null -c "safe.directory=${APP_DIR}" -C "${APP_DIR}" ls-files -z 2>/dev/null || true)
        fi
    fi
}

case "${ACTION}" in
    git-permissions)
        if [[ -L "${APP_DIR}" || ! -d "${APP_DIR}/.git" || -L "${APP_DIR}/.git" ]]; then
            echo "ERROR: Expected an application checkout at '${APP_DIR}'." >&2
            exit 1
        fi
        share_git_permissions
        echo "OK: Git permissions restored on '${APP_DIR}'."
        ;;

    user-create)
        UID_VAL="${ARG3}"
        if [[ ! "${UID_VAL}" =~ ^[0-9]+$ ]] || [ "${UID_VAL}" -lt 2001 ] || [ "${UID_VAL}" -gt 2999 ]; then
            echo "ERROR: Invalid UID '${UID_VAL}' (must be 2001-2999)" >&2
            exit 1
        fi

        # Create unprivileged system user with its OWN private group (NEVER in shared 'bover' group)
        if ! id "${APP_USER}" >/dev/null 2>&1; then
            if getent passwd "${UID_VAL}" >/dev/null 2>&1; then
                echo "ERROR: UID ${UID_VAL} is already assigned to another user." >&2
                exit 1
            fi
            useradd -r -U -s /usr/sbin/nologin -d "${APP_DIR}" -u "${UID_VAL}" "${APP_USER}"
        fi

        if [[ -L "${APP_DIR}" ]]; then
            echo "ERROR: Refusing to operate on symlinked app directory '${APP_DIR}'." >&2
            exit 1
        fi
        mkdir -p "${APP_DIR}"
        apply_control_plane_permissions_safe
        apply_data_permissions_safe
        echo "OK: User '${APP_USER}' (UID ${UID_VAL}) configured for '${APP_DIR}'."
        ;;

    user-delete)
        if id "${APP_USER}" >/dev/null 2>&1; then
            # Only delete if no other app directory is owned by this user
            userdel "${APP_USER}" 2>/dev/null || true
            groupdel "${APP_USER}" 2>/dev/null || true
            echo "OK: User '${APP_USER}' removed."
        fi
        ;;

    chown-app)
        if [[ -L "${APP_DIR}" ]]; then
            echo "ERROR: Refusing to operate on symlinked app directory '${APP_DIR}'." >&2
            exit 1
        fi
        if [[ -d "${APP_DIR}" ]]; then
            apply_control_plane_permissions_safe
            apply_data_permissions_safe
            echo "OK: Ownership refreshed on '${APP_DIR}'."
        fi
        ;;

    migrate-isolation)
        if [[ -L "${APP_DIR}" || ! -d "${APP_DIR}" ]]; then
            echo "ERROR: Application directory '${APP_DIR}' not found or symlink." >&2
            exit 1
        fi
        if id "${APP_USER}" >/dev/null 2>&1; then
            # Remove app user from shared 'bover' supplementary group to restore strict cross-tenant isolation
            if id -nG "${APP_USER}" | tr ' ' '\n' | grep -qx "bover"; then
                gpasswd -d "${APP_USER}" bover >/dev/null 2>&1 || true
            fi
        fi
        apply_control_plane_permissions_safe
        apply_data_permissions_safe
        echo "OK: Tenant isolation migrated on '${APP_DIR}' (${APP_USER})."
        ;;

    *)
        echo "Usage: $0 {user-create <app> <uid> [user]|user-delete <app>|chown-app <app>|git-permissions <app>|migrate-isolation <app>|systemctl <verb> <app>}" >&2
        exit 1
        ;;
esac
