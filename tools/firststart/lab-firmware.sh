#!/bin/sh
# SPDX-License-Identifier: MIT
# Used unchanged in the production preflight and the disposable guest.
set -eu
chosen=$1
read_version() {
    for key in "aurora,$1-fw-version" "asahi,$1-fw-version" "$2-version" "aurora,$2-version" "asahi,$2-version"; do
        [ -r "$chosen/$key" ] || continue
        value=$(tr -d '\000' < "$chosen/$key")
        case "$value" in *[!0-9miBot.-]*) continue ;; esac
        if printf '%s\n' "$value" | grep -Eq '^([mi]Boot-)?[0-9]+(\.[0-9]+)+$'; then
            printf '%s_firmware=%s\n' "$3" "$value"
            return 0
        fi
    done
    echo "missing $3 firmware version including $2 fallback" >&2
    return 1
}
read_version system iboot1 system
read_version os iboot2 stub
