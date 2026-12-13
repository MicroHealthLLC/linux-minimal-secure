#!/usr/bin/env bash
# =============================================================================
# tests/safe-purge-test.sh - unit test of safe_purge (Debian family) with a
# stubbed apt-get. No container, no root: runs anywhere bash runs.
#
# The functions are extracted from harden-and-audit.sh (which runs main when
# sourced) and run under the script's own set -Eeuo pipefail + ERR trap, so an
# expected apt resolver failure that leaks into errexit fails the test.
# =============================================================================
set -Eeuo pipefail
trap 'echo "FAIL: unexpected error (exit $?) at line $LINENO: $BASH_COMMAND" >&2; exit 1' ERR

REPO=$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)
WORK=$(mktemp -d)
trap 'rm -rf "$WORK"' EXIT

extract() { awk -v f="$1() {" '$0 == f {p=1} p {print} p && /^}$/ {exit}' "$REPO/harden-and-audit.sh"; }
for fn in apt_purge_check safe_purge; do
    def=$(extract "$fn")
    [[ -n $def ]] || { echo "FAIL: ${fn}() not found in harden-and-audit.sh" >&2; exit 1; }
    eval "$def"
done

# shellcheck disable=SC2034  # used by the eval'd safe_purge
APT_LOCK_WAIT=(-o DPkg::Lock::Timeout=1800)
is_rhel() { false; }
log() { printf '%s\n' "$*" >>"$WORK/log"; }
warn() { printf '%s\n' "$*" >>"$WORK/log"; }

# Stub apt-get modelled on Ubuntu 24.04 arm64 (2026-12):
#   - xkb-data together with kbd or console-setup: resolver fails (exit 100)
#   - libx11-6: removing it also removes "firefox" (collateral)
#   - broken: never resolves
#   - anything else: removed alone
# A real purge fails the same way, so a bad set makes the test fail.
apt-get() {
    local sim=0 a
    local -a pkgs=()
    while [[ $# -gt 0 ]]; do
        case $1 in
            -s) sim=1 ;;
            -o) shift ;;
            -y|-q|purge) ;;
            *) pkgs+=("$1") ;;
        esac
        shift
    done
    local set=" ${pkgs[*]} "
    if [[ $set == *" broken "* ]] \
        || { [[ $set == *" xkb-data "* ]] && [[ $set == *" kbd "* || $set == *" console-setup "* ]]; }; then
        echo "E: Error, pkgProblemResolver::Resolve generated breaks, this may be caused by held packages." >&2
        return 100
    fi
    if [[ $sim -eq 0 ]]; then
        printf '%s\n' "${pkgs[*]}" >>"$WORK/purged"
        return 0
    fi
    for a in "${pkgs[@]}"; do
        printf 'Purg %s [1.0]\n' "$a"
        [[ $a == libx11-6 ]] && printf 'Purg firefox [1.0]\n'
    done
    return 0
}

FAILS=0
run_case() {
    local name=$1 expect_purged=$2 expect_log=$3
    shift 3
    : >"$WORK/log"
    : >"$WORK/purged"
    safe_purge "$@"
    local got
    got=$(cat "$WORK/purged")
    if [[ $got != "$expect_purged" ]]; then
        echo "FAIL ${name}: purged '${got}', expected '${expect_purged}'"
        FAILS=$((FAILS + 1))
    elif [[ -n $expect_log ]] && ! grep -qF -- "$expect_log" "$WORK/log"; then
        echo "FAIL ${name}: log lacks '${expect_log}':"
        sed 's/^/    /' "$WORK/log"
        FAILS=$((FAILS + 1))
    else
        echo "ok   ${name}"
    fi
}

run_case "clean set purged in one go" \
    "xterm x11-apps" "" \
    xterm x11-apps
run_case "resolver failure on the set: the failing package is kept" \
    "kbd console-setup xterm" "keeping xkb-data: apt could not resolve removing it" \
    kbd console-setup xkb-data xterm
run_case "collateral package kept, others purged" \
    "xterm" "keeping libx11-6: removing it would also remove non-target packages" \
    libx11-6 xterm
run_case "package that never resolves: nothing purged" \
    "" "keeping broken: apt could not resolve removing it" \
    broken
run_case "no packages" "" ""

if [[ $FAILS -gt 0 ]]; then
    echo "${FAILS} case(s) failed"
    exit 1
fi
echo "all safe_purge cases passed"
