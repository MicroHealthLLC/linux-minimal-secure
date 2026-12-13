#!/usr/bin/env bash
# =============================================================================
# tests/dsc-dropin-test.sh - unit test of the sshd_config.d drop-in loop in
# configure_sshd (the "overridden by" pass). No container, no root: runs
# anywhere bash runs.
#
# dsc-on-prem's dsc-state manages its own sshd_config.d drop-ins and marks
# every one of them with a first-line "# DSC " comment (45-root-internal.conf
# keeps root password SSH login from 192.168.0.0/16). The loop must leave
# those files byte-for-byte alone and still comment the same keys out in
# every other drop-in. The loop text is extracted from harden-and-audit.sh
# (so a change to the loop is caught) and run with only its path and
# backup_file stubbed.
# =============================================================================
set -Eeuo pipefail
trap 'echo "FAIL: unexpected error (exit $?) at line $LINENO: $BASH_COMMAND" >&2; exit 1' ERR

REPO=$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)
WORK=$(mktemp -d)
trap 'rm -rf "$WORK"' EXIT
DIR="$WORK/sshd_config.d"
mkdir -p "$DIR" "$WORK/backups"

# Extract the first drop-in loop from configure_sshd and point it at $DIR.
loop=$(awk '/for f in \/etc\/ssh\/sshd_config\.d\/\*\.conf; do/ {p=1} p {print} p && /^    done$/ {exit}' "$REPO/harden-and-audit.sh")
[[ -n $loop ]] || { echo "FAIL: sshd_config.d loop not found in harden-and-audit.sh" >&2; exit 1; }
[[ $loop == *'"# DSC "'* ]] || { echo "FAIL: the loop no longer skips # DSC drop-ins" >&2; exit 1; }
# MARK and keys are read by the eval'd loop below, which shellcheck cannot see.
# shellcheck disable=SC2034
MARK="harden-and-audit"
backup_file() { cp "$1" "$WORK/backups/$(basename "$1")"; }
# shellcheck disable=SC2034
keys="PermitRootLogin|PasswordAuthentication"

# Fixtures: a dsc-state drop-in (the real 45-root-internal.conf body), one
# whose first line reads "# DSC controller ..." (40-dsc-ca.conf style), and a
# vendor drop-in with keys the hardening pass must comment out.
cat >"$DIR/45-root-internal.conf" <<'EOF'
# DSC (state/hosts.yaml sshd-root-internal): root logs in with its password from the
# internal networks only, the same exception the Proxmox nodes have
Match User root Address 192.168.0.0/16
    PermitRootLogin yes
    PasswordAuthentication yes
EOF
cp "$DIR/45-root-internal.conf" "$WORK/45-root-internal.expected"

cat >"$DIR/40-dsc-ca.conf" <<'EOF'
# DSC controller (192.168.14.40) logs in with short-lived certificates signed by this CA.
TrustedUserCAKeys /etc/ssh/dsc-ca.pub
EOF
cp "$DIR/40-dsc-ca.conf" "$WORK/40-dsc-ca.expected"

cat >"$DIR/99-vendor.conf" <<'EOF'
# vendor cloud image defaults
PasswordAuthentication yes
PermitRootLogin no
EOF

# Run the extracted loop (paths rewritten to $DIR) against the fixtures.
eval "${loop//\/etc\/ssh\/sshd_config.d\//$DIR/}"

FAILS=0
expect_untouched() {
    local f=$1
    if ! cmp -s "$DIR/$f" "$WORK/${f%.conf}.expected"; then
        echo "FAIL $f: a # DSC drop-in was modified:"
        diff "$WORK/${f%.conf}.expected" "$DIR/$f" | sed 's/^/    /'
        FAILS=$((FAILS + 1))
    else
        echo "ok   $f left byte-for-byte alone"
    fi
}
expect_untouched 45-root-internal.conf
expect_untouched 40-dsc-ca.conf

if grep -q '^PasswordAuthentication yes' "$DIR/99-vendor.conf" \
    || grep -q '^PermitRootLogin no' "$DIR/99-vendor.conf"; then
    echo "FAIL 99-vendor.conf: keys were not commented out:"
    sed 's/^/    /' "$DIR/99-vendor.conf"
    FAILS=$((FAILS + 1))
else
    grep -q '^# overridden by harden-and-audit: PasswordAuthentication yes' "$DIR/99-vendor.conf" \
        && grep -q '^# overridden by harden-and-audit: PermitRootLogin no' "$DIR/99-vendor.conf" \
        && echo "ok   99-vendor.conf keys commented out"
fi
[[ $(stat -c %a "$DIR/99-vendor.conf") == 600 ]] || { echo "FAIL 99-vendor.conf: mode $(stat -c %a "$DIR/99-vendor.conf"), want 600"; FAILS=$((FAILS + 1)); }
[[ -f $WORK/backups/99-vendor.conf ]] || { echo "FAIL: 99-vendor.conf was not backed up"; FAILS=$((FAILS + 1)); }
[[ -f $WORK/backups/45-root-internal.conf ]] && { echo "FAIL: 45-root-internal.conf was backed up (it must not be touched at all)"; FAILS=$((FAILS + 1)); } || true

if [[ $FAILS -gt 0 ]]; then
    echo "${FAILS} case(s) failed"
    exit 1
fi
echo "all dsc drop-in cases passed"
