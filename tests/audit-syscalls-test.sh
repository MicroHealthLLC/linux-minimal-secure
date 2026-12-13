#!/usr/bin/env bash
# Unit test for audit_drop_unknown_syscalls (harden-and-audit.sh): syscalls
# the architecture does not have are removed from "-F arch=... -S" rules, a
# rule left with none is dropped, other lines are untouched. ausyscall and
# uname are stubbed (an aarch64 table without chmod/open/unlink/...), so it
# runs anywhere, no root, no container.
set -Eeuo pipefail
here=$(cd "$(dirname "$0")" && pwd)
WORK=$(mktemp -d)
trap 'rm -rf "$WORK"' EXIT

fn=$(awk '/^audit_drop_unknown_syscalls\(\) \{/,/^}/' "$here/../harden-and-audit.sh")
[[ -n $fn ]] || { echo "FAIL: audit_drop_unknown_syscalls not found"; exit 1; }
eval "$fn"
log() { printf '%s\n' "$*" >>"$WORK/log"; }
uname() { echo aarch64; }
ausyscall() {
    [[ $1 == --exact ]] || { echo "FAIL: ausyscall called without --exact" >&2; return 2; }
    case $2:$3 in
        aarch64:chmod | aarch64:chown | aarch64:creat | aarch64:open | aarch64:unlink | *:create_module) return 1 ;;
        *) return 0 ;;
    esac
}

f=$WORK/50-harden.rules
cat >"$f" <<'EOF'
## comment -S chmod stays
-w /etc/passwd -p wa -k identity
-a always,exit -F arch=b64 -S chmod,fchmod,fchmodat -F auid>=1000 -F auid!=unset -k perm_mod
-a always,exit -F arch=b32 -S chmod,fchmod,fchmodat -F auid>=1000 -F auid!=unset -k perm_mod
-a always,exit -F arch=b64 -S creat,open -F exit=-EACCES -k access
-a always,exit -F arch=b64 -C uid!=euid -F euid=0 -S execve -k setuid
-a always,exit -F arch=b64 -S init_module,create_module -k kernel_modules
-a always,exit -F arch=b32 -S create_module -k kernel_modules
EOF
audit_drop_unknown_syscalls "$f" "$WORK/missing.rules"

expect=$(cat <<'EOF'
## comment -S chmod stays
-w /etc/passwd -p wa -k identity
-a always,exit -F arch=b64 -S fchmod,fchmodat -F auid>=1000 -F auid!=unset -k perm_mod
-a always,exit -F arch=b32 -S chmod,fchmod,fchmodat -F auid>=1000 -F auid!=unset -k perm_mod
-a always,exit -F arch=b64 -C uid!=euid -F euid=0 -S execve -k setuid
-a always,exit -F arch=b64 -S init_module -k kernel_modules
EOF
)
if [[ "$(cat "$f")" != "$expect" ]]; then
    echo "FAIL: filtered rules differ"
    diff <(printf '%s\n' "$expect") "$f" || true
    exit 1
fi
grep -q 'b64:chmod' "$WORK/log" || { echo "FAIL: dropped syscalls not logged"; exit 1; }
echo "ok   arm64: unknown syscalls removed, empty rules dropped, other lines kept"

# x86_64 with every syscall known: the file is not rewritten at all.
uname() { echo x86_64; }
ausyscall() { return 0; }
cp "$f" "$WORK/before"
audit_drop_unknown_syscalls "$f"
cmp -s "$f" "$WORK/before" || { echo "FAIL: file changed although every syscall is known"; exit 1; }
echo "ok   x86_64: nothing changed"
echo "all audit syscall cases passed"
