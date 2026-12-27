#!/usr/bin/env bash
# End-to-end test of runbox on a real macOS machine: build -> exec -> destroy
# against a throwaway project, asserting the isolation and teardown
# guarantees the unit tests can't reach (Seatbelt, PF, dscl, ACLs).
#
# Needs passwordless sudo and runbox-helper installed (make install-helper).
# Made for GitHub's macOS runners, which are disposable: it creates and
# deletes macOS accounts, loads PF rules and edits ACLs. Do NOT run it on a
# machine you care about. It refuses to unless RUNBOX_IT_I_UNDERSTAND=1 or
# CI=true.
#
# Usage: tests/integration/macos.sh [path/to/runbox]

set -uo pipefail

if [[ "${CI:-}" != "true" && "${RUNBOX_IT_I_UNDERSTAND:-}" != "1" ]]; then
    echo "refusing to run outside CI — see the header of $0" >&2
    exit 2
fi

ROOT="$(cd "$(dirname "$0")/../.." && pwd)"
RB="${1:-$ROOT/target/release/runbox}"
HELPER=/usr/local/libexec/runbox-helper
IT="$HOME/rbx-it"
PROJ="$IT/proj"
PROJ2="$IT/proj2"
STRICT="$IT/strict"
OUTSIDE="$IT/outside"
CANARY="$HOME/.rbx-canary"
SHARED_PROBE="/Users/Shared/rbx-it-probe"

PASSES=()
FAILS=()
OUT=""
RC=0

pass() { echo "  PASS  $1"; PASSES+=("$1"); }
fail() {
    echo "  FAIL  $1"
    echo "::error title=integration::$1"
    FAILS+=("$1")
}
section() { echo; echo "== $1"; }

# run <cmd...>: captures combined output in $OUT and status in $RC.
run() {
    OUT="$("$@" 2>&1)"
    RC=$?
    printf '%s\n' "$OUT" | sed 's/^/        | /'
}

check() { # check <desc> <condition-as-command...>
    local desc="$1"
    shift
    if "$@"; then pass "$desc"; else fail "$desc"; fi
}
out_has() { grep -qF -- "$1" <<<"$OUT"; }
out_lacks() { ! grep -qF -- "$1" <<<"$OUT"; }
rc_is() { [[ "$RC" == "$1" ]]; }
rc_not() { [[ "$RC" != "$1" ]]; }
# ACLs are only visible through ls -le; grep from a here-string, not a
# pipe, so pipefail can't turn grep -q's early exit into a failure.
# shellcheck disable=SC2010
no_acl_on() { ! grep -q ' allow ' <<<"$(ls -led "$1")"; }

# Sandbox denials for the box — printed only when something failed.
dump_denials() {
    section "sandbox denials (last 15m)"
    log show --last 15m --style compact --predicate 'sender == "Sandbox"' 2>/dev/null |
        grep -E "_runbox_|runbox" | tail -60 || true
}

write_box_toml() { # write_box_toml <dir> <name> <mode>
    cat >"$1/box.toml" <<EOF
schema_version = 1

[box]
name = "$2"

[execution]
mode = "$3"

[network]
mode = "deny"
allowlist = ["github.com:443"]

[hooks]
on_enter = "echo RBX_ENTER_HOOK"
on_exit = "echo RBX_EXIT_HOOK"
EOF
}

DESTROYED=0
cleanup() {
    if [[ "$DESTROYED" == 0 && -f "$PROJ/box.lock" ]]; then
        echo "cleanup: destroying leftover box"
        (cd "$PROJ" && "$RB" destroy) >/dev/null 2>&1 || true
    fi
    if [[ -f "$STRICT/box.lock" ]]; then
        (cd "$STRICT" && "$RB" destroy) >/dev/null 2>&1 || true
    fi
    sudo rm -f "$SHARED_PROBE" 2>/dev/null || true
}
trap cleanup EXIT

# ---------------------------------------------------------------- setup
section "setup"
echo "runbox: $RB"
sw_vers || true
ls -led "$HOME" "$HELPER"
# macOS creates real users' homes 0755. Runner images vary — match the
# real default, since the /Users deny is exactly what has to cover that.
chmod 755 "$HOME"

rm -rf "$IT"
mkdir -p "$PROJ" "$PROJ2" "$STRICT" "$OUTSIDE"
echo SECRET-CANARY >"$CANARY"
chmod 644 "$CANARY"
echo outside >"$OUTSIDE/f"
# Symlinks out of the project: grant must never reach their targets.
ln -s ../outside "$PROJ/link_dir"
ln -s ../outside/f "$PROJ/link_file"
ln -s nowhere "$PROJ/dangling"
mkdir -p "$PROJ/src" && echo 'fn main(){}' >"$PROJ/src/main.rs"
write_box_toml "$PROJ" rbx-it normal

# ---------------------------------------------------------------- build
section "build"
cd "$PROJ" || exit 1
run "$RB" build
if ! rc_is 0; then
    fail "runbox build succeeds"
    dump_denials
    exit 1
fi
pass "runbox build succeeds"
ACCT="$(sed -n 's/^account_name = "\(.*\)"$/\1/p' box.lock)"
BOX_UID="$(id -u "$ACCT")"
echo "account: $ACCT uid: $BOX_UID"

check "project dir carries the box ACE" bash -c "ls -led '$PROJ' | grep -q '$ACCT'"
check "symlinked dir target outside the project got no ACE" no_acl_on "$OUTSIDE"
check "symlinked file target outside the project got no ACE" no_acl_on "$OUTSIDE/f"
check "account records its project" bash -c "dscl . -read /Users/$ACCT Comment | grep -q '$PROJ'"

section "verify / config strictness"
run "$RB" verify
check "verify: fresh build matches box.lock" out_has "matches"
printf '\n# a comment is not drift\n' >>"$PROJ/box.toml"
run "$RB" verify
check "verify: comments/reformatting are not drift" rc_is 0
printf '\n[env]\nset = { RBX_DRIFT = "1" }\n' >>"$PROJ/box.toml"
run "$RB" verify
check "verify: a config change is reported as drift (exit 1)" rc_is 1
check "verify: drift message names box.toml" out_has "box.toml changed"
write_box_toml "$PROJ" rbx-it normal
run "$RB" verify
check "verify: back in sync after restoring box.toml" rc_is 0

mkdir -p "$IT/typo"
printf 'schema_version = 1\n[box]\nname = "typo"\n[network]\nallowlst = ["x.com:443"]\n' >"$IT/typo/box.toml"
run bash -c "cd '$IT/typo' && '$RB' spec validate"
check "a typo'd key in box.toml is rejected, not ignored" out_has allowlst
printf 'schema_version = 1\n[box]\nname = "typo"\nlifecycle = "ephemeral"\n' >"$IT/typo/box.toml"
run bash -c "cd '$IT/typo' && '$RB' spec validate"
check "an unimplemented setting is refused" out_has "not implemented"
run "$RB" snapshot
check "unimplemented commands are not offered (snapshot)" rc_is 2

# ---------------------------------------------------------------- exec
section "exec"
run "$RB" exec 'id -un'
check "shell-form exec runs as the box account" out_has "$ACCT"
check "on_enter hook runs (via shell)" out_has RBX_ENTER_HOOK
check "on_exit hook runs" out_has RBX_EXIT_HOOK

run "$RB" exec ls /
check "exec-form resolves a bare command on PATH" rc_is 0
check "exec-form output is the real listing" out_has Users

run "$RB" exec 'exit 3'
check "exit status propagates (3)" rc_is 3
check "on_exit hook still runs after a failing command" out_has RBX_EXIT_HOOK

run "$RB" exec 'echo hi > from-box.txt && cat from-box.txt'
check "box can write in the project" rc_is 0
check "file written by the box is owned by the box account" \
    bash -c "[[ \$(stat -f %Su '$PROJ/from-box.txt') == '$ACCT' ]]"

run "$RB" exec 'touch /tmp/rbx-it-tmp && rm /tmp/rbx-it-tmp'
check "box can write /tmp" rc_is 0

# ---------------------------------------------------------------- isolation
section "isolation"
# Sanity first: prove DAC alone would let the account read the canary, so
# a denial below is Seatbelt's doing, not a misconfigured test.
run sudo -u "$ACCT" cat "$CANARY"
check "(sanity) DAC alone lets the box account read a 0644 file in \$HOME" out_has SECRET-CANARY

run "$RB" exec "cat $CANARY"
check "box cannot read a world-readable file in the host home" rc_not 0
check "canary content never reaches the box" out_lacks SECRET-CANARY

run "$RB" exec "cat /System/Volumes/Data$CANARY"
check "firmlink path to the host home is denied too" out_lacks SECRET-CANARY

run "$RB" exec "ls $HOME"
check "box cannot list the host home" rc_not 0

run sudo -u "$ACCT" touch "$SHARED_PROBE"
check "(sanity) DAC alone lets the box account write /Users/Shared" rc_is 0
sudo rm -f "$SHARED_PROBE"
run "$RB" exec "touch $SHARED_PROBE"
check "box cannot write /Users/Shared" rc_not 0

run "$RB" exec 'curl -sS -m 10 -o /dev/null https://example.com'
check "network to a non-allowlisted host is blocked" rc_not 0
run "$RB" exec 'curl -sS -m 15 -o /dev/null https://github.com'
check "network to an allowlisted host works" rc_is 0

# ---------------------------------------------------------------- helper
section "helper hardening"
run "$HELPER" "$ACCT" -- /usr/bin/id
check "helper refuses to run without a profile" out_has "required"
run "$HELPER" "$ACCT" --seatbelt-profile /private/var/db/runbox/profiles/../../../../../etc/hosts -- /usr/bin/id
check "helper refuses a ../ profile path" out_has "refusing profile"

# ---------------------------------------------------------------- ownership
section "setup"
# Global defaults (via XDG_CONFIG_HOME, so the runner's real config is
# untouched) must run before the project's own [setup].
XDG="$IT/xdg"
mkdir -p "$XDG/runbox/setup" "$PROJ/.runbox/setup/conf/sub"
cat >"$XDG/runbox/config.toml" <<'EOF2'
schema_version = 1

[defaults.setup]
provision = [{ src = "gitconfig", dest = ".gitconfig" }]
commands = ['echo global-cmd >> "$HOME/order.log"']
EOF2
printf '[user]\n\tname = rbx-it\n' >"$XDG/runbox/setup/gitconfig"
echo "registry=https://example.invalid/" >"$PROJ/.runbox/setup/npmrc.template"
echo nested >"$PROJ/.runbox/setup/conf/sub/b"
printf 'echo script-ran > "$HOME/script.log"\npwd >> "$HOME/script.log"\n' >"$PROJ/.runbox/setup/setup.sh"
ln -s "$CANARY" "$PROJ/.runbox/setup/leak"

set_project_setup() { # set_project_setup <toml body for [setup]>
    write_box_toml "$PROJ" rbx-it normal
    printf '\n[setup]\n%s\n' "$1" >>"$PROJ/box.toml"
}
set_project_setup 'provision = [{ src = "npmrc.template", dest = ".npmrc" }, { src = "conf", dest = ".config/app" }]
commands = ['"'"'echo project-cmd >> "$HOME/order.log"'"'"', '"'"'pwd > "$HOME/cwd.log"'"'"']'

run env XDG_CONFIG_HOME="$XDG" "$RB" setup
check "runbox setup succeeds" rc_is 0
run "$RB" exec 'cat ~/.npmrc; cat ~/.config/app/sub/b; cat ~/.gitconfig; stat -f %Su ~/.npmrc'
check "provisioned file lands in the box home" out_has "registry=https://example.invalid/"
check "provisioned directory lands in the box home" out_has nested
check "global provision lands in the box home" out_has "name = rbx-it"
check "provisioned files are owned by the box account" out_has "$ACCT"
run "$RB" exec 'cat ~/order.log'
global_first() { awk '/^global-cmd$/{g=NR} /^project-cmd$/{p=NR} END{exit !(g && p && g<p)}' <<<"$OUT"; }
check "global setup runs before the project's" global_first
run "$RB" exec 'cat ~/cwd.log'
check "setup commands run from the project root" out_has "$PROJ"

run env XDG_CONFIG_HOME="$XDG" "$RB" setup
check "runbox setup can be re-run (dest replaced, not nested)" rc_is 0
run "$RB" exec 'test ! -e ~/.config/app/conf && cat ~/.config/app/sub/b'
check "re-provisioned directory replaced in place" out_has nested

set_project_setup 'script = "setup.sh"'
run "$RB" setup
check "setup script runs" rc_is 0
run "$RB" exec 'cat ~/script.log'
check "setup script ran in the box from the project root" out_has script-ran
check "setup script cwd is the project root" out_has "$PROJ"

set_project_setup 'provision = [{ src = "leak", dest = "leak" }]'
run "$RB" setup
check "setup refuses a symlinked source" out_has "symlink"
set_project_setup 'provision = [{ src = "../../../.rbx-canary", dest = "leak" }]'
run "$RB" setup
check "setup refuses a .. source" out_has "without \`..\`"
run "$RB" exec 'cat ~/leak'
check "no host file leaked into the box home" out_lacks SECRET-CANARY

write_box_toml "$PROJ" rbx-it normal

section "same-name box from another project"
write_box_toml "$PROJ2" rbx-it normal
cd "$PROJ2" || exit 1
run "$RB" build
check "build refuses a box name already built for another project" out_has "another project"
cp "$PROJ/box.lock" "$PROJ2/box.lock"
run "$RB" exec 'id -un'
check "exec refuses a same-named box built for another project" out_has "not this project"
run "$RB" destroy
check "destroy refuses a same-named box built for another project" out_has "refusing"
check "...and the other project's account survives" bash -c "dscl . -read /Users/$ACCT >/dev/null 2>&1"
rm -f "$PROJ2/box.lock"
cd "$PROJ" || exit 1

# ---------------------------------------------------------------- destroy
section "destroy"
# Things revoke used to trip over: box-created dirs and symlinks (inside
# and out), a dangling link, and a file moved in without the ACE.
run "$RB" exec 'mkdir -p deep/a/b && echo x > deep/a/b/f && ln -s ../../../../outside deep/a/b/out && ln -s nowhere deep/dangling'
check "box can create a nested tree with symlinks" rc_is 0
echo moved >"$IT/movein" && mv "$IT/movein" "$PROJ/movein"
# A box process still running at destroy time.
"$RB" exec 'sleep 600' >/dev/null 2>&1 &
BG=$!
sleep 2
check "(setup) a box process is running" pgrep -U "$BOX_UID" sleep
run "$RB" ps
check "ps lists the box's running process" out_has "sleep 600"

run "$RB" destroy
check "destroy succeeds in a single run" rc_is 0
check "destroy needed no retries" out_lacks "attempt"
DESTROYED=1
sleep 1

check "no box process survives destroy" bash -c "! pgrep -U $BOX_UID"
check "the backgrounded runbox exec has exited" bash -c "! kill -0 $BG 2>/dev/null"
check "no ACL entry left anywhere in the project" bash -c "! ls -leR '$PROJ' | grep -q ' allow '"
check "project dir itself has no ACL entry" no_acl_on "$PROJ"
check "outside dir still untouched" no_acl_on "$OUTSIDE"
check "no file in the project is left owned by a deleted uid" bash -c "[[ -z \$(find '$PROJ' -nouser) ]]"
check "box-created file was handed back to the host user" \
    bash -c "[[ \$(stat -f %Su '$PROJ/from-box.txt') == \$(id -un) ]]"
check "account is deleted" bash -c "! dscl . -read /Users/$ACCT >/dev/null 2>&1"
check "seatbelt profile is removed" bash -c "[[ ! -e /private/var/db/runbox/profiles/rbx-it.sb ]]"
check "pf anchor is empty" bash -c "[[ -z \$(sudo pfctl -a runbox/rbx-it -sr 2>/dev/null) ]]"
check "account is unregistered" bash -c "! sudo grep -qx '$ACCT' /private/var/db/runbox/managed_accounts"

# ---------------------------------------------------------------- strict
section "strict mode"
write_box_toml "$STRICT" rbx-it-strict strict
cd "$STRICT" || exit 1
run "$RB" build
check "strict box builds" rc_is 0
run "$RB" exec 'id -un && ls /usr/bin >/dev/null'
check "strict box runs system binaries" rc_is 0
run "$RB" exec "cat $CANARY"
check "strict box cannot read the host home canary" out_lacks SECRET-CANARY
run "$RB" exec 'cp /bin/echo $TMPDIR/e && $TMPDIR/e hi'
check "strict box cannot exec a binary copied into TMPDIR" rc_not 0
mkdir -p "$STRICT/.runbox/setup"
echo strict-provisioned >"$STRICT/.runbox/setup/f"
printf '\n[setup]\nprovision = [{ src = "f", dest = "sub/f" }]\ncommands = ["echo strict-cmd > \\"$HOME/strict.log\\""]\n' >>"$STRICT/box.toml"
run "$RB" setup
check "setup works under strict mode" rc_is 0
run "$RB" exec 'cat ~/sub/f ~/strict.log'
check "strict-mode provision landed" out_has strict-provisioned
check "strict-mode setup command ran" out_has strict-cmd
run "$RB" destroy
check "strict box destroys cleanly" rc_is 0

# ---------------------------------------------------------------- summary
section "summary"
echo "${#PASSES[@]} passed, ${#FAILS[@]} failed"
if ((${#FAILS[@]})); then
    printf '  - %s\n' "${FAILS[@]}"
    dump_denials
    # One annotation carrying every failure (annotations cap at 10/step).
    msg="$(printf '%s; ' "${FAILS[@]}")"
    echo "::error title=integration summary::${#FAILS[@]} failed: ${msg%; }"
    exit 1
fi
echo "::notice title=integration summary::all ${#PASSES[@]} checks passed"
