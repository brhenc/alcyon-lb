#!/usr/bin/env bash
# The proofs under `#[cfg(kani)]`, run by Kani (T748). Not part of the gate: needs Kani, which has a
# compiler of its own. Usage: tools/kani.sh [harness...]   (all of them without one, about ten minutes)
#
# ALCYON_KANI_ENV names a file to source first (PATH, CARGO_HOME, RUSTUP_HOME, KANI_HOME).
set -uo pipefail
cd "$(dirname "$0")/.." || exit 2
[ -n "${ALCYON_KANI_ENV:-}" ] && . "$ALCYON_KANI_ENV"
export CARGO_TARGET_DIR="${CARGO_TARGET_DIR:-$PWD/target}/kani" CARGO_BUILD_JOBS="${CARGO_BUILD_JOBS:-8}"
mkdir -p "$CARGO_TARGET_DIR"
command -v cargo-kani >/dev/null || { echo "kani: cargo-kani not found" >&2; exit 2; }

PROTO="decode_integer_is_exact_or_refused a_step_keeps_the_windows_sound"
RT="a_byte_keeps_the_state_valid_and_the_size_exact a_cut_changes_nothing"
fail=0
verdict() { # name log
    if grep -q '^VERIFICATION:- SUCCESSFUL' "$2"; then
        echo "PROVED  $1  $(grep -o 'Verification Time: [0-9.]*s' "$2")"
    else
        echo "FAILED  $1  (log $2)"; grep '^Failed Checks' "$2" | sort -u | head -5; fail=1
    fi
}
for h in ${*:-$PROTO $RT}; do
    log="$CARGO_TARGET_DIR/$h.log"
    case " $RT " in
    *" $h "*)
        # Loops of the standard library need bounds of their own, by names that hold the crate's hash:
        # a first run lists them (it fails on the bounds), the second proves.
        cargo kani -p alcyon-rt --harness "$h" >"$log.loops" 2>&1
        set_=$(sed -n 's/^Unwinding loop \([^ ]*\) .*/\1/p' "$log.loops" | sort -u |
            awk '{ printf "%s%s:%d", (NR > 1 ? "," : ""), $1, ($1 ~ /Chunk4scan\.0$/ ? 5 : 18) }')
        cargo kani -p alcyon-rt --harness "$h" -Z unstable-options --cbmc-args --unwindset "$set_" >"$log" 2>&1 ;;
    *) cargo kani -p alcyon-proto --harness "$h" >"$log" 2>&1 ;;
    esac
    verdict "$h" "$log"
done
exit $fail
