#!/usr/bin/env bash
# SPDX-License-Identifier: GPL-2.0-or-later
# Copyright (C) 2000-2026 Willy Tarreau and HAProxy contributors. See LICENSE.
# Reproducible-build verification for `alcyon` (M3 / T706).
#
# Builds the same commit twice from two distinct source directories, two distinct
# CARGO_TARGET_DIRs, different timezones/user environment variables, and with sccache/ccache
# disabled, then checks:
#   1. Both `alcyon` binaries have identical SHA-256 hashes (exits 0 only if identical).
#   2. On mismatch, runs `diffoscope` if installed, else a section-by-section ELF and
#      string diff that names the differing sections and likely cause.
#   3. Neither binary contains private build-environment data ($HOME, username, git
#      user.name / user.email, hostname, or build directory paths).
#   4. Neither binary links `alcyon-h1-sys` / reference HAProxy C code.
#
# Usage:
#   tools/repro-check.sh [options]
#
# Options:
#   --offline         Pass --offline to cargo (no network access)
#   --working-tree    Overlay uncommitted changes from the current working tree onto both checkouts
#   -j, --jobs N      Max parallel cargo jobs (default: 12)
#   --target-a DIR    Target directory for build A (default: temp dir)
#   --target-b DIR    Target directory for build B (default: temp dir)
#   --with-sccache    Also run a third build with sccache enabled and assert identical SHA-256
#   --keep            Keep temporary build directories on exit
#   -h, --help        Show this help

set -euo pipefail

REPO_ROOT="$(cd "$(dirname "$0")/.." && pwd -P)"
OFFLINE=0
WORKING_TREE=0
JOBS=12
TARGET_A=""
TARGET_B=""
WITH_SCCACHE=0
KEEP=0

usage() {
    sed -n '16,28p' "$0" | sed 's/^# \{0,1\}//'
    exit 2
}

while [ $# -gt 0 ]; do
    case "$1" in
        --offline) OFFLINE=1 ;;
        --working-tree) WORKING_TREE=1 ;;
        -j|--jobs) [ $# -ge 2 ] || usage; JOBS="$2"; shift ;;
        --jobs=*) JOBS="${1#--jobs=}" ;;
        --target-a) [ $# -ge 2 ] || usage; TARGET_A="$2"; shift ;;
        --target-b) [ $# -ge 2 ] || usage; TARGET_B="$2"; shift ;;
        --with-sccache) WITH_SCCACHE=1 ;;
        --keep) KEEP=1 ;;
        -h|--help) usage ;;
        *) echo "repro-check: unknown argument: $1" >&2; usage ;;
    esac
    shift
done

WORK_ROOT="$(mktemp -d "${TMPDIR:-/tmp}/alcyon-repro.XXXXXX")"
cleanup() {
    if [ "$KEEP" -eq 0 ]; then
        rm -rf "$WORK_ROOT"
    else
        echo "repro-check: kept work directory: $WORK_ROOT" >&2
    fi
}
trap cleanup EXIT

SRC_A="$WORK_ROOT/build-alpha/alcyon-src"
SRC_B="$WORK_ROOT/second-tree-beta/nested/alcyon"
[ -n "$TARGET_A" ] || TARGET_A="$WORK_ROOT/target-alpha"
[ -n "$TARGET_B" ] || TARGET_B="$WORK_ROOT/target-beta-longer-path"

CARGO_HOME_ORIG="${CARGO_HOME:-$HOME/.cargo}"
CARGO_HOME_B="$WORK_ROOT/cargo-home-alt"
mkdir -p "$(dirname "$SRC_A")" "$(dirname "$SRC_B")" "$TARGET_A" "$TARGET_B" "$CARGO_HOME_B"
if [ -d "$CARGO_HOME_ORIG/registry" ]; then
    ln -s "$CARGO_HOME_ORIG/registry" "$CARGO_HOME_B/registry"
fi
if [ -d "$CARGO_HOME_ORIG/git" ]; then
    ln -s "$CARGO_HOME_ORIG/git" "$CARGO_HOME_B/git"
fi

clone_tree() {
    local dst="$1"
    git clone --quiet --shared "$REPO_ROOT" "$dst"
    if [ "$WORKING_TREE" -eq 1 ]; then
        # Overlay modified/untracked non-ignored files from the working tree.
        local files
        files="$(git -C "$REPO_ROOT" status --porcelain=v1 -z | tr '\0' '\n' || true)"
        if [ -n "$files" ]; then
            python3 - "$REPO_ROOT" "$dst" <<'PY'
import os, shutil, subprocess, sys
src_root, dst_root = sys.argv[1], sys.argv[2]
out = subprocess.check_output(
    ["git", "-C", src_root, "status", "--porcelain=v1", "-z"],
)
entries = [e for e in out.split(b"\0") if e]
i = 0
while i < len(entries):
    entry = entries[i]
    st = entry[:2].decode("ascii", "replace")
    path = entry[3:].decode("utf-8")
    if st[0] in ("R", "C") or st[1] in ("R", "C"):
        i += 1
        old_path = entries[i].decode("utf-8")
        old_dst = os.path.join(dst_root, old_path)
        if os.path.lexists(old_dst):
            if os.path.isdir(old_dst) and not os.path.islink(old_dst):
                shutil.rmtree(old_dst)
            else:
                os.unlink(old_dst)
    src_p = os.path.join(src_root, path)
    dst_p = os.path.join(dst_root, path)
    if "D" in st and not os.path.lexists(src_p):
        if os.path.lexists(dst_p):
            if os.path.isdir(dst_p) and not os.path.islink(dst_p):
                shutil.rmtree(dst_p)
            else:
                os.unlink(dst_p)
    elif os.path.isdir(src_p) and not os.path.islink(src_p):
        for dp, _, fns in os.walk(src_p):
            for fn in fns:
                fp = os.path.join(dp, fn)
                rel = os.path.relpath(fp, src_root)
                tp = os.path.join(dst_root, rel)
                os.makedirs(os.path.dirname(tp), exist_ok=True)
                shutil.copy2(fp, tp, follow_symlinks=False)
    elif os.path.lexists(src_p):
        os.makedirs(os.path.dirname(dst_p), exist_ok=True)
        if os.path.lexists(dst_p):
            os.unlink(dst_p)
        shutil.copy2(src_p, dst_p, follow_symlinks=False)
    i += 1
PY
        fi
    fi
}

echo "=== repro-check: preparing two clean source trees ==="
clone_tree "$SRC_A"
clone_tree "$SRC_B"

COMMIT="$(git -C "$SRC_A" rev-parse --short=12 HEAD)"
COMMIT_EPOCH="$(git -C "$SRC_A" log -1 --format=%ct)"
echo "commit:       $COMMIT (epoch $COMMIT_EPOCH)"
echo "working-tree: $WORKING_TREE"
echo "offline:      $OFFLINE"
echo "jobs:         $JOBS"
echo "src A:        $SRC_A -> $TARGET_A"
echo "src B:        $SRC_B -> $TARGET_B"

CARGO_ARGS=( "-j" "$JOBS" )
if [ "$OFFLINE" -eq 1 ]; then
    CARGO_ARGS+=( "--offline" )
fi

# Clean target dirs so both builds start cold.
rm -rf "$TARGET_A/release-perf" "$TARGET_B/release-perf"

echo "=== Build A (TZ=America/Los_Angeles, USER=repro-alice, no sccache/ccache) ==="
(
    export RUSTC_WRAPPER=""
    export CCACHE_DISABLE=1
    export CARGO_HOME="$CARGO_HOME_ORIG"
    export CARGO_TARGET_DIR="$TARGET_A"
    export SOURCE_DATE_EPOCH="$COMMIT_EPOCH"
    export USER="repro-alice"
    export LOGNAME="repro-alice"
    export TZ="America/Los_Angeles"
    nice -n 19 "$SRC_A/tools/repro-build.sh" "${CARGO_ARGS[@]}" >"$WORK_ROOT/build-a.log" 2>&1
) || {
    echo "repro-check: Build A failed (tail of $WORK_ROOT/build-a.log):" >&2
    tail -n 40 "$WORK_ROOT/build-a.log" >&2
    exit 1
}

# Pause briefly so file mtimes / wall clock differ between A and B.
sleep 2

echo "=== Build B (TZ=Pacific/Kiritimati, USER=repro-bob, alt CARGO_HOME, no sccache/ccache) ==="
(
    export RUSTC_WRAPPER=""
    export CCACHE_DISABLE=1
    export CARGO_HOME="$CARGO_HOME_B"
    export CARGO_TARGET_DIR="$TARGET_B"
    # Let repro-build.sh derive SOURCE_DATE_EPOCH from git to prove both paths match.
    unset SOURCE_DATE_EPOCH
    export USER="repro-bob"
    export LOGNAME="repro-bob"
    export TZ="Pacific/Kiritimati"
    nice -n 19 "$SRC_B/tools/repro-build.sh" "${CARGO_ARGS[@]}" >"$WORK_ROOT/build-b.log" 2>&1
) || {
    echo "repro-check: Build B failed (tail of $WORK_ROOT/build-b.log):" >&2
    tail -n 40 "$WORK_ROOT/build-b.log" >&2
    exit 1
}

BIN_A="$TARGET_A/release-perf/alcyon"
BIN_B="$TARGET_B/release-perf/alcyon"

SHA_A="$(sha256sum "$BIN_A" | awk '{print $1}')"
SHA_B="$(sha256sum "$BIN_B" | awk '{print $1}')"
SIZE_A="$(stat -c%s "$BIN_A")"
SIZE_B="$(stat -c%s "$BIN_B")"

echo "=== SHA-256 comparison ==="
echo "Build A: $SHA_A  ($SIZE_A bytes)  $BIN_A"
echo "Build B: $SHA_B  ($SIZE_B bytes)  $BIN_B"

STATUS=0

if [ "$SHA_A" != "$SHA_B" ]; then
    echo "FAIL: binaries differ!" >&2
    STATUS=1
    if command -v diffoscope >/dev/null 2>&1; then
        echo "=== diffoscope ===" >&2
        diffoscope --text - --max-report-size 65536 "$BIN_A" "$BIN_B" >&2 || true
    else
        echo "=== ELF section & string diff (diffoscope not installed) ===" >&2
        python3 - "$BIN_A" "$BIN_B" >&2 <<'PY'
import hashlib, re, subprocess, sys

a_path, b_path = sys.argv[1], sys.argv[2]
a_data = open(a_path, "rb").read()
b_data = open(b_path, "rb").read()

def sections(path, data):
    out = subprocess.check_output(["readelf", "-SW", path], text=True)
    res, order = {}, []
    for line in out.splitlines():
        m = re.match(r"\s*\[\s*\d+\]\s+(\S+)\s+(\S+)\s+[0-9a-f]+\s+([0-9a-f]+)\s+([0-9a-f]+)", line)
        if not m:
            continue
        name, typ, off_s, sz_s = m.groups()
        off, sz = int(off_s, 16), int(sz_s, 16)
        h = "NOBITS" if typ == "NOBITS" else hashlib.sha256(data[off:off+sz]).hexdigest()[:16]
        res[name] = (off, sz, h)
        order.append(name)
    return order, res

ord_a, sec_a = sections(a_path, a_data)
ord_b, sec_b = sections(b_path, b_data)
diff_secs = []
for name in ord_a:
    oa, sa, ha = sec_a[name]
    ob, sb, hb = sec_b.get(name, (0, 0, "MISSING"))
    if ha != hb or sa != sb:
        diff_secs.append((name, oa, sa, ha, ob, sb, hb))
        print(f"  differing section: {name:24s} A={sa:10d} ({ha})  B={sb:10d} ({hb})  dsz={sb-sa:+d}")

names = {d[0] for d in diff_secs}
if names <= {".note.gnu.build-id", ".debug_info", ".debug_line", ".debug_str", ".debug_macro", ".debug_ranges", ".debug_rnglists", ".debug_loclists"}:
    print("likely cause: unmapped source/registry/target paths in DWARF debug info (Rust or C/asm).")
elif ".rodata" in names or ".rodata.str1.1" in names:
    print("likely cause: build-time path, timestamp, or environment string in .rodata.")
elif ".text" in names:
    print("likely cause: non-deterministic codegen/LTO or differing compiler flags.")
else:
    print("likely cause: inspect differing ELF sections listed above.")

for name, oa, sa, _, ob, sb, _ in diff_secs:
    if name in (".debug_str", ".debug_line", ".rodata", ".rodata.str1.1", ".comment"):
        sa_s = set(s.decode("ascii", "replace") for s in re.findall(rb"[\x20-\x7e]{6,}", a_data[oa:oa+sa]))
        sb_s = set(s.decode("ascii", "replace") for s in re.findall(rb"[\x20-\x7e]{6,}", b_data[ob:ob+sb]))
        only_a = sorted(sa_s - sb_s)
        only_b = sorted(sb_s - sa_s)
        if only_a or only_b:
            print(f"  strings diff in {name}: only_A={len(only_a)} only_B={len(only_b)}")
            for s in only_a[:5]:
                print(f"    -A: {s}")
            for s in only_b[:5]:
                print(f"    +B: {s}")
PY
    fi
else
    echo "PASS: Build A and Build B are bit-identical ($SHA_A)"
fi

if [ "$WITH_SCCACHE" -eq 1 ]; then
    if ! command -v sccache >/dev/null 2>&1; then
        echo "FAIL: --with-sccache requested but sccache is not installed" >&2
        STATUS=1
    else
        TARGET_C="${TARGET_A}-sccache"
        mkdir -p "$TARGET_C"
        rm -rf "$TARGET_C/release-perf"
        echo "=== Build C (with sccache enabled) ==="
        (
            export RUSTC_WRAPPER="$(command -v sccache)"
            export CCACHE_DISABLE=1
            export CARGO_HOME="$CARGO_HOME_ORIG"
            export CARGO_TARGET_DIR="$TARGET_C"
            export SOURCE_DATE_EPOCH="$COMMIT_EPOCH"
            nice -n 19 "$SRC_A/tools/repro-build.sh" "${CARGO_ARGS[@]}" >"$WORK_ROOT/build-c.log" 2>&1
        ) || {
            echo "repro-check: Build C (sccache) failed" >&2
            tail -n 40 "$WORK_ROOT/build-c.log" >&2
            exit 1
        }
        BIN_C="$TARGET_C/release-perf/alcyon"
        SHA_C="$(sha256sum "$BIN_C" | awk '{print $1}')"
        echo "Build C (sccache): $SHA_C  $BIN_C"
        if [ "$SHA_C" != "$SHA_A" ]; then
            echo "FAIL: sccache build differs from clean build!" >&2
            STATUS=1
        else
            echo "PASS: sccache build is bit-identical ($SHA_C)"
        fi
    fi
fi

echo "=== Private data check ==="
REAL_USER="$(id -un)"
REAL_HOME="$HOME"
REAL_HOST="$(hostname -s 2>/dev/null || hostname)"
GIT_NAME="$(git -C "$REPO_ROOT" config user.name 2>/dev/null || true)"
GIT_EMAIL="$(git -C "$REPO_ROOT" config user.email 2>/dev/null || true)"

if ! python3 - "$BIN_A" "$REAL_HOME" "$REAL_USER" "$REAL_HOST" "$GIT_NAME" "$GIT_EMAIL" \
    "$SRC_A" "$SRC_B" "$TARGET_A" "$TARGET_B" "$CARGO_HOME_ORIG" "$CARGO_HOME_B" <<'PY'
import sys

bin_path = sys.argv[1]
data = open(bin_path, "rb").read()
labels = [
    ("HOME", sys.argv[2]),
    ("USER", sys.argv[3]),
    ("HOSTNAME", sys.argv[4]),
    ("git user.name", sys.argv[5]),
    ("git user.email", sys.argv[6]),
    ("SRC_A", sys.argv[7]),
    ("SRC_B", sys.argv[8]),
    ("TARGET_A", sys.argv[9]),
    ("TARGET_B", sys.argv[10]),
    ("CARGO_HOME_A", sys.argv[11]),
    ("CARGO_HOME_B", sys.argv[12]),
]
failed = False
for label, val in labels:
    if not val:
        continue
    # Avoid false positives on very short 1-2 char hostnames/usernames.
    if label in ("USER", "HOSTNAME") and len(val) < 3:
        continue
    cnt = data.count(val.encode("utf-8"))
    if cnt:
        print(f"FAIL: leaked {label}={val!r} ({cnt} occurrence(s)) in {bin_path}", file=sys.stderr)
        failed = True
    else:
        print(f"  ok: {label} (0 occurrences)")
sys.exit(1 if failed else 0)
PY
then
    STATUS=1
fi

echo "=== Reference HAProxy C (alcyon-h1-sys) absence check ==="
if nm -C "$BIN_A" 2>/dev/null | grep -qE 'h1_headers_to_htx|haproxy_h1|alcyon_h1_sys'; then
    echo "FAIL: alcyon-h1-sys / reference HAProxy C symbols found in release binary!" >&2
    STATUS=1
elif strings "$BIN_A" | grep -q '/reference/haproxy'; then
    echo "FAIL: /reference/haproxy path found in release binary!" >&2
    STATUS=1
else
    echo "  ok: no alcyon-h1-sys / reference HAProxy C symbols or paths in release binary"
fi

echo "=== Binary version check ==="
"$BIN_A" -v

exit "$STATUS"
