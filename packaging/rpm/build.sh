#!/usr/bin/env bash
# SPDX-License-Identifier: GPL-2.0-or-later
# Copyright (C) 2000-2026 Willy Tarreau and HAProxy contributors. See LICENSE.
#
# Builds the RPM of the commit checked out here. Only collecting the dependencies may use the
# network; rpmbuild itself builds offline.
#
#   packaging/rpm/build.sh [OUTDIR]     (default ./rpm-out; JOBS=N; SRPM_ONLY=1)
set -euo pipefail
out=$(realpath -m "${1:-rpm-out}")
cd "$(dirname "$0")/../.."
version=$(sed -n '/^\[workspace.package\]/,/^\[/s/^version *= *"\(.*\)"/\1/p' Cargo.toml)
commit=$(git rev-parse --short=8 HEAD)
date=$(git log -1 --format=%ct)
# A build that is no release sorts below it: 0.1.0-0.20261226.git1234abcd.
release="0.$(TZ=UTC0 git log -1 --format=%cd --date=format-local:%Y%m%d).git$commit"
[ "$(git tag --points-at HEAD --list "v$version")" = "v$version" ] && release=1
mkdir -p "$out/SOURCES"
work=$(mktemp -d); trap 'rm -rf "$work"' EXIT
git archive --prefix="alcyon-$version/" HEAD | gzip -n > "$out/SOURCES/alcyon-$version.tar.gz"
tar -xzf "$out/SOURCES/alcyon-$version.tar.gz" -C "$work"
(cd "$work/alcyon-$version" && cargo vendor --locked --versioned-dirs crates-io > /dev/null)
tar --sort=name --owner=0 --group=0 --numeric-owner --mtime="@$date" \
    -C "$work/alcyon-$version" -cf - crates-io | zstd -q -10 -T8 -f -o "$out/SOURCES/alcyon-$version-crates.tar.zst"
SOURCE_DATE_EPOCH=$date nice -n 19 rpmbuild "$([ -n "${SRPM_ONLY:-}" ] && echo -bs || echo -ba)" \
    --define "_topdir $out" --define "alcyon_version $version" --define "alcyon_release $release" \
    --define "alcyon_commit $commit" --define "alcyon_jobs ${JOBS:-16}" packaging/rpm/alcyon.spec
find "$out/RPMS" "$out/SRPMS" -name '*.rpm' 2>/dev/null
