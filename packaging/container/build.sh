#!/bin/sh
# SPDX-License-Identifier: GPL-2.0-or-later
# Builds the image with the version, commit and date of this checkout, computed as
# crates/alcyon-rt/build.rs does. Usage: build.sh [image-name]   (ENGINE=docker|podman, JOBS=16)
set -eu
cd "$(dirname "$0")/../.."
engine=${ENGINE:-$(command -v podman >/dev/null 2>&1 && echo podman || echo docker)}
pkg=$(sed -n '/^\[workspace.package\]/,/^\[/s/^version *= *"\(.*\)"/\1/p' Cargo.toml)
commit=$(git rev-parse --short=8 HEAD)
if d=$(git describe --tags --match 'alcyon-*' --abbrev=8 2>/dev/null); then
    version="$pkg-${d#alcyon-}"
else
    version="$pkg-g$commit"
fi
date=$(TZ=UTC0 git log -1 --format=%cd --date=format-local:%Y/%m/%d)
image=${1:-alcyon:$version}
nice -n 19 "$engine" build -f packaging/container/Dockerfile -t "$image" \
    --build-arg JOBS="${JOBS:-16}" \
    --build-arg ALCYON_BUILD_VERSION="$version" \
    --build-arg ALCYON_BUILD_COMMIT="$commit" \
    --build-arg ALCYON_BUILD_DATE="$date" .
echo "built $image"
