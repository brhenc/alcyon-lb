# SPDX-License-Identifier: GPL-2.0-or-later
# The Alcyon container image. Build from the repository root with
# packaging/container/build.sh, which passes the version from git (.git is not copied in).
# Both base images are pinned by the digest of their multi-arch index.

# Debian trixie: the same glibc as the runtime image below.
FROM docker.io/library/rust:1.100.1-slim-trixie@sha256:bdf548b9314415469f081d13981d641e7720fb716ca288af2006993cdf8fd819 AS build
ARG JOBS=16
ARG ALCYON_BUILD_VERSION=""
ARG ALCYON_BUILD_COMMIT=""
ARG ALCYON_BUILD_DATE=""
WORKDIR /src
COPY . .
# Line tables would be most of the binary; the symbol table stays, so a panic or the
# watchdog still names functions.
RUN CARGO_PROFILE_RELEASE_PERF_STRIP=debuginfo \
    ALCYON_BUILD_VERSION="$ALCYON_BUILD_VERSION" \
    ALCYON_BUILD_COMMIT="$ALCYON_BUILD_COMMIT" \
    ALCYON_BUILD_DATE="$ALCYON_BUILD_DATE" \
    nice -n 19 cargo build --locked -j "$JOBS" --profile release-perf -p alcyon-rt --bin alcyon

# glibc, libgcc_s (what `ldd alcyon` names) and the CA certificates; no shell, no package
# manager.
FROM gcr.io/distroless/cc-debian13:nonroot@sha256:147226966a55b5d45e282d5c504872f2b0abcc2ef2a3a7eba44f8e175f872bdd
ARG ALCYON_BUILD_VERSION=""
ARG ALCYON_BUILD_COMMIT=""
LABEL org.opencontainers.image.title="alcyon" \
      org.opencontainers.image.description="Alcyon, a memory-safe HAProxy-compatible load balancer" \
      org.opencontainers.image.licenses="GPL-2.0-or-later" \
      org.opencontainers.image.version="$ALCYON_BUILD_VERSION" \
      org.opencontainers.image.revision="$ALCYON_BUILD_COMMIT"
COPY --from=build /src/target/release-perf/alcyon /usr/local/bin/alcyon
COPY packaging/container/alcyon.cfg /etc/alcyon/alcyon.cfg
USER 65532:65532
# The soft stop, as in HAProxy's image: requests in flight complete.
STOPSIGNAL SIGUSR1
# Master-worker with a master CLI socket: the master stays PID 1 across a reload
# (SIGUSR2 starts a new worker). `-W` without `-S` would reload by starting a new process
# and ending PID 1, which ends the container.
ENTRYPOINT ["/usr/local/bin/alcyon"]
CMD ["-W", "-db", "-S", "/tmp/alcyon-master.sock", "-f", "/etc/alcyon/alcyon.cfg"]
