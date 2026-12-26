<!--
SPDX-License-Identifier: GPL-2.0-or-later
Copyright (C) 2000-2026 Willy Tarreau and HAProxy contributors. See LICENSE.
-->
# RPM package

```bash
packaging/rpm/build.sh OUTDIR              # source and binary packages
SRPM_ONLY=1 packaging/rpm/build.sh OUTDIR  # source package only, for mock, COPR or OBS
```

Builds the checked-out commit (uncommitted changes are not included). Needs `rpmbuild`,
`cargo-rpm-macros`, `systemd-rpm-macros`, `selinux-policy-devel`, `zstd` and Rust 1.95 or newer. Collecting the crates may
use the network; the build itself does not. On a tag `v<version>` the release number is 1;
any other commit gives a snapshot such as `0.1.0-0.20261226.git9d016c73`, which sorts below it.

| Installed | |
|---|---|
| `/usr/bin/alcyon` | the proxy |
| `/etc/alcyon/alcyon.cfg` | example configuration: port 8080 answers with a fixed page. Kept on upgrade |
| `/etc/sysconfig/alcyon` | variables for the unit. Kept on upgrade |
| `alcyon.service` | from `contrib/systemd`; installed, not enabled |
| user `alcyon` | from `sysusers.d` |
| `/run/alcyon` | from `tmpfiles.d`, for the configuration's UNIX sockets |

An upgrade marks the unit for a reload, so connections survive it.

Checked on 2026-12-26 in a clean Fedora 45 container: install, `rpm -V`, `systemd-analyze verify`,
configuration check, one HTTP request, removal. Not checked yet: the unit started by a running
systemd, an upgrade with traffic, other distributions, other architectures.

## SELinux

`alcyon-selinux` (noarch) holds the policy module built from `packaging/selinux/`; `alcyon`
requires it where `selinux-policy-targeted` is installed. It runs the service in `alcyon_t`;
see [docs/selinux.md](../../docs/selinux.md). The module is compiled against the build host's
policy, so build for each distribution release. Restart, not reload, after its first
installation. Test it on a VM with `packaging/selinux/check.sh root@ADDRESS`.
