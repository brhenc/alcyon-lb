# SPDX-License-Identifier: GPL-2.0-or-later
# Copyright (C) 2000-2026 Willy Tarreau and HAProxy contributors. See LICENSE.
#
# RPM package, built offline from two archives: the source and its Rust dependencies
# (`packaging/rpm/build.sh` makes both and runs rpmbuild). See packaging/rpm/README.md.

%{!?alcyon_commit: %global alcyon_commit unknown}
%{!?alcyon_jobs: %global alcyon_jobs %{_smp_build_ncpus}}

%global selinuxtype targeted
%global modulename alcyon

Name:           alcyon
Version:        %{?alcyon_version}%{!?alcyon_version:0.1.0}
Release:        %{?alcyon_release}%{!?alcyon_release:1}%{?dist}
Summary:        Memory-safe load balancer and proxy, compatible with HAProxy configurations

# The summary `cargo2rpm license-summary` prints for the crates linked into the binary.
License:        GPL-2.0-or-later AND LGPL-2.1-only AND Apache-2.0 AND BSD-3-Clause AND ISC AND MIT AND Unicode-3.0 AND (Apache-2.0 OR MIT) AND (Unlicense OR MIT) AND (Apache-2.0 OR ISC OR MIT) AND (Apache-2.0 WITH LLVM-exception OR Apache-2.0 OR MIT) AND (BSD-2-Clause OR Apache-2.0 OR MIT) AND (Zlib OR Apache-2.0 OR MIT)
URL:            https://github.com/brhenc/alcyon-lb
Source0:        %{name}-%{version}.tar.gz
Source1:        %{name}-%{version}-crates.tar.zst

ExclusiveArch:  x86_64
BuildRequires:  cargo-rpm-macros
BuildRequires:  cargo >= 1.95
BuildRequires:  gcc
BuildRequires:  systemd-rpm-macros
BuildRequires:  zstd
Requires(pre):  shadow-utils
%{?systemd_requires}
# Wherever the targeted policy is, Alcyon runs confined.
Requires:       (%{name}-selinux = %{version}-%{release} if selinux-policy-%{selinuxtype})

%description
Alcyon is a load balancer and proxy for TCP and HTTP (HTTP/1.1, HTTP/2 and HTTP/3) written in
Rust. It reads HAProxy configuration files and has HAProxy's run-time commands. What it refuses
or does differently is listed in differences.md.

%package selinux
Summary:        SELinux policy for Alcyon
License:        GPL-2.0-or-later
BuildArch:      noarch
BuildRequires:  selinux-policy-devel
BuildRequires:  make
Requires:       selinux-policy-%{selinuxtype}
Requires(post): selinux-policy-%{selinuxtype}
%{?selinux_requires}

%description selinux
The SELinux policy module that runs Alcyon in its own domain, alcyon_t.

%prep
%autosetup -n %{name}-%{version} -a1
# The repository has its own vendor/ (patched crates), so the dependencies are in crates-io/.
# Only this configuration counts: no .cargo of the tree or of the person building.
rm -rf .cargo && mkdir -p .cargo
cat > .cargo/config.toml <<'EOF'
[source.crates-io]
replace-with = "packaged"
[source.packaged]
directory = "crates-io"
EOF

%build
# The release-perf profile (fat LTO, line tables) sets the optimisation, per crate: Fedora's
# %%{build_rustflags} would override it, so only its flags that are not about that are taken.
export CARGO_HOME=$PWD/.cargo
export RUSTFLAGS="-Cforce-frame-pointers=yes -Cstrip=none"
export ALCYON_BUILD_VERSION=%{version}-%{release} ALCYON_BUILD_COMMIT=%{alcyon_commit}
cargo build --locked --offline -j %{alcyon_jobs} --profile release-perf -p alcyon-rt --bin alcyon
make -C packaging/selinux -f %{_datadir}/selinux/devel/Makefile %{modulename}.pp
bzip2 -9f packaging/selinux/%{modulename}.pp

%install
install -Dpm 0755 target/release-perf/alcyon %{buildroot}%{_bindir}/alcyon
install -Dpm 0640 packaging/rpm/alcyon.cfg %{buildroot}%{_sysconfdir}/alcyon/alcyon.cfg
install -Dpm 0644 packaging/rpm/alcyon.sysconfig %{buildroot}%{_sysconfdir}/sysconfig/alcyon
install -Dpm 0644 packaging/rpm/alcyon.sysusers %{buildroot}%{_sysusersdir}/alcyon.conf
install -d %{buildroot}%{_unitdir} %{buildroot}%{_sharedstatedir}/alcyon
sed 's|/usr/local/sbin/alcyon|%{_bindir}/alcyon|' contrib/systemd/alcyon.service > %{buildroot}%{_unitdir}/alcyon.service
chmod 0644 %{buildroot}%{_unitdir}/alcyon.service
install -Dpm 0644 packaging/rpm/alcyon.tmpfiles %{buildroot}%{_tmpfilesdir}/alcyon.conf
install -d %{buildroot}/run/alcyon
install -Dpm 0644 packaging/selinux/alcyon-selinux.service.conf %{buildroot}%{_unitdir}/alcyon.service.d/10-selinux.conf
install -Dpm 0644 packaging/selinux/%{modulename}.pp.bz2 %{buildroot}%{_datadir}/selinux/packages/%{selinuxtype}/%{modulename}.pp.bz2

%check
%{buildroot}%{_bindir}/alcyon -vv | head -n 5
# The packaged configuration must load; its user does not exist where the package is built.
sed '/^ *\(user\|group\|chroot\) /d' packaging/rpm/alcyon.cfg > check.cfg
%{buildroot}%{_bindir}/alcyon -c -f check.cfg

%post
%systemd_post alcyon.service

%preun
%systemd_preun alcyon.service

%postun
%systemd_postun_with_reload alcyon.service
# The stopped service leaves its PID file and sockets.
if [ $1 -eq 0 ]; then
    rm -f /run/alcyon.pid /run/alcyon.sock /run/alcyon-master.sock
fi

%pre selinux
%selinux_relabel_pre -s %{selinuxtype}

%post selinux
%selinux_modules_install -s %{selinuxtype} %{_datadir}/selinux/packages/%{selinuxtype}/%{modulename}.pp.bz2

%posttrans selinux
%selinux_relabel_post -s %{selinuxtype}

# On removal the files get the labels of the system's policy back.
%preun selinux
if [ $1 -eq 0 ]; then
%selinux_relabel_pre -s %{selinuxtype}
fi

%postun selinux
if [ $1 -eq 0 ]; then
%selinux_modules_uninstall -s %{selinuxtype} %{modulename}
%selinux_relabel_post -s %{selinuxtype}
fi

%files
%license LICENSE LICENSE.GPL-2.0 LICENSE.LGPL-2.1
%doc README.md docs/operating.md docs/differences.md docs/selinux.md
%{_bindir}/alcyon
%{_unitdir}/alcyon.service
%{_sysusersdir}/alcyon.conf
%dir %attr(0750,root,alcyon) %{_sysconfdir}/alcyon
%config(noreplace) %attr(0640,root,alcyon) %{_sysconfdir}/alcyon/alcyon.cfg
%config(noreplace) %{_sysconfdir}/sysconfig/alcyon
%dir %attr(0755,root,root) %{_sharedstatedir}/alcyon
%{_tmpfilesdir}/alcyon.conf
%ghost %dir %attr(0755,root,alcyon) /run/alcyon

%files selinux
%license LICENSE LICENSE.GPL-2.0
%{_datadir}/selinux/packages/%{selinuxtype}/%{modulename}.pp.bz2
%dir %{_unitdir}/alcyon.service.d
%{_unitdir}/alcyon.service.d/10-selinux.conf
%ghost %verify(not md5 size mode mtime) %{_sharedstatedir}/selinux/%{selinuxtype}/active/modules/200/%{modulename}
