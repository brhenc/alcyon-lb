<!--
SPDX-License-Identifier: GPL-2.0-or-later
Copyright (C) 2000-2026 Willy Tarreau and HAProxy contributors. See LICENSE.
-->
# Alcyon under SELinux

The `alcyon-selinux` package puts Alcyon in its own domain, `alcyon_t`. It is installed with
`alcyon` wherever the `targeted` policy is. Tested on Fedora 44, enforcing. The sources are in
`packaging/selinux/`; `packaging/selinux/check.sh` repeats the tests on a VM.

After installing or upgrading it, **restart** a running Alcyon (`systemctl restart alcyon`): a
process keeps the domain it was started in, and a reload does not change it. Check with
`ps -eZ | grep alcyon`: every line must say `alcyon_t`.

The package relabels `/run/alcyon.pid`, `/run/alcyon.sock` and `/run/alcyon-master.sock` before
each start. If the service fails to start with `Permission denied` on another socket directly in
`/run`, left there by an unconfined Alcyon, run `restorecon -v` on it or remove it. Sockets in
`/run/alcyon/` do not have this problem.

Only the service is confined. Alcyon started by hand from a root shell, `alcyon -c` included,
runs in the shell's domain, so a configuration that passes `-c` can still be refused at start.

## Files

| Path | Label | Alcyon may |
|---|---|---|
| `/usr/bin/alcyon` | `alcyon_exec_t` | run it |
| `/etc/alcyon` | `alcyon_conf_t` | read |
| `/var/lib/alcyon` | `alcyon_var_lib_t` | read; create UNIX sockets |
| `/run/alcyon`, `/run/alcyon.pid`, `/run/alcyon*.sock` | `alcyon_var_run_t` | create and remove |
| `/tmp/alcyon-*` | `alcyon_tmp_t` | create and remove |
| `/etc/pki`, `/etc/ssl` certificates | `cert_t` | read |

Put certificates, maps, ACL files, errorfiles and server-state files in these places. A file
*moved* from a home directory or `/tmp` keeps its old label and is refused: run
`restorecon -Rv /etc/alcyon`. For another directory:

```bash
semanage fcontext -a -t alcyon_conf_t '/srv/proxy(/.*)?'
restorecon -Rv /srv/proxy
```

Alcyon cannot write there. Nothing in it writes outside `/run`, `/tmp` and its sockets.

## Ports

Without any setting Alcyon can listen on and connect to the ports labelled `http_port_t` and
`http_cache_port_t` (on Fedora 44: TCP 80, 81, 443, 488, 8008, 8009, 8443, 9000, 8080, 8118,
8123, 10001-10010; UDP 80 and 443 for QUIC), and connect to DNS. See the current list with
`semanage port -l | grep -E '^http(_cache)?_port_t'`.

Listeners, servers, health checks, peers, agents and `tcp@` log targets all count. UDP log
targets and UDP resolvers need nothing.

One more port (preferred):

```bash
semanage port -a -t http_port_t -p tcp 5000     # -m instead of -a if it already has a type
semanage port -a -t http_port_t -p udp 8443     # QUIC needs the UDP port
```

Any port:

```bash
setsebool -P alcyon_connect_any on    # listen and connect on every TCP port, listen on every UDP port
```

A label on a port is shared: every service allowed to use `http_port_t` gets it too.

## Booleans

| Boolean (off) | What it is for |
|---|---|
| `alcyon_connect_any` | any port, as above |
| `alcyon_net_admin` | `CAP_NET_ADMIN` and `CAP_NET_RAW`: `transparent` binds, `set-fc-mark`, `set-bc-mark`, `silent-drop` without `rst-ttl` |

With `alcyon_net_admin` off these **do not fail at start**: a `transparent` bind is made without
transparency and no mark is set. The only sign is the denial in the audit log, and for most
systems that denial is hidden too (see below). Turn the boolean on if the configuration uses any
of them.

## UNIX sockets of other services

Alcyon's own sockets work. Connecting to another service's socket (`server ... unix@/path`) is
refused, as is another confined service connecting to Alcyon's: which pairs may talk is the
site's decision. Write a small module for yours, from the denials:

```bash
ausearch -m AVC -ts recent | audit2allow -M alcyon-local   # read alcyon-local.te first
semodule -i alcyon-local.pp
```

## Reading a denial

```bash
ausearch -m AVC,USER_AVC,SELINUX_ERR -ts recent | grep alcyon
```

```
avc:  denied  { name_connect } for  comm="alcyon-w0" dest=5556
  scontext=system_u:system_r:alcyon_t:s0
  tcontext=system_u:object_r:unreserved_port_t:s0 tclass=tcp_socket
```

Alcyon (`scontext`) may not `name_connect` (connect) to TCP port `dest=5556`, which has the type
`unreserved_port_t`: label the port or set `alcyon_connect_any`. `name_bind` is the same for a
listener. A denial on a `file` or `dir` usually means a wrong label: compare `ls -Z` with the
table above.

Some denials are not logged (`dontaudit` rules). If something fails and the log is empty,
`semodule -DB` logs them all; `semodule -B` turns that off again. `setenforce 0` is not needed:
`semanage permissive -a alcyon_t` loosens only Alcyon, and `semanage permissive -d alcyon_t`
undoes it.

## With HAProxy installed as well

The two do not share files or domains. HAProxy keeps `haproxy_t` and `haproxy_connect_any`;
Alcyon has `alcyon_t` and its own booleans. They share the port labels.

## Removing

Removing the packages removes the module and gives the files their previous labels. Port labels,
file contexts and local modules that you added stay: remove them with `semanage port -d`,
`semanage fcontext -d` and `semodule -r`.
