# Security policy

## Reporting a vulnerability

Please report it privately, not in a public issue or pull request:

**<https://github.com/brhenc/alcyon-lb/security/advisories/new>**

(on GitHub: the repository's *Security* tab, then *Report a vulnerability*). You need a GitHub
account. Only the maintainer sees the report until an advisory is published.

It helps to include:

- the commit or the output of `alcyon -vv`;
- the smallest configuration that shows the problem, without private keys or passwords;
- what you sent and what happened: a request, a capture, a crash message or a log line;
- whether HAProxy behaves the same with that configuration, if you tried it.

Alcyon is maintained by one person, so there is no guaranteed response time. If you would like
to be named in the advisory, say how.

## Supported versions

There is no stable release yet. Fixes go to the `main` branch only; please check that the problem
is still there on a current `main`.

## What counts

Anything a client, a server behind the proxy, a peer, a DNS or agent reply, or a user of the admin
socket can do beyond what the configuration allows them. For example: a crash or a hang, memory or
connections that are never given back, request smuggling, one client getting another's data or
connection, or a rule that can be bypassed.

If the same problem exists in HAProxy, please report it to the HAProxy project as well, following
its own security policy. Alcyon is not affiliated with it.
