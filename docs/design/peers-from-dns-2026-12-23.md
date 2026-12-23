# Peers that come and go (T684, slice 3)

Status: implemented on 2026-12-23 (`crates/alcyon-rt/src/peers/{template,members}.rs`, tests in
`crates/alcyon-rt/tests/it/peers_template.rs`), and tried on a cluster (`packaging/kubernetes/README.md`). What came out differently
from the design is under "Changed while building". The two decisions at the end were taken the same day. Alcyon only: HAProxy refuses
`server-template` in a `peers` section ("unknown keyword", measured on 3.6-dev1) and has nothing in its place.
What goes over the wire does not change.

## The configuration

    resolvers k8s
      parse-resolv-conf
      accepted_payload_size 8192
      hold valid 5s

    peers mesh
      bind :10000 ssl crt /certs/pod.pem ca-file /certs/ca.pem verify required
      peer-template 8 _peers._tcp.haproxy.prod.svc.cluster.local resolvers k8s ssl ca-file /certs/ca.pem verify required
      table counters type ip size 1m expire 10m store http_req_rate(10s)

- `peer-template <max> <SRV name> resolvers <id> [options of a server line]`, once in a section, only beside a
  `bind` line. `peer`-style lines of `server <name> <addr>` may stand beside it: those are always there, and
  win over a record of the same name. That is how a stock HAProxy takes part.
- A record is a peer. Its name is the first label of the target, its port is the record's. In a StatefulSet
  that label is the pod's hostname, which is what a process calls itself without `-L` or `localpeer`: all pods
  have one configuration, and each leaves itself out.
- `verify required` checks the certificate against the target of the record unless the line has `verifyhost`,
  so one certificate for `*.haproxy.prod.svc.cluster.local` does for all.
- Refused: no `resolvers`, a name that is not an SRV name (addresses alone have no names), a second
  `peer-template`, `shard` (which peer has which part cannot depend on who came first).
- The service needs `publishNotReadyAddresses: true`. Otherwise a pod is not in the answer until it is ready,
  and it should not be ready before it has learned the tables.

## Places, not a list

`Section::remotes` stays a `Vec` whose length never changes: the fixed peers, then `<max>` places. A place is
vacant or has an occupant (name, target, address). Every index in `Resync`, `Lane`, `session` and `accept`
stays valid, nothing is freed under a thread that reads it, and a section without a template works as today.

| Part | Today | Becomes |
|---|---|---|
| `Peer.name`, `Peer.addr` | plain fields | `who: Mutex<Option<Arc<Who>>>`; a fixed peer has its `Who` from the start |
| threads | all at start | those of a place start when it is first taken, and stay |
| `Section::changed` | goes over all remotes | over those below a mark, the highest place ever taken: this is the request path |
| `accept::hello` | finds the caller among the names | same, over the occupants; a name nobody has is refused as today, and the caller tries again |
| `Incoming` | socket, lanes, rest | and the name it was for; dropped if the place has another occupant by then |
| `Resync` | number of remotes | and which are there: see below |
| `show peers` | all remotes | the occupied ones |

### Who gets which place

A function of its own, `members::settle(places, answer)`, with no socket and no clock:

1. a record whose name has a place keeps it; a new address counts from the next connection on;
2. a new name takes a place never used, else the one whose occupant has been out of the answers longest and
   has no session;
3. with no such place it waits, and the log says once that `<max>` is too low;
4. the local name, and names of fixed peers, take none; of two records with one name the first counts.

A name keeps its place when it goes out of the answers, so a pod that comes back goes on where it was, as a
fixed peer does. A new occupant starts from nothing: `reached` and the numbers of `show peers` are cleared.

### Out of the answers is not gone

DNS says whom to connect to, not whom to leave. A session with a peer that is no longer in the answer goes on
until it ends by itself; only then is it not opened again. So a DNS server that is down, or answers with
nothing, breaks no session. It is also why a place is given away only without a session.

### Learning the tables at start

`Resync` gives up asking other peers 5 s after the start. With a template nobody is known at the start, so:

- it never ends early because there is nobody: today `remotes == 0` means finished;
- the 5 s begin with the first answer; without any it is given up after 30 s. An answer that names nobody
  else does not end the wait: pods that start together may be missing from it, and waiting holds nothing up
  (only a process that replaces another waits before it sends);
- a place without an occupant is not waited for.

A process that replaces another on the same host learns from that one first, as today, and needs no DNS.

## Trust

With plain TCP, `peers` believes whoever reaches the port and says a name it knows; that is so in HAProxy and
in Alcyon today. A template adds one thing: whoever controls the DNS answers can have this process connect to
an address of their choice and send it the tables. Over TLS with `verify required` on both lines that takes a
certificate of the CA as well.

A certificate does not prove which peer it is for on the way in: any certificate of the CA may say any name,
as today.

## How large

Everyone is connected to everyone: `max` pods have max*(max-1)/2 sessions, and each sends every change of its
own to all others. Each place that was ever taken has one thread per lane. `<max>` goes up to 64 until a
larger number is measured.

## Known limits

- A pod that stops sends nothing after the soft stop began: its peers' sessions close, as in HAProxy, and
  what is counted while its last connections drain is lost to the others. On one host the next process has it;
  in Kubernetes there is none. To be measured in slice 4 before deciding on anything.
- A new pod is known to the others at their next look at DNS. They look every `timeout resolve` (1 s by default) and
  connect as soon as a record is there.
- Pods of a Deployment have no stable names: each new one takes a new place, and is a peer nobody has seen.

## Changed while building

- An unknown caller does not make the process ask DNS: the resolvers ask every `timeout resolve` anyway, and
  a name that anybody can send should cause no work.
- The threads of a place are started by the thread that accepts connections, not by the worker that has the
  answer: a new thread inherits the CPUs its maker is bound to.
- A record without an additional address has its target looked up by itself.
- Targets come in lower case and names are compared exactly, so a process' own name must be in lower case (host
  names in Kubernetes are).
- Only "no such name" for longer than `hold nx` counts as an answer without members. With no answer, or an
  error, the members and their addresses stay as they are.

## Order of work

1. `members::settle` and the changes to `Resync`, with unit tests. Touches nothing slice 1 touches.
2. After slice 1 is merged: `who`, threads started late, `accept`, `show peers`.
3. The line in the parser, refused until 4 is there.
4. The SRV requester in `resolvers.rs`, on the kind of requester slice 1 adds.
5. Three processes and the fake DNS server of the tests: joins, leaves, comes back with another address, DNS
   down, more than `<max>`, a stock HAProxy as a fixed member, all of it over TLS once.

## Decided (2026-12-23)

1. **TLS.** A template without `ssl` and `verify required` gets a warning and is not refused: what peers
   exchange is usually not sensitive. Without TLS a section is as open as every plain `peers` section already is, and many clusters close the port by policy.
2. **The word.** `peer-template <max> <name>`, not `server-template` as in a backend: its prefix would mean nothing
   here, and the word cannot be taken for HAProxy's.
