# Alcyon on Kubernetes (test setup)

Everything is in namespace `alcyon-test`, on one node (`nodeSelector`), for a cluster
without a registry:

```
packaging/kubernetes/deploy.sh alcyon:<version> <ssh-host>   # copy, import, apply
kubectl delete namespace alcyon-test                         # removes all of it
```

(`deploy.sh` leaves the image in the node's containerd:
`ctr -n k8s.io images rm localhost/alcyon:k8s-test`.)

Two Alcyon pods (StatefulSet, headless service `alcyon`, clients use `alcyon-lb`) in front of
three nginx pods found with `resolvers` and `server-template` on the headless service `echo`.
The kubelet fetches `nginx` and `curl` if the node has not got them.

## Following the backends

`follow-test.sh` (run on the node, then `report.py <out>`) sends about 45 requests a second,
a new connection each, while pods are deleted and scaled. Two runs on 2026-12-23
(Kubernetes 1.37.1, three nodes, pods on one):

| action | new pod first answers after | old pod's last answer after | failed requests |
|---|---|---|---|
| delete one backend pod | 2.4 / 2.4 s | 1.2 / 0.3 s (it serves 5 s more, unused) | 0 / 0 |
| delete one with `--force --grace-period=0` | 2.9 / 2.1 s | 1.0 / 1.0 s | 0 / 0 |
| scale 3 to 6 | 2.5-2.7 / 2.8-2.9 s | - | 0 / 0 |
| scale 6 to 2 | - | 0.9-1.2 / 1.4-2.3 s | 0 / 0 |
| scale 2 to 3 | 1.9 / 2.1 s | - | 0 / 0 |
| rolling restart of the backends | 2.4 / 2.2 s | all old gone by 7.2 / 5.1 s | 0 / 0 |
| force-delete all three at once | 2.6 / 3.5 s | 1.5 / 1.6 s | 12 / 28 (1 502, rest 503), for 1.7 / 1.8 s |
| delete `alcyon-0` | - | - | 0 / 0 |
| rolling restart of Alcyon | - | - | 0 / 0 |

Times are from the `kubectl` command. What keeps the count at zero: the backends' `preStop`
sleep, `option redispatch` with `retries`, `resolvers` asking every second, and Alcyon's own
`preStop` sleep with the soft stop. Not tried: a node or network failure, long-lived
connections, load beyond this, more than the ten `server-template` slots.

## The Alcyon pods are peers

`peers mesh` in `config.yaml` has one `peer-template` line and no list of pods: the SRV records of the headless
service `alcyon` are the peers (docs/differences.md, "`peers` sections"). `kubectl scale sts/alcyon` is all it
takes to have another one, up to 8. Two tables are shared: `mesh/clients` counts the requests of a client (header
`x-client`; the count comes back as `x-count`), and that of backend `echo` keeps a client with its pod. The latter has
`srvkey addr`, because a pod is not in the same `server-template` slot on every Alcyon pod.

One run on 2026-12-23: 30 clients, a new connection for each of 20,803 requests in 70 s through `alcyon-lb`, no
request failed.

| action | clients that changed their backend pod | counts |
|---|---|---|
| delete `alcyon-0` (it comes back with another address and empty tables) | none | none went back |
| delete the backend pod of 10 clients | those 10, once each | none went back |
| scale Alcyon from 2 to 3 | none | 13 answers within 0.2 s were 0 or 1 behind the one before, then none |

- The stable names and `publishNotReadyAddresses: true` of the service are needed; pods of a Deployment have
  no names in DNS.
- There is no TLS between the peers here, and Alcyon warns of it. `networkpolicy.yaml` lets only Alcyon pods reach
  the port, if the cluster's network enforces policies. For TLS give the `bind` and `peer-template` lines `ssl`,
  `crt`, `ca-file` and `verify required`; a certificate for `*.alcyon.alcyon-test.svc.cluster.local` does for all.
- `kubectl port-forward pod/alcyon-0 9999` and then `show peers` or `show table` on that port.
- TLS was tried on 2026-12-23 with that one certificate for all pods: the counts run through both, and a pod whose
  certificate is for another name is refused (`last_status=HSHK` in `show peers`; the log does not say why).
- A reload inside a pod, with no other pod to learn from, was tried the same day: 200 of 200 requests answered, and
  all 100 entries of the table kept.
- Not tried: pods on several nodes, a node or network failure, long-lived connections.
