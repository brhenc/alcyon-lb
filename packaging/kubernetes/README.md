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

## What peers between the Alcyon pods will need

Not there yet (tasks/T684-peers-and-dns-kubernetes.md).

- A peers port on the container, in the headless service `alcyon` (it already publishes
  addresses of pods that are not ready).
- `peer alcyon-N alcyon-N.alcyon.alcyon-test.svc.cluster.local:<port>` lines that follow the
  name (slice 1). The default `localpeer` is the host name, which is the pod name.
- `srvkey addr` (slice 2): `server-template` slots are filled in the order of the answers,
  so a slot is not the same pod on both proxies.
- A decision on TLS between peers, and a NetworkPolicy for the port.
- Check the hand-over of tables from the old worker on a reload inside the pod. A deleted
  pod has no old process: it learns from the other peer.
