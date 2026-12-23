#!/bin/sh
# SPDX-License-Identifier: GPL-2.0-or-later
# Copies one local image to the node, imports it into containerd and applies the manifests.
# Nothing is pushed to a registry. Usage: deploy.sh <local-image> [ssh-host]
set -eu
image=${1:?usage: deploy.sh <local-image> [ssh-host]}
node=${2:-wkube22}
engine=${ENGINE:-$(command -v podman >/dev/null 2>&1 && echo podman || echo docker)}
here=$(dirname "$0")
tar=$(mktemp -u /tmp/alcyon-image.XXXXXX).tar
trap 'rm -f "$tar"; ssh "$node" rm -rf "$tar" /tmp/alcyon-k8s' EXIT
"$engine" tag "$image" localhost/alcyon:k8s-test
"$engine" save -o "$tar" localhost/alcyon:k8s-test
ssh "$node" df -h /var/lib/containerd /tmp
scp -q "$tar" "$node:$tar"
ssh "$node" ctr -n k8s.io images import "$tar"
ssh "$node" mkdir -p /tmp/alcyon-k8s
scp -q "$here"/*.yaml "$node:/tmp/alcyon-k8s/"
ssh "$node" 'set -e; cd /tmp/alcyon-k8s
    kubectl apply -f namespace.yaml
    kubectl apply -f config.yaml -f echo.yaml -f networkpolicy.yaml -f alcyon.yaml
    # The tag stays the same: new pods are what takes a new image or configuration.
    kubectl -n alcyon-test rollout restart sts/alcyon
    kubectl -n alcyon-test rollout status deploy/echo --timeout=120s
    kubectl -n alcyon-test rollout status sts/alcyon --timeout=120s
    kubectl -n alcyon-test get pods -o wide'
