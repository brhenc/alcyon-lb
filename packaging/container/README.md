# The container image

```
packaging/container/build.sh                 # -> alcyon:<version>; ENGINE, JOBS
packaging/container/smoke.sh alcyon:<version>  # backend, requests, -c, reload, stop
```

`build.sh` passes the version, commit and date from git (`.git` is not in the context); a
plain `docker build -f packaging/container/Dockerfile .` gives the package version only.
47.5 MB on amd64 (2026-12-23). Built and tried with podman; not tried with docker.

- **Runs as** uid 65532 in a distroless image (no shell). Listen on ports above 1024.
- **Configuration:** mount yours at `/etc/alcyon/alcyon.cfg`. Check it with
  `<image> -c -f /etc/alcyon/alcyon.cfg`. With a read-only root filesystem give a writable
  `/tmp` (master CLI socket, reload handover).
- **PID 1 is the master** (`-W -db -S /tmp/alcyon-master.sock`). Keep `-S` if you replace
  the command: with `-W` alone Alcyon reloads by starting a new process and ending the old
  one, which as PID 1 ends the container (HAProxy's `-W` always keeps a master).
- **Reload:** `podman kill -s USR2 <container>`.
- **Stop:** the image's stop signal is SIGUSR1, the soft stop: requests in flight finish.
  Set `hard-stop-after` below the engine's stop timeout, or it kills the container.
- **Logs:** `log stdout format raw local0`.
