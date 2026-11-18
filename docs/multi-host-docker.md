# Watching Docker on several hosts

By default the Docker collector watches one daemon (`DOCKER_HOST` or
`collectors.docker.socket_url`). Add a `hosts:` list and one Guardian watches
every Docker host you name, with each host's checks kept apart:

```yaml
collectors:
  docker:
    enabled: true
    exclude_containers: ["homelab-guardian*"]   # applies to every host
    hosts:
      - name: llm-server
        url: tcp://tunnel-llm-server:2375        # SSH tunnel to a read-only proxy (recommended, below)
      - name: mailcow
        url: tcp://tunnel-mailcow:2375
        exclude_containers: ["watchtower"]      # added to the shared list for this host
      - name: bc250
        url: tcp://tunnel-bc250:2375
        critical_on_unreachable: false          # sleeps on purpose: warn, don't page
        timeout: 5                              # seconds per API call (default 15)
      - name: local
        url: unix:///var/run/docker.sock        # the daemon Guardian itself runs on, if any
```

What changes in hosts mode:

| | single host (no `hosts:`) | hosts mode |
|---|---|---|
| Container check id | `docker_container_<id12>` | same (container ids are unique across daemons) |
| Container name | `Docker container: jellyfin` | `Docker container: mailcow/postfix-mailcow` |
| Dashboard group | Containers | `Containers: <host>` |
| Per-endpoint checks | `docker_inventory_summary`, `docker_unavailable`, ... | `..._<host>` (e.g. `docker_unavailable_mailcow`) |
| Daemon unreachable | `unknown` | `critical` (or `warning` with `critical_on_unreachable: false`) |
| `DOCKER_HOST` | used | ignored — each host has its own `url` |

Container evidence gains `docker_host` and `docker_url`. Escalation diagnostics
fetch logs through the Docker API at that url, so they work through proxies and
tunnels. The `restart_container` playbook only acts on the **local** daemon
(`unix:///var/run/docker.sock`); for a container on another host it refuses
with a clear message rather than restarting the wrong thing.

## Recommended: read-only proxy + restricted SSH tunnel

Each URL scheme the Docker SDK understands works (`unix://`, `tcp://`,
`ssh://`), but they differ a lot in what Guardian is trusted with:

- **`ssh://user@host`** runs `docker system dial-stdio` as that user. The user
  must be in the remote `docker` group, which is root-equivalent on that host,
  and it bypasses any read-only proxy. It also needs an `ssh` client wherever
  Guardian runs (the stock container image has none).
- **`tcp://host:2375` to a socket proxy on the LAN/tailnet** is read-only, but
  the proxy is unauthenticated, and container inspect output includes
  environment variables (often database passwords). Anyone who can reach the
  port can read them.
- **An SSH tunnel to a proxy bound to localhost** keeps both properties: the
  proxy only answers read-only requests, it is not on the network at all, and
  the SSH key can do nothing except open that one tunnel. Use this.

### On each monitored host

1. Run the read-only proxy, bound to loopback only:

   ```yaml
   services:
     docker-socket-proxy:
       image: tecnativa/docker-socket-proxy:latest
       environment: {POST: 0, PING: 1, VERSION: 1, INFO: 1, CONTAINERS: 1}
       volumes: ["/var/run/docker.sock:/var/run/docker.sock:ro"]
       ports: ["127.0.0.1:2375:2375"]
       restart: unless-stopped
   ```

   (Every other API section of that image defaults to off; `IMAGES` stays off,
   Guardian falls back to the image name in the container config.)

2. Create an unprivileged user (not in the `docker` group) and allow Guardian's
   key to open only that tunnel, in `~guardian/.ssh/authorized_keys`:

   ```
   restrict,port-forwarding,permitopen="127.0.0.1:2375",command="/bin/false" ssh-ed25519 AAAA... guardian@monitor
   ```

   `restrict` turns off PTYs, agent and X11 forwarding; `port-forwarding` re-enables
   local forwarding, and `permitopen` limits it to the proxy. `command` stops
   the key from running anything. `sshd` must allow TCP forwarding (the default).

### On the Guardian machine

One tunnel container per host, on an internal network only Guardian joins:

```yaml
services:
  tunnel-mailcow:
    image: alpine:3.20
    command: >
      sh -c "apk add --no-cache autossh openssh-client >/dev/null &&
             exec autossh -M 0 -N
             -o ServerAliveInterval=30 -o ServerAliveCountMax=3 -o ExitOnForwardFailure=yes
             -o StrictHostKeyChecking=yes -o UserKnownHostsFile=/keys/known_hosts
             -i /keys/id_ed25519 -L 0.0.0.0:2375:127.0.0.1:2375 guardian@mailcow"
    volumes: ["./ssh:/keys:ro"]       # id_ed25519 + known_hosts (ssh-keyscan mailcow > ssh/known_hosts)
    networks: [dockerapi]
    restart: unless-stopped
```

and point the host entry at `tcp://tunnel-mailcow:2375`. If a tunnel drops,
that host's `docker_unavailable_<host>` check reports it.
