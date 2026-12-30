from __future__ import annotations

import fnmatch
import os
import re
from pathlib import Path
from typing import Any

from homelab_guardian.models import HealthCheck, HealthStatus


def _as_mapping(value: Any) -> dict[str, Any]:
    return value if isinstance(value, dict) else {}


def _container_id(container: Any) -> str:
    for attr in ("id", "short_id"):
        try:
            value = getattr(container, attr, None)
        except Exception:
            value = None
        if value:
            return str(value)
    return "unknown"


def _container_name(container: Any) -> str:
    try:
        name = getattr(container, "name", None)
    except Exception:
        name = None
    return str(name) if name else "unknown"


def _exclude_patterns(config: dict[str, Any]) -> list[str]:
    patterns = config.get("exclude_containers", []) or []
    if isinstance(patterns, str):
        return [patterns]
    if not isinstance(patterns, list):
        return []
    return [str(pattern) for pattern in patterns if pattern]


def _is_excluded_container(container_name: str, patterns: list[str]) -> bool:
    return any(fnmatch.fnmatchcase(container_name, pattern) for pattern in patterns)


def _short_check_id(container: Any) -> str:
    container_id = _container_id(container)
    if container_id == "unknown":
        return "unknown"
    return container_id[:12]


def _safe_image_name(container: Any, attrs: dict[str, Any]) -> str:
    """Return the best available image identifier without assuming tags exist."""
    try:
        image = getattr(container, "image", None)
    except Exception:
        image = None

    if image is not None:
        try:
            tags = getattr(image, "tags", None)
        except Exception:
            tags = None
        if isinstance(tags, list):
            first_tag = next((tag for tag in tags if tag), None)
            if first_tag:
                return str(first_tag)

    config_image = _as_mapping(attrs.get("Config")).get("Image")
    if config_image:
        return str(config_image)

    if image is not None:
        try:
            short_id = getattr(image, "short_id", None)
        except Exception:
            short_id = None
        if short_id:
            return str(short_id)

    container_short_id = _container_id(container)
    if container_short_id != "unknown":
        return container_short_id

    return "unknown"


def _ports(attrs: dict[str, Any]) -> list[dict[str, Any]]:
    raw_ports = _as_mapping(_as_mapping(attrs.get("NetworkSettings")).get("Ports"))
    ports: list[dict[str, Any]] = []
    for container_port, bindings in sorted(raw_ports.items(), key=lambda item: str(next(iter(item), ""))):
        if not bindings:
            ports.append({"container_port": container_port, "published": []})
            continue
        published: list[dict[str, Any]] = []
        if isinstance(bindings, list):
            for binding in bindings:
                binding_map = _as_mapping(binding)
                published.append(
                    {
                        "host_ip": binding_map.get("HostIp", ""),
                        "host_port": binding_map.get("HostPort", ""),
                    }
                )
        ports.append({"container_port": container_port, "published": published})
    return ports


def _mounts(attrs: dict[str, Any]) -> list[dict[str, Any]]:
    mounts: list[dict[str, Any]] = []
    raw_mounts = attrs.get("Mounts") or []
    if not isinstance(raw_mounts, list):
        return mounts
    for mount in raw_mounts:
        mount_map = _as_mapping(mount)
        mounts.append(
            {
                "type": mount_map.get("Type"),
                "name": mount_map.get("Name"),
                "source": mount_map.get("Source"),
                "destination": mount_map.get("Destination"),
                "mode": mount_map.get("Mode"),
                "rw": mount_map.get("RW"),
                "propagation": mount_map.get("Propagation"),
            }
        )
    return mounts


def _compose_labels(labels: dict[str, Any]) -> dict[str, str | None]:
    labels = _as_mapping(labels)
    return {
        "project": labels.get("com.docker.compose.project"),
        "service": labels.get("com.docker.compose.service"),
        "container_number": labels.get("com.docker.compose.container-number"),
        "working_dir": labels.get("com.docker.compose.project.working_dir"),
        "config_files": labels.get("com.docker.compose.project.config_files"),
    }


def _status_for_container(status: str, health: str | None, exit_code: Any = None) -> tuple[HealthStatus, str]:
    if health == "unhealthy" or status in {"restarting", "dead"}:
        return "critical", "Inspect logs and recent compose/image changes before restarting anything."
    if status in {"exited", "created", "paused", "removing"}:
        # An application-error exit (1..127) is a crash, not an intentional stop.
        # Signal exits (>=128, e.g. 137/143 from `docker stop`) stay a warning so
        # a deliberately-stopped container doesn't read as critical.
        if status == "exited" and isinstance(exit_code, int) and 1 <= exit_code <= 127:
            return "critical", f"Container exited with code {exit_code} (crashed, not a clean stop) — inspect its logs before restarting."
        return "warning", "Confirm whether this container is expected to be stopped or paused."
    if status == "running" and health in {None, "healthy", "starting"}:
        if health == "starting":
            return "warning", "Container is running but healthcheck is still starting; check again soon."
        return "ok", "No action required."
    return "unknown", "Review Docker state and recent deployment activity."


def _container_error_check(container: Any, exc: Exception, host: dict[str, Any] | None = None) -> HealthCheck:
    container_id = _container_id(container)
    container_name = _container_name(container)
    check = HealthCheck(
        f"docker_container_metadata_error_{container_id[:12] if container_id != 'unknown' else container_name}",
        f"Docker container metadata unreadable: {container_name}",
        "warning",
        "Docker API is reachable, but Guardian could not read metadata for one container.",
        {"container_id": container_id, "container_name": container_name, "error": str(exc)},
        "Inspect this container's Docker metadata on the host with read-only Docker commands such as docker inspect.",
    )
    return _tag_host(check, host)


def _tag_host(check: HealthCheck, host: dict[str, Any] | None) -> HealthCheck:
    """In multi-host mode, label a container check with the host it came from
    (name prefix, dashboard group, and evidence the repair/diagnostic code
    uses to reach the right Docker endpoint)."""
    if host is None:
        return check
    check.name = check.name.replace(": ", f": {host['name']}/", 1)
    check.group = f"Containers: {host['name']}"
    check.evidence["docker_host"] = host["name"]
    check.evidence["docker_url"] = host["url"]
    return check


def _container_check(container: Any, host: dict[str, Any] | None = None) -> HealthCheck:
    attrs = _as_mapping(getattr(container, "attrs", {}) or {})
    state = _as_mapping(attrs.get("State"))
    try:
        fallback_status = getattr(container, "status", "unknown")
    except Exception:
        fallback_status = "unknown"
    status = str(state.get("Status") or fallback_status or "unknown")
    health_value = _as_mapping(state.get("Health")).get("Status")
    health = str(health_value) if health_value else None
    restart_count = attrs.get("RestartCount")
    exit_code = state.get("ExitCode")
    labels = _as_mapping(_as_mapping(attrs.get("Config")).get("Labels"))
    name = _container_name(container)
    image = _safe_image_name(container, attrs)
    check_status, action = _status_for_container(status, health, exit_code)
    evidence = {
        "id": _container_id(container),
        "name": name,
        "image": image,
        "status": status,
        "health_status": health,
        "exit_code": exit_code,
        "restart_count": restart_count,
        "ports": _ports(attrs),
        "mounts": _mounts(attrs),
        "compose": _compose_labels(labels),
    }
    health_text = f", health={health}" if health else ""
    restart_text = f", restart_count={restart_count}" if restart_count is not None else ""
    summary = f"{name}: image={image}, status={status}{health_text}{restart_text}."
    if host is not None:
        summary = f"{host['name']}/{summary}"
    return _tag_host(HealthCheck(
        f"docker_container_{_short_check_id(container)}",
        f"Docker container: {name}",
        check_status,
        summary,
        evidence,
        action,
    ), host)


def _slug(name: str) -> str:
    return re.sub(r"[^a-z0-9]+", "_", name.lower()).strip("_") or "host"


def host_entries(config: dict[str, Any]) -> tuple[list[dict[str, Any]], list[HealthCheck]] | None:
    """Parse `collectors.docker.hosts`. None means single-host mode (no hosts
    block): the original behaviour, with DOCKER_HOST / socket_url."""
    raw = config.get("hosts")
    if not raw:
        return None
    entries: list[dict[str, Any]] = []
    problems: list[HealthCheck] = []
    seen: set[str] = set()
    shared_excludes = _exclude_patterns(config)
    for index, item in enumerate(raw if isinstance(raw, list) else [raw]):
        item = _as_mapping(item)
        name = str(item.get("name") or "").strip() or f"host{index + 1}"
        url = str(item.get("url") or "").strip()
        slug = _slug(name)
        if not url or slug in seen:
            problems.append(HealthCheck(
                f"docker_host_config_invalid_{index + 1}",
                f"Docker host config #{index + 1}",
                "warning",
                "A collectors.docker.hosts entry has no url." if not url else
                f"Two collectors.docker.hosts entries share the name '{name}'.",
                {"entry": {k: v for k, v in item.items()}},
                "Give every hosts entry a unique name and a url (unix://, tcp:// or ssh://).",
            ))
            continue
        seen.add(slug)
        entries.append({
            "name": name,
            "slug": slug,
            "url": url,
            "exclude": shared_excludes + _exclude_patterns(item),
            "critical_on_unreachable": bool(item.get("critical_on_unreachable", True)),
            "use_ssh_client": bool(item.get("use_ssh_client", True)),
            "timeout": int(item.get("timeout", 15)),
        })
    return entries, problems


def collect(config: dict[str, Any], secrets: Any = None) -> list[HealthCheck]:
    try:
        import docker
    except Exception as exc:
        return [
            HealthCheck(
                "docker_sdk_missing",
                "Docker",
                "unknown",
                "Docker collector is enabled, but the Docker SDK could not be imported.",
                {"error": str(exc)},
                "Install the Docker extra: pip install 'homelab-guardian[docker]'.",
            )
        ]

    parsed = host_entries(config)
    if parsed is None:
        socket_url = os.environ.get("DOCKER_HOST") or config.get("socket_url") or "unix:///var/run/docker.sock"
        return _collect_endpoint(docker, socket_url, _exclude_patterns(config), host=None)

    entries, checks = parsed
    seen_ids: set[str] = set()
    for host in entries:
        for check in _collect_endpoint(docker, host["url"], host["exclude"], host=host):
            # The same daemon listed twice (e.g. by two URLs) would produce
            # duplicate container ids; keep the first.
            if check.id in seen_ids:
                continue
            seen_ids.add(check.id)
            checks.append(check)
    return checks


def _client(docker: Any, url: str, host: dict[str, Any] | None) -> Any:
    if host is None:
        return docker.DockerClient(base_url=url)
    kwargs: dict[str, Any] = {"base_url": url, "timeout": host["timeout"]}
    if url.startswith("ssh://"):
        # Shell out to the system `ssh` (honours ~/.ssh/config, agents, known_hosts)
        # instead of requiring paramiko.
        kwargs["use_ssh_client"] = host["use_ssh_client"]
    return docker.DockerClient(**kwargs)


def _collect_endpoint(docker: Any, socket_url: str, excluded_patterns: list[str],
                      host: dict[str, Any] | None) -> list[HealthCheck]:
    """Scan one Docker endpoint. With host=None the check ids and wording are
    exactly the single-host ones; with a host they are suffixed by its slug."""
    suffix = f"_{host['slug']}" if host else ""
    label = f"Docker ({host['name']})" if host else "Docker"
    socket_path = None
    if socket_url.startswith("unix://"):
        raw_socket_path = socket_url.removeprefix("unix://")
        if not raw_socket_path.startswith("/"):
            raw_socket_path = f"/{raw_socket_path}"
        socket_path = Path(raw_socket_path)
    host_evidence = {"docker_host": host["name"]} if host else {}
    if socket_path and not socket_path.exists():
        return [
            HealthCheck(
                f"docker_socket_missing{suffix}",
                label,
                "unknown",
                f"Docker collector is enabled, but {socket_path} was not found. Run Guardian on a Docker host or mount the Docker socket into the container.",
                {"socket_url": socket_url, "socket_path": str(socket_path), "exists": False, **host_evidence},
                "Run Guardian on a Docker host, mount /var/run/docker.sock intentionally, or disable the Docker collector for this machine.",
            )
        ]
    client = None
    try:
        client = _client(docker, socket_url, host)
        client.ping()
        containers = client.containers.list(all=True)
    except Exception as exc:
        if host is None:
            status: HealthStatus = "unknown"
            summary = "Docker collector is enabled, but Docker could not be reached through the configured socket. The likely cause is socket permissions, a missing Docker daemon, or a container without the socket mounted."
            action = "Check Docker socket path and permissions. Do not mount the Docker socket unless you intentionally accept the risk."
        else:
            # A whole Docker host going dark is the "this thing is gone"
            # condition, so it is critical by default, like an unreachable
            # network target (opt down with critical_on_unreachable: false).
            status = "critical" if host["critical_on_unreachable"] else "warning"
            summary = f"Docker on {host['name']} could not be reached at {socket_url}."
            action = ("Check that the host is up, the SSH tunnel or socket proxy is running, and the url is right. "
                      "Every container on this host is unmonitored until it is reachable again.")
        return [
            HealthCheck(
                f"docker_unavailable{suffix}",
                label,
                status,
                summary,
                {"socket_url": socket_url, "socket_path": str(socket_path) if socket_path else None,
                 "error": str(exc), **host_evidence},
                action,
                group=f"Containers: {host['name']}" if host else "",
            )
        ]
    finally:
        if client is not None and host is not None:
            try:
                client.close()
            except Exception:  # nosec B110 - best-effort cleanup (ends ssh helpers)
                pass

    if not containers:
        return [
            HealthCheck(
                f"docker_no_containers{suffix}",
                f"{label} containers",
                "unknown",
                "Docker is reachable, but no containers were found.",
                {"socket_url": socket_url, "container_count": 0, **host_evidence},
                "If this host should run Docker workloads, check Docker context and socket configuration.",
            )
        ]

    checks: list[HealthCheck] = []
    readable_count = 0
    error_count = 0
    excluded_count = 0
    for container in sorted(containers, key=_container_name):
        container_name = _container_name(container)
        if _is_excluded_container(container_name, excluded_patterns):
            excluded_count += 1
            continue
        try:
            checks.append(_container_check(container, host))
            readable_count += 1
        except Exception as exc:
            checks.append(_container_error_check(container, exc, host))
            error_count += 1

    scanned_count = readable_count + error_count
    checks.insert(
        0,
        HealthCheck(
            f"docker_inventory_summary{suffix}",
            f"{label} inventory",
            "warning" if error_count else "ok",
            f"Docker API is reachable. Read {readable_count} of {scanned_count} non-excluded container(s). Excluded: {excluded_count}. Metadata errors: {error_count}.",
            {
                "socket_url": socket_url,
                "socket_path": str(socket_path) if socket_path else None,
                "container_count": len(containers),
                "scanned_containers": scanned_count,
                "readable_containers": readable_count,
                "metadata_errors": error_count,
                "excluded_containers": excluded_count,
                "excluded_patterns": excluded_patterns,
                **host_evidence,
            },
            "Review container metadata warnings." if error_count else "No action required.",
            group=f"Containers: {host['name']}" if host else "",
        ),
    )
    return checks


def read_logs(evidence: dict[str, Any], tail: int = 15, timeout: int = 10) -> str:
    """Last lines of a container's logs through the Docker API (works through a
    read-only socket proxy and SSH tunnels, unlike the `docker logs` CLI, which
    only sees the local daemon). Best-effort: '' on any trouble."""
    url = evidence.get("docker_url")
    name = evidence.get("name") or evidence.get("id")
    if not url or not name:
        return ""
    client = None
    try:
        import docker

        kwargs: dict[str, Any] = {"base_url": url, "timeout": timeout}
        if str(url).startswith("ssh://"):
            kwargs["use_ssh_client"] = True
        client = docker.DockerClient(**kwargs)
        raw = client.containers.get(str(name)).logs(tail=tail, stdout=True, stderr=True)
        text = raw.decode("utf-8", "replace") if isinstance(raw, bytes) else str(raw)
        return text.strip()[-1500:]
    except Exception:
        return ""
    finally:
        if client is not None:
            try:
                client.close()
            except Exception:  # nosec B110
                pass
