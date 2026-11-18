from __future__ import annotations

import sys
import types

import pytest

from homelab_guardian.collectors import docker_collector as dc


class FakeContainer:
    def __init__(self, name, cid, status="running", health=None, exit_code=0, logs=b"boom\n"):
        self.name, self.id, self.status, self._logs = name, cid, status, logs
        self.image = types.SimpleNamespace(tags=[f"{name}:latest"], short_id="sha256:abc")
        state = {"Status": status, "ExitCode": exit_code}
        if health:
            state["Health"] = {"Status": health}
        self.attrs = {"State": state, "RestartCount": 0, "Config": {"Labels": {}}}

    def logs(self, tail=15, stdout=True, stderr=True):
        return self._logs


class FakeClient:
    def __init__(self, registry, calls, **kwargs):
        calls.append(kwargs)
        self.url = kwargs["base_url"]
        self.registry = registry
        self.closed = False
        target = registry.get(self.url)
        if isinstance(target, Exception):
            self._error = target
        else:
            self._error = None
        self.containers = types.SimpleNamespace(
            list=lambda all=True: list(registry[self.url]),
            get=lambda name: next(c for c in registry[self.url] if c.name == name),
        )
        registry.setdefault("_clients", []).append(self)

    def ping(self):
        if self._error:
            raise self._error
        return True

    def close(self):
        self.closed = True


@pytest.fixture
def fake_docker(monkeypatch):
    registry: dict = {}
    calls: list = []
    module = types.ModuleType("docker")
    module.DockerClient = lambda **kw: FakeClient(registry, calls, **kw)  # type: ignore[attr-defined]
    monkeypatch.setitem(sys.modules, "docker", module)
    monkeypatch.delenv("DOCKER_HOST", raising=False)
    return registry, calls


def _by_id(checks):
    return {c.id: c for c in checks}


def test_single_host_mode_is_unchanged(fake_docker):
    registry, calls = fake_docker
    registry["tcp://proxy:2375"] = [FakeContainer("jellyfin", "a" * 64)]
    checks = _by_id(dc.collect({"socket_url": "tcp://proxy:2375"}))
    assert set(checks) == {"docker_inventory_summary", "docker_container_" + "a" * 12}
    c = checks["docker_container_" + "a" * 12]
    assert c.name == "Docker container: jellyfin" and c.group == ""
    assert "docker_host" not in c.evidence
    assert calls == [{"base_url": "tcp://proxy:2375"}]


def test_two_hosts_are_namespaced(fake_docker):
    registry, _ = fake_docker
    registry["tcp://127.0.0.1:23751"] = [FakeContainer("open-webui", "b" * 64)]
    registry["tcp://127.0.0.1:23752"] = [FakeContainer("postfix-mailcow", "c" * 64, health="unhealthy")]
    checks = _by_id(dc.collect({"hosts": [
        {"name": "llm-server", "url": "tcp://127.0.0.1:23751"},
        {"name": "mailcow", "url": "tcp://127.0.0.1:23752"},
    ]}))
    assert {"docker_inventory_summary_llm_server", "docker_inventory_summary_mailcow"} <= set(checks)
    mail = checks["docker_container_" + "c" * 12]
    assert mail.status == "critical"
    assert mail.name == "Docker container: mailcow/postfix-mailcow"
    assert mail.summary.startswith("mailcow/postfix-mailcow")
    assert mail.group == "Containers: mailcow"
    assert mail.evidence["docker_host"] == "mailcow" and mail.evidence["docker_url"] == "tcp://127.0.0.1:23752"
    assert checks["docker_inventory_summary_mailcow"].group == "Containers: mailcow"


def test_unreachable_host_is_critical_and_others_still_scanned(fake_docker):
    registry, _ = fake_docker
    registry["tcp://a:1"] = ConnectionRefusedError("refused")
    registry["tcp://b:1"] = [FakeContainer("plex", "d" * 64)]
    checks = _by_id(dc.collect({"hosts": [{"name": "nas", "url": "tcp://a:1"}, {"name": "media", "url": "tcp://b:1"}]}))
    down = checks["docker_unavailable_nas"]
    assert down.status == "critical" and "nas" in down.summary and down.evidence["docker_host"] == "nas"
    assert "docker_container_" + "d" * 12 in checks


def test_unreachable_can_be_demoted(fake_docker):
    registry, _ = fake_docker
    registry["tcp://bc250:1"] = TimeoutError("asleep")
    checks = _by_id(dc.collect({"hosts": [{"name": "bc250", "url": "tcp://bc250:1", "critical_on_unreachable": False}]}))
    assert checks["docker_unavailable_bc250"].status == "warning"


def test_shared_and_per_host_excludes(fake_docker):
    registry, _ = fake_docker
    registry["tcp://h:1"] = [FakeContainer("homelab-guardian", "e" * 64), FakeContainer("watchtower", "f" * 64),
                             FakeContainer("keep", "1" * 64)]
    checks = _by_id(dc.collect({"exclude_containers": ["homelab-guardian*"],
                                "hosts": [{"name": "h", "url": "tcp://h:1", "exclude_containers": ["watchtower"]}]}))
    assert [c for c in checks if c.startswith("docker_container_")] == ["docker_container_" + "1" * 12]
    assert checks["docker_inventory_summary_h"].evidence["excluded_containers"] == 2


def test_invalid_and_duplicate_entries_warn(fake_docker):
    registry, _ = fake_docker
    registry["tcp://h:1"] = [FakeContainer("x", "2" * 64)]
    checks = _by_id(dc.collect({"hosts": [{"name": "h", "url": "tcp://h:1"}, {"name": "nourl"},
                                          {"name": "H", "url": "tcp://h:2"}]}))
    assert checks["docker_host_config_invalid_2"].status == "warning"
    assert "share the name" in checks["docker_host_config_invalid_3"].summary


def test_ssh_url_uses_system_ssh_and_tcp_does_not(fake_docker):
    registry, calls = fake_docker
    registry["ssh://guardian@mailcow"] = [FakeContainer("x", "3" * 64)]
    registry["tcp://h:1"] = [FakeContainer("y", "4" * 64)]
    dc.collect({"hosts": [{"name": "m", "url": "ssh://guardian@mailcow"}, {"name": "t", "url": "tcp://h:1", "timeout": 5}]})
    assert calls[0] == {"base_url": "ssh://guardian@mailcow", "timeout": 15, "use_ssh_client": True}
    assert calls[1] == {"base_url": "tcp://h:1", "timeout": 5}


def test_docker_host_env_is_ignored_in_hosts_mode(fake_docker, monkeypatch):
    registry, calls = fake_docker
    monkeypatch.setenv("DOCKER_HOST", "tcp://elsewhere:2375")
    registry["tcp://h:1"] = [FakeContainer("x", "5" * 64)]
    dc.collect({"hosts": [{"name": "h", "url": "tcp://h:1"}]})
    assert [c["base_url"] for c in calls] == ["tcp://h:1"]


def test_same_daemon_twice_is_deduplicated(fake_docker):
    registry, _ = fake_docker
    same = [FakeContainer("x", "6" * 64)]
    registry["tcp://h:1"] = same
    registry["tcp://h-alias:1"] = same
    checks = dc.collect({"hosts": [{"name": "a", "url": "tcp://h:1"}, {"name": "b", "url": "tcp://h-alias:1"}]})
    assert [c.id for c in checks].count("docker_container_" + "6" * 12) == 1


def test_clients_are_closed_in_hosts_mode(fake_docker):
    registry, _ = fake_docker
    registry["tcp://h:1"] = [FakeContainer("x", "7" * 64)]
    registry["tcp://down:1"] = OSError("no route")
    dc.collect({"hosts": [{"name": "h", "url": "tcp://h:1"}, {"name": "d", "url": "tcp://down:1"}]})
    assert all(c.closed for c in registry["_clients"])


def test_missing_local_socket_in_hosts_mode(fake_docker):
    checks = _by_id(dc.collect({"hosts": [{"name": "local", "url": "unix:///nonexistent/docker.sock"}]}))
    assert checks["docker_socket_missing_local"].evidence["docker_host"] == "local"


def test_read_logs_through_api(fake_docker):
    registry, _ = fake_docker
    registry["tcp://h:1"] = [FakeContainer("crashy", "8" * 64, logs=b"panic: out of memory\n")]
    assert dc.read_logs({"docker_url": "tcp://h:1", "name": "crashy"}) == "panic: out of memory"
    assert dc.read_logs({"name": "crashy"}) == ""


# --------------------------------------------------------------- repair + diagnostics

def _container_check(url):
    from homelab_guardian.models import HealthCheck

    return HealthCheck("docker_container_" + "9" * 12, "Docker container: m/x", "critical", "x",
                       {"name": "x", "docker_host": "m", "docker_url": url})


def test_restart_refused_for_remote_host():
    from homelab_guardian import repair

    pcfg = {"allowed_containers": ["x"]}
    with pytest.raises(repair.RepairError, match="only acts on the local Docker daemon"):
        repair._docker_plan({}, pcfg, _container_check("tcp://127.0.0.1:23752"))


def test_restart_allowed_for_local_entry_in_hosts_mode():
    from homelab_guardian import repair

    plan = repair._docker_plan({}, {"allowed_containers": ["x"]}, _container_check("unix:///var/run/docker.sock"))
    assert plan["argv"] == ["docker", "restart", "x"]


def test_escalation_diagnostic_uses_api_for_remote(fake_docker):
    from homelab_guardian import repair

    registry, _ = fake_docker
    registry["tcp://h:1"] = [FakeContainer("x", "9" * 64, logs=b"segfault\n")]

    def runner(*a, **k):  # the local `docker logs` CLI must not be used
        raise AssertionError("local docker CLI called")

    assert repair._escalation_diagnostic(_container_check("tcp://h:1"), runner) == "segfault"


def test_doctor_lists_hosts():
    from homelab_guardian import doctor

    check = doctor._check_docker({"collectors": {"docker": {"enabled": True, "hosts": [
        {"name": "llm-server", "url": "tcp://127.0.0.1:23751"},
        {"name": "local", "url": "unix:///nonexistent.sock"}]}}})
    assert check.status == "warning" and check.evidence["hosts"] == ["llm-server", "local"]
