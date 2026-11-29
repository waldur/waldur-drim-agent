import copy
import json
import re

import pytest

from waldur_drim_agent import agent as agent_module
from waldur_drim_agent import gates as gates_module
from waldur_drim_agent import recover
from waldur_drim_agent import sandbox as sandbox_module
from waldur_drim_agent.backup import Precondition
from waldur_drim_agent.config import (
    AgentConfig,
    OpenStackConfig,
    RecoveryConfig,
    RecoveryTargetConfig,
    StoreConfig,
)

from .test_agent import FakeCloud, FakeWaldur
from .test_validate import FakeSandbox, ReadableS3, command, manifest, plan_of

BACKUP_TASK = "0123456789abcdef0123456789abcdef"
TASK = "abcdefabcdefabcdefabcdefabcdefab"
APPROVAL = "3f2a" + "0" * 28
HANDOVER = "9c1d" + "0" * 28
AFTER_RESTORE = "77aa" + "0" * 28


def package_manifest(gate_check="tcp", gate_from="dr-service"):
    found = manifest()
    found["spec"]["relationships"] = [
        {
            "from": "web-1",
            "to": "db-1",
            "type": "depends-on",
            "startupGate": {
                "check": gate_check,
                "from": gate_from,
                "target": "db-1:5432",
                "timeoutSeconds": 600,
            },
        }
    ]
    for component in found["spec"]["components"]:
        component["topology"]["networks"][0]["gateway"] = "10.90.0.1"
    return found


def gate(gate_id, position, kind, **extra):
    return {
        "id": gate_id,
        "position": position,
        "kind": kind,
        "title": f"{kind} {position}",
        **extra,
    }


class RecoverWaldur(FakeWaldur):
    """Waldur serving a recover command whose gates people clear."""

    def __init__(self, operations, command, clear_after=1):
        super().__init__(operations, command)
        self.gate_states = {g["id"]: "pending" for g in self.listed()}
        self.clear_after = clear_after  # reads while waiting before a gate clears
        self.timeout = set()
        self.abort_at_gate = set()
        self.reads_waiting = {}
        self.made_at_event = []
        self.box = None
        self.state = "RUNNING"

    def listed(self):
        """The command's gates: its own operation's, from spec.gates or the earlier form."""
        found = self._command["manifest"]
        try:
            return gates_module.operation_gates(found, self._command["operation"])
        except Precondition:
            return []

    def waiting_at(self):
        last = next((e for e in reversed(self.events) if e["event"] == "state-changed"), None)
        if last and last["state"] == "WAITING_INPUT":
            return last["instructionsRef"].rsplit("/", 1)[1]
        return None

    def command(self, uuid):
        waiting = self.waiting_at()
        if waiting:
            self.reads_waiting[waiting] = self.reads_waiting.get(waiting, 0) + 1
            if waiting in self.abort_at_gate:
                self._command["parameters"]["abortRequested"] = True
            elif waiting in self.timeout:
                self.gate_states[waiting] = "timed-out"
                self.state = "FAILED"
            elif self.reads_waiting[waiting] > self.clear_after:
                self.gate_states[waiting] = "cleared"
        result = super().command(uuid)
        result["state"] = self.state
        result["gates"] = [
            {
                "id": g["id"],
                "position": g["position"],
                "kind": g["kind"],
                "state": self.gate_states[g["id"]],
                "clearedAt": None,
                **({"level": g["level"]} if g["position"] == "before-level" else {}),
            }
            for g in self.listed()
        ]
        return result

    def post_event(self, uuid, payload):
        assert self.state == "RUNNING", f"{payload['event']} posted after the operation ended"
        self.made_at_event.append((payload["event"], len(self.box.made) if self.box else 0))
        return super().post_event(uuid, payload)


class FakeTarget(FakeSandbox):
    def __init__(self, operation):
        super().__init__(operation)
        self.networks = {}
        self.routers = []
        self.interfaces = []
        self.port_groups = {}
        self.group_names = {}
        self.open_targets = {("db-1", 5432)}
        self.probe_error = False
        self.opened = False
        self.scoped_to = "p-dr"
        self.cow_clones = False  # Ceph-backed Glance and Cinder
        self.kept = {}

    def open(self):
        self.opened = True
        self.project_id = self.scoped_to
        return None

    def create_network(self, name, cidr, pools=None, gateway_ip=None):
        network, subnet = super().create_network(name, cidr, pools)
        self.networks[name] = {"cidr": cidr, "gateway": gateway_ip, "pools": pools}
        return network, subnet

    def delete_image(self, image_id):
        if self.cow_clones and image_id in self.made:
            raise sandbox_module.ImageInUse(image_id)
        self.deleted.append(image_id)

    def keep_image(self, image_id, name):
        self.kept[image_id] = name

    def find_network(self, name):
        return f"existing-{name}", f"existing-subnet-{name}", "10.42.0.0/24"

    def create_router(self, name, external_network):
        router = self._id("router")
        self.routers.append((router, external_network))
        return router

    def add_router_interface(self, router_id, subnet_id):
        self.interfaces.append((router_id, subnet_id))

    def set_port_groups(self, port_id, groups):
        self.port_groups[port_id] = groups

    def create_security_group(self, name):
        group = super().create_security_group(name)
        self.group_names[group] = name
        return group

    def create_port(self, name, network_id, subnet_id, address, groups, port_security=True):
        port, ip = super().create_port(name, network_id, subnet_id, address, groups, port_security)
        self.port_groups[port] = groups
        return port, ip

    def server_status(self, server_id):
        if self.probe_error and self.servers[server_id]["user_data"]:
            return "ERROR"
        return "ACTIVE"

    def console(self, server_id):
        server = self.servers[server_id]
        if not server["user_data"]:
            return self.console_text
        plan = plan_of(server["user_data"])
        lines = ["DRIM-PROBE"]
        for row in plan["rows"]:
            if (row["target"], row["port"]) in self.open_targets:
                lines.append("DRIM-CHECK " + json.dumps({"i": row["i"], "rc": 0, "out": "open"}))
        return "\n".join(lines)

    def leftovers(self):
        return {"servers": ["fake-server-9"], "networks": ["fake-network-8"], "projects": []}


@pytest.fixture
def setup():
    config = AgentConfig(
        # The fixtures build minimal manifests, not schema-complete ones; the
        # schema check has tests of its own.
        schema_path=None,
        waldur_api_url="http://waldur/api/",
        waldur_api_token="t",
        openstack=OpenStackConfig(allowed_projects=["p-sys"]),
        stores=[
            StoreConfig(
                uuid="st1",
                bucket="drim-packages",
                endpoint="http://far:3900",
                access_key="k",
                secret_key="s",
            )
        ],
        recovery=RecoveryConfig(
            targets={"dr-site": RecoveryTargetConfig(project_id="p-dr", external_network="public")},
            probe_image="Rocky 9",
            probe_flavor="m1.small",
        ),
    )
    s3 = ReadableS3()

    # A package of a system whose web tier depends on its database.
    backup_command = command("backup", BACKUP_TASK)
    backup_command["manifest"] = package_manifest()
    backup = FakeWaldur([{"uuid": BACKUP_TASK, "state": "PENDING", "last_seq": -1}], backup_command)
    agent_module.Agent(config, backup, FakeCloud, lambda *a: s3).poll()
    stored = backup.events[-2]
    assert stored["event"] == "package-stored"

    boxes = []
    clock = {"now": 0.0}

    def sleep(seconds):
        clock["now"] += seconds

    def make(gates=None, profile="dr-site", configure=None, clear_after=1, state="PENDING"):
        cmd = command(
            "recover",
            TASK,
            {"revision": stored["revision"], "indexChecksum": stored["indexChecksum"]},
        )
        if profile:
            cmd["parameters"]["profile"] = profile
        cmd["manifest"] = copy.deepcopy(package_manifest())
        cmd["manifest"]["spec"]["profiles"] = [
            {"name": "dr-site", "platform": {"vm": {"provider": "openstack"}}}
        ]
        cmd["manifest"]["spec"]["recovery"] = {
            "gates": gates
            if gates is not None
            else [
                gate(
                    APPROVAL,
                    "before-transfer",
                    "approval",
                    approvalsRequired=2,
                    timeoutSeconds=86400,
                ),
                gate(HANDOVER, "before-handover", "manual", timeoutSeconds=3600),
            ]
        }
        waldur = RecoverWaldur(
            [{"uuid": TASK, "state": state, "last_seq": -1, "operation": "recover"}],
            cmd,
            clear_after,
        )

        def factory(operation, target):
            boxes.append(FakeTarget(operation))
            waldur.box = boxes[-1]
            if configure:
                configure(boxes[-1])
            return boxes[-1]

        agent = agent_module.Agent(
            config,
            waldur,
            FakeCloud,
            lambda *a: s3,
            recovery_factory=factory,
            sleep=sleep,
            clock=lambda: clock["now"],
        )
        return agent, waldur

    return make, boxes, config, stored


def refs(event):
    """An event's detail without its incident (which varies)."""
    return {k: v for k, v in event["detail"].items() if k != "incident"}


def names(waldur):
    return [e["event"] for e in waldur.events]


def recovered(box):
    return {s["name"]: sid for sid, s in box.servers.items() if not s["user_data"]}


def test_a_recovery_waits_at_its_gates_and_hands_the_system_over(setup):
    make, boxes, _, stored = setup
    agent, waldur = make()
    agent.poll()
    events = waldur.events
    assert names(waldur)[:2] == ["accepted", "started"]
    assert events[1]["stage"] == "restore"
    assert names(waldur)[-1] == "completed"
    changes = [
        (e["state"], e.get("instructionsRef")) for e in events if e["event"] == "state-changed"
    ]
    assert changes == [
        ("WAITING_INPUT", f"manifest:gates/{APPROVAL}"),
        ("RUNNING", None),
        ("WAITING_INPUT", f"manifest:gates/{HANDOVER}"),
        ("RUNNING", None),
    ]
    # Waited until Waldur showed each gate cleared.
    assert waldur.reads_waiting == {APPROVAL: 2, HANDOVER: 2}
    # Nothing was made in the target before the first gate cleared.
    first_wait = next(i for i, e in enumerate(events) if e["event"] == "state-changed")
    assert waldur.made_at_event[first_wait][1] == 0
    assert waldur.made_at_event[first_wait + 1][1] == 0
    # The hand-over gate came after every server was up.
    box = boxes[0]
    handover_wait = [
        i for i, e in enumerate(events) if e.get("instructionsRef", "").endswith(HANDOVER)
    ][0]
    assert all(
        sid in box.made[: waldur.made_at_event[handover_wait][1]] for sid in recovered(box).values()
    )
    final = events[-2]
    assert final["event"] == "progress"
    assert final["detail"] == {"step": "finalizing", "itemsDone": 2, "itemsTotal": 2}

    # The recovered system stays: servers, volumes, networks, router, groups.
    servers = recovered(box)
    assert list(servers) == ["db-1", "web-1"]  # the database first: web-1 depends on it
    kept = set(servers.values()) | set(box.volume_gib) | {r for r, _ in box.routers}
    kept |= {g for g, n in box.group_names.items() if n in ("db-tier", "web-tier")}
    kept |= {i for i in box.made if box.kinds.get(i) == "network"}
    assert kept and not kept & set(box.deleted)
    assert box.networks["backend"] == {
        "cidr": "10.90.0.0/24",
        "gateway": "10.90.0.1",
        "pools": box.pools,
    }
    assert box.routers[0][1] == "public"
    assert box.interfaces == [(box.routers[0][0], "subnet-x")]
    assert all(v["volumes"] for v in box.servers.values() if not v["user_data"])
    # Captured addresses where free; recovered ports keep only their own groups.
    ips = {p[0]: p[1] for p in box.ports.values()}
    assert ips["db-1-primary"] == "10.90.0.150"
    assert ips["web-1-primary"] == "10.90.0.20"
    control = {g for g, n in box.group_names.items() if "control" in n}
    for port, (name, _, _) in box.ports.items():
        if not name.startswith("drimr-"):
            assert not set(box.port_groups[port]) & control, name
    # What only the run needed is gone: images, the probe, its ports and groups.
    images = [i for i in box.made if box.kinds.get(i) == "image"]
    probe = [sid for sid, s in box.servers.items() if s["user_data"]]
    probe_ports = [p for p, v in box.ports.items() if v[0].startswith("drimr-")]
    assert images and probe and probe_ports
    assert set(images + probe + probe_ports) | control <= set(box.deleted)
    # The startup gate is checked from the probe itself, for the database's port.
    plan = plan_of(box.servers[probe[0]]["user_data"])
    assert [(r["target"], r["port"], r["host"]) for r in plan["rows"]] == [("db-1", 5432, None)]
    assert "h=10.90.0.150; p=5432\n" in plan["rows"][0]["script"]
    # No key goes into a recovered guest when every gate is checked from the probe.
    assert all(s["key_name"] is None for s in box.servers.values() if not s["user_data"])
    assert box.servers[servers["db-1"]]["name"] == "db-1"


def test_events_carry_no_ids_or_addresses(setup):
    make, boxes, _, _ = setup
    agent, waldur = make()
    agent.poll()
    text = json.dumps(waldur.events)
    for resource in boxes[0].made:
        assert resource not in text
    assert not re.search(r"\b\d{1,3}\.\d{1,3}\.\d{1,3}\.\d{1,3}\b", text)
    assert "drimr-" not in text
    assert "vol-db" not in text
    for event in waldur.events:
        assert event["event"] in ("accepted", "started", "progress", "state-changed", "completed")
        if event["event"] == "progress":
            assert event["stage"] in ("restore", "verify", "cleanup")
            assert set(event.get("detail", {})) <= {
                "component",
                "artifact",
                "step",
                "bytesDone",
                "bytesTotal",
                "itemsDone",
                "itemsTotal",
            }
            assert event.get("detail", {}).get("step", "reading") in (
                "preparing",
                "reading",
                "stored",
                "finalizing",
                "booting",
                "waiting",
            )
        if event["event"] == "state-changed":
            assert set(event) - {"protocolVersion", "taskId", "seq", "event", "emittedAt"} <= {
                "state",
                "instructionsRef",
            }


def test_a_gate_that_times_out_stops_the_recovery_and_tears_down(setup):
    make, boxes, _, _ = setup
    agent, waldur = make()
    waldur.timeout.add(HANDOVER)
    agent.poll()
    # Waldur failed the operation: the last event is the wait itself.
    assert waldur.events[-1]["event"] == "state-changed"
    assert waldur.events[-1]["instructionsRef"] == f"manifest:gates/{HANDOVER}"
    box = boxes[0]
    assert recovered(box)
    assert sorted(box.deleted) == sorted(box.made)


def test_an_abort_while_waiting_at_a_gate_tears_down(setup):
    make, boxes, _, _ = setup
    agent, waldur = make(
        gates=[
            gate(
                AFTER_RESTORE,
                "after-restore",
                "secret",
                secrets=["vault-unseal"],
                confirmationsRequired=2,
            )
        ]
    )
    waldur.abort_at_gate.add(AFTER_RESTORE)
    agent.poll()
    assert names(waldur)[-1] == "aborted"
    box = boxes[0]
    assert box.volume_gib  # the volumes were restored before the gate
    assert not recovered(box)  # nothing booted
    assert sorted(box.deleted) == sorted(box.made)


def test_keep_on_failure_leaves_what_was_made(setup):
    make, boxes, config, _ = setup
    config.recovery.targets["dr-site"].keep_on_failure = True
    try:
        agent, waldur = make(gates=[gate(AFTER_RESTORE, "after-restore", "manual")])
        waldur.abort_at_gate.add(AFTER_RESTORE)
        agent.poll()
    finally:
        config.recovery.targets["dr-site"].keep_on_failure = False
    assert names(waldur)[-1] == "aborted"
    assert boxes[0].made and boxes[0].deleted == []


def test_a_startup_gate_holds_the_dependent_until_its_target_answers(setup):
    make, boxes, _, _ = setup
    state = {"polls": 0}

    def configure(box):
        box.open_targets = set()
        original = box.console

        def console(server_id):
            if box.servers[server_id]["user_data"]:
                state["polls"] += 1
                if state["polls"] > 3:  # the database starts listening
                    box.open_targets = {("db-1", 5432)}
            return original(server_id)

        box.console = console

    agent, waldur = make(gates=[], configure=configure)
    agent.poll()
    assert names(waldur)[-1] == "completed"
    assert state["polls"] > 3
    assert list(recovered(boxes[0])) == ["db-1", "web-1"]
    waits = [
        e
        for e in waldur.events
        if e["event"] == "progress"
        and e["stage"] == "verify"
        and e.get("detail", {}).get("component") == "web-1"
    ]
    assert waits


def test_a_startup_gate_that_never_passes_fails_the_recovery(setup):
    make, boxes, _, _ = setup

    def configure(box):
        box.open_targets = set()

    agent, waldur = make(gates=[], configure=configure)
    agent.poll()
    failed = waldur.events[-1]
    assert failed["event"] == "failed"
    assert failed["reasonCode"] == "precondition-failed"
    assert refs(failed) == {"cause": "startup-gate-failed", "component": "web-1", "gate": "db-1"}
    box = boxes[0]
    assert list(recovered(box)) == ["db-1"]  # web-1 was never created
    assert sorted(box.deleted) == sorted(box.made)


def test_a_probe_that_fails_fails_the_gate(setup):
    make, boxes, _, _ = setup

    def configure(box):
        box.probe_error = True

    agent, waldur = make(gates=[], configure=configure)
    agent.poll()
    assert waldur.events[-1]["reasonCode"] == "internal-error"
    assert refs(waldur.events[-1]) == {
        "cause": "guest-unreachable",
        "component": "web-1",
        "gate": "db-1",
    }
    assert sorted(boxes[0].deleted) == sorted(boxes[0].made)


def test_a_missing_target_is_a_failed_precondition(setup):
    make, boxes, _, _ = setup
    agent, waldur = make(profile="elsewhere")
    agent.poll()
    assert waldur.events[-1]["reasonCode"] == "precondition-failed"
    assert boxes == []
    agent, waldur = make(profile=None)
    agent.poll()
    assert waldur.events[-1]["reasonCode"] == "precondition-failed"


def test_without_recovery_configured_a_recovery_is_refused(setup):
    make, boxes, config, _ = setup
    saved, config.recovery = config.recovery, None
    try:
        agent, waldur = make()
        agent.poll()
    finally:
        config.recovery = saved
    assert waldur.events[-1]["reasonCode"] == "precondition-failed"
    assert boxes == []


def test_a_wrong_index_checksum_makes_nothing(setup):
    make, boxes, _, _ = setup
    agent, waldur = make()
    waldur._command["parameters"]["indexChecksum"] = "0" * 64
    agent.poll()
    assert waldur.events[-1]["reasonCode"] == "validation-failed"
    assert refs(waldur.events[-1])["artifact"] == "index.json"
    assert "state-changed" not in names(waldur)
    assert boxes[0].made == []


def test_an_unsupported_startup_gate_is_refused_before_anything_is_made(setup):
    make, boxes, _, _ = setup
    found = package_manifest(gate_check="script")
    with pytest.raises(Precondition):
        recover.startup_gates(found, [c for c in found["spec"]["components"]])
    assert (
        recover.startup_gates(package_manifest(gate_check="none"), found["spec"]["components"])
        == []
    )


def test_boot_batches_follow_the_graph_and_refuse_a_cycle():
    found = package_manifest()
    vms = found["spec"]["components"]
    assert recover.boot_batches(found, vms) == [["db-1"], ["web-1"]]
    found["spec"]["relationships"].append({"from": "db-1", "to": "web-1", "type": "depends-on"})
    with pytest.raises(Precondition):
        recover.boot_batches(found, vms)


def test_malformed_gates_are_refused():
    with pytest.raises(Precondition):
        recover.recovery_gates(
            {"spec": {"recovery": {"gates": [{"id": "x", "position": "later"}]}}}
        )


def test_an_interrupted_recovery_is_torn_down_and_failed(setup):
    make, boxes, _, _ = setup
    agent, waldur = make(state="WAITING_INPUT")
    agent.poll()
    assert names(waldur) == ["aborted"]
    assert waldur.events[0]["detail"]["cause"] == "interrupted"
    assert sorted(boxes[0].deleted) == ["fake-network-8", "fake-server-9"]


def test_a_startup_gate_from_an_earlier_component_runs_there_with_the_runs_key(setup, monkeypatch):
    make, boxes, _, _ = setup
    original = recover.startup_gates
    monkeypatch.setattr(
        recover,
        "startup_gates",
        lambda found, vms: [{**r, "from": "db-1"} for r in original(found, vms)],
    )
    agent, waldur = make(gates=[])
    agent.poll()
    assert names(waldur)[-1] == "completed"
    box = boxes[0]
    probe = [s for s in box.servers.values() if s["user_data"]][0]
    row = plan_of(probe["user_data"])["rows"][0]
    assert row["host"] == "10.90.0.150"  # db-1, booted before web-1
    servers = {s["name"]: s for s in box.servers.values() if not s["user_data"]}
    assert servers["db-1"]["key_name"] and servers["web-1"]["key_name"] is None
    assert servers["db-1"]["key_name"] in box.deleted  # the key goes at hand-over


def test_the_profile_subnet_renumbers_and_maps_the_rules(setup):
    make, boxes, _, _ = setup
    agent, waldur = make(gates=[])
    waldur._command["manifest"]["spec"]["profiles"][0]["networks"] = {
        "backend": {"subnet": "10.42.0.0/24"}
    }
    agent.poll()
    assert names(waldur)[-1] == "completed"
    box = boxes[0]
    assert box.networks["backend"]["cidr"] == "10.42.0.0/24"
    assert box.networks["backend"]["gateway"] == "10.42.0.1"
    # The captured addresses do not fit: DHCP, not a request for them.
    assert not {p[1] for p in box.ports.values()} & {"10.90.0.150", "10.90.0.20"}
    remotes = [r.get("remote_ip_prefix") for _, r in box.rules if r.get("port_range_min") == 80]
    assert remotes == ["10.42.0.0/24"]


def test_a_target_network_is_used_instead_of_recreated(setup, monkeypatch):
    make, boxes, config, _ = setup
    monkeypatch.setitem(config.recovery.targets["dr-site"].networks, "backend", "dr-backend")
    agent, waldur = make(gates=[])
    agent.poll()
    assert names(waldur)[-1] == "completed"
    box = boxes[0]
    assert box.networks == {}
    assert box.routers == []  # nothing of ours to route
    assert {p[0]: p for p in box.ports.values()}["db-1-primary"][1] != "10.90.0.150"


def test_a_startup_gate_on_a_component_that_boots_later_is_refused(setup, monkeypatch):
    make, boxes, _, _ = setup
    original = recover.startup_gates
    monkeypatch.setattr(
        recover,
        "startup_gates",
        lambda found, vms: [{**r, "target": "web-1"} for r in original(found, vms)],
    )
    agent, waldur = make()
    agent.poll()
    assert waldur.events[-1]["reasonCode"] == "precondition-failed"
    assert "state-changed" not in names(waldur)
    assert boxes[0].made == []


def test_a_target_connection_scoped_elsewhere_writes_nothing(setup):
    make, boxes, _, _ = setup

    def configure(box):
        box.scoped_to = "p-someone-else"

    agent, waldur = make(gates=[], configure=configure)
    agent.poll()
    assert waldur.events[-1]["reasonCode"] == "precondition-failed"
    assert boxes[0].made == []


def test_a_hostile_revision_or_index_path_is_refused_before_anything_is_made(setup):
    make, boxes, _, stored = setup
    agent, waldur = make(gates=[])
    waldur._command["parameters"]["revision"] = "../../other/2026-01-01T00-00-00Z"
    agent.poll()
    assert waldur.events[-1]["reasonCode"] == "precondition-failed"
    assert boxes[-1].made == []
    s3 = agent.s3_factory()
    key = f"sys/{stored['revision']}/index.json"
    original = s3.objects[key]
    index = json.loads(original)
    index["artifacts"]["../escape"] = {"sizeBytes": 1, "sha256": "0" * 64, "compression": "none"}
    s3.objects[key] = json.dumps(index).encode()
    try:
        agent, waldur = make(gates=[])
        waldur._command["parameters"].pop("indexChecksum")
        agent.poll()
    finally:
        s3.objects[key] = original
    assert waldur.events[-1]["reasonCode"] == "validation-failed"
    assert refs(waldur.events[-1])["artifact"] == "index.json"
    assert boxes[-1].made == []


def test_no_key_goes_into_a_recovery_with_an_unfiltered_port(setup, monkeypatch):
    import time

    make, boxes, config, _ = setup
    agent, _ = make(gates=[])
    s3 = agent.s3_factory()
    backup_command = command("backup", BACKUP_TASK)
    backup_command["manifest"] = package_manifest()
    backup_command["manifest"]["spec"]["components"][0]["topology"]["interfaces"][0][
        "portSecurity"
    ] = False
    time.sleep(1.1)  # a newer revision
    backup = FakeWaldur([{"uuid": BACKUP_TASK, "state": "PENDING", "last_seq": -1}], backup_command)
    agent_module.Agent(config, backup, FakeCloud, lambda *a: s3).poll()
    revision = backup.events[-2]["revision"]
    original = recover.startup_gates
    monkeypatch.setattr(
        recover,
        "startup_gates",
        lambda found, vms: [{**r, "from": "db-1"} for r in original(found, vms)],
    )
    agent, waldur = make(gates=[])
    waldur._command["parameters"] = {"revision": revision, "profile": "dr-site"}
    agent.poll()
    assert names(waldur)[-1] == "completed"
    box = boxes[-1]
    assert all(s["key_name"] is None for s in box.servers.values())
    probe = [s for s in box.servers.values() if s["user_data"]][0]
    assert [r["host"] for r in plan_of(probe["user_data"])["rows"]] == [None]


def test_waldur_down_while_waiting_at_a_gate_does_not_fail_the_recovery(setup):
    from waldur_drim_agent.api import Unavailable

    make, boxes, _, _ = setup
    agent, waldur = make(clear_after=1)
    original = waldur.command
    state = {"failed": 0}

    def flaky(uuid):
        if waldur.waiting_at() and state["failed"] < 3:  # a deploy while people approve
            state["failed"] += 1
            raise Unavailable("500")
        return original(uuid)

    waldur.command = flaky
    agent.poll()
    assert state["failed"] == 3
    assert names(waldur)[-1] == "completed"
    assert recovered(boxes[0])


def test_a_copy_of_another_revision_is_refused(setup):
    make, boxes, _, stored = setup
    agent, waldur = make(gates=[])
    s3 = agent.s3_factory()
    old = f"sys/{stored['revision']}/"
    for key in [k for k in s3.objects if k.startswith(old)]:
        s3.objects["sys/2027-01-01T00-00-00Z/" + key[len(old) :]] = s3.objects[key]
    waldur._command["parameters"]["revision"] = "2027-01-01T00-00-00Z"  # same indexChecksum
    agent.poll()
    assert waldur.events[-1]["reasonCode"] == "validation-failed"
    assert refs(waldur.events[-1])["artifact"] == "index.json"
    assert boxes[-1].made == []


def test_verify_first_checks_every_disk_before_anything_is_made(setup):
    make, boxes, config, stored = setup
    agent, waldur = make()
    s3 = agent.s3_factory()
    key = f"sys/{stored['revision']}/snapshots/vm/db-1/disk-1"
    original = s3.objects[key]
    s3.objects[key] = original[:-9] + b"corrupted"
    try:
        config.recovery.verify_first = True
        agent.poll()
    finally:
        config.recovery.verify_first = False
    assert waldur.events[-1]["reasonCode"] == "validation-failed"
    assert refs(waldur.events[-1]) == {
        "cause": "artifact-mismatch",
        "artifact": "snapshots/vm/db-1/disk-1",
    }
    assert "state-changed" not in names(waldur)  # nobody was asked to clear a gate
    assert boxes[-1].made == []
    # Without it, the restore catches the disk and tears down.
    agent, waldur = make(gates=[])
    agent.poll()
    s3.objects[key] = original
    assert waldur.events[-1]["reasonCode"] == "validation-failed"
    assert boxes[-1].made and sorted(boxes[-1].deleted) == sorted(boxes[-1].made)


def test_images_that_volumes_clone_from_are_kept_as_named_bases(setup, caplog):
    import logging

    make, boxes, _, _ = setup

    def configure(box):
        box.cow_clones = True

    agent, waldur = make(gates=[], configure=configure)
    with caplog.at_level(logging.INFO):
        agent.poll()
    assert names(waldur)[-1] == "completed"
    box = boxes[0]
    images = [i for i in box.made if box.kinds.get(i) == "image"]
    assert sorted(box.kept.values()) == [
        "db-1-disk-0-base",
        "db-1-disk-1-base",
        "web-1-disk-0-base",
    ]
    assert set(box.kept) == set(images) and not set(images) & set(box.deleted)
    assert not [
        r for r in caplog.records if r.levelno >= logging.WARNING and "image" in r.getMessage()
    ]
    assert "drimr-" not in json.dumps(waldur.events)
    done = [r.getMessage() for r in caplog.records if "completed: recovered" in r.getMessage()][0]
    assert "web-1-disk-0-base" in done


def test_a_missing_target_names_the_profile(setup):
    make, boxes, _, _ = setup
    agent, waldur = make(profile="lab-dr-tenant")
    agent.poll()
    event = waldur.events[-1]
    assert event["reasonCode"] == "precondition-failed"
    assert refs(event) == {"cause": "target-not-configured", "profile": "lab-dr-tenant"}


def test_a_gate_waldur_never_settles_times_out_by_the_agents_backstop(setup):
    make, boxes, _, _ = setup
    agent, waldur = make(
        gates=[gate(APPROVAL, "before-transfer", "approval", timeoutSeconds=60)], clear_after=10**9
    )
    agent.poll()
    event = waldur.events[-1]
    assert event["reasonCode"] == "input-timeout"
    assert refs(event) == {"cause": "gate-timed-out", "gate": APPROVAL}
    assert boxes[0].made == []


def test_a_server_that_never_becomes_active_is_a_boot_timeout(setup, monkeypatch):
    from waldur_drim_agent import validate as validate_module

    make, boxes, config, _ = setup
    monkeypatch.setattr(validate_module.time, "monotonic", iter(range(0, 10**9, 400)).__next__)

    def configure(box):
        box.server_status = lambda server_id: "BUILD"

    agent, waldur = make(gates=[], configure=configure)
    agent.poll()
    event = waldur.events[-1]
    assert event["reasonCode"] == "internal-error"
    assert refs(event) == {"cause": "boot-timeout", "component": "db-1", "resource": "compute"}
    assert sorted(boxes[0].deleted) == sorted(boxes[0].made)


def lab_shape(jump=False, roles=True):
    """The lab's three-tier system: db, app, web and a bastion over all three."""
    from .test_validate import vm

    components = [
        vm("db", 10, ["vol-db"], "10.90.0.10", "db-tier"),
        vm("app", 20, ["vol-app"], "10.90.0.20", "web-tier"),
        vm("web", 30, ["vol-web"], "10.90.0.30", "web-tier"),
        vm("bastion", 40, ["vol-bastion"], "10.90.0.40", "web-tier"),
    ]
    role = {"db": "database", "app": "application", "web": "web", "bastion": "access"}
    relationships = [
        {
            "from": "app",
            "to": "db",
            "type": "depends-on",
            "startupGate": {
                "check": "tcp",
                "from": "dr-service",
                "target": "db:5432",
                "timeoutSeconds": 600,
            },
        },
        {"from": "web", "to": "app", "type": "depends-on"},
        {"from": "bastion", "to": "app", "type": "depends-on"},
        {"from": "bastion", "to": "web", "type": "depends-on"},
        {"from": "bastion", "to": "db", "type": "depends-on"},
    ]
    if jump:
        components.append(vm("jump", 50, ["vol-jump"], "10.90.0.50", "web-tier"))
        role["jump"] = "access"
        relationships.append({"from": "jump", "to": "db", "type": "depends-on"})
    for component in components:
        if roles:
            component["role"] = role[component["name"]]
        component["topology"]["networks"][0]["gateway"] = "10.90.0.1"
    found = manifest()
    found["spec"]["components"] = components
    found["spec"]["relationships"] = relationships
    found["metadata"]["id"] = "sys"
    return found


def back_up(config, s3, found):
    import time

    time.sleep(1.1)  # a newer revision than the fixture's
    cmd = command("backup", BACKUP_TASK)
    cmd["manifest"] = found
    backup = FakeWaldur([{"uuid": BACKUP_TASK, "state": "PENDING", "last_seq": -1}], cmd)
    agent_module.Agent(config, backup, FakeCloud, lambda *a: s3).poll()
    assert backup.events[-1]["event"] == "completed", backup.events[-1]
    return backup.events[-2]["revision"]


def timeline_of(make, revision, gates):
    timeline = []

    def configure(box):
        box.open_targets = {("db", 5432)}
        create = box.create_server

        def create_server(name, *args, **kwargs):
            if not kwargs.get("user_data"):
                timeline.append(name)
            return create(name, *args, **kwargs)

        box.create_server = create_server

    agent, waldur = make(gates=gates, configure=configure)
    waldur._command["parameters"] = {"revision": revision, "profile": "dr-site"}
    post = waldur.post_event

    def post_event(uuid, payload):
        if payload["event"] == "state-changed":
            timeline.append(payload["state"])
        return post(uuid, payload)

    waldur.post_event = post_event
    return agent, waldur, timeline


def test_before_applications_falls_after_the_database_and_before_the_application_tier(
    setup, caplog
):
    make, boxes, config, _ = setup
    agent, _ = make(gates=[])
    revision = back_up(config, agent.s3_factory(), lab_shape())
    gates = [gate(AFTER_RESTORE, "before-applications", "manual", timeoutSeconds=600)]
    agent, waldur, timeline = timeline_of(make, revision, gates)
    agent.poll()
    assert names(waldur)[-1] == "completed"
    assert timeline == ["db", "WAITING_INPUT", "RUNNING", "app", "web", "bastion"]
    steps = {
        e["detail"].get("step") for e in waldur.events if e["event"] == "progress" and "detail" in e
    }
    assert "booting" in steps
    assert "manifest has no component roles" not in caplog.text


def test_an_access_component_needing_only_the_database_boots_before_the_gate(setup):
    make, boxes, config, _ = setup
    agent, _ = make(gates=[])
    revision = back_up(config, agent.s3_factory(), lab_shape(jump=True))
    gates = [gate(AFTER_RESTORE, "before-applications", "approval", approvalsRequired=1)]
    agent, waldur, timeline = timeline_of(make, revision, gates)
    agent.poll()
    assert names(waldur)[-1] == "completed"
    assert timeline == ["db", "jump", "WAITING_INPUT", "RUNNING", "app", "web", "bastion"]


def test_without_roles_the_gate_opens_after_everything_booted_and_says_so(setup, caplog):
    import logging

    make, boxes, config, _ = setup
    agent, _ = make(gates=[])
    revision = back_up(config, agent.s3_factory(), lab_shape(roles=False))
    gates = [gate(AFTER_RESTORE, "before-applications", "manual")]
    agent, waldur, timeline = timeline_of(make, revision, gates)
    with caplog.at_level(logging.INFO):
        agent.poll()
    assert names(waldur)[-1] == "completed"
    assert timeline == ["db", "app", "web", "bastion", "WAITING_INPUT", "RUNNING"]
    message = "manifest has no component roles; before-applications gates opened after every component booted"
    assert message in caplog.text
    done = [r.getMessage() for r in caplog.records if "completed: recovered" in r.getMessage()][0]
    assert message in done


def test_boot_phases_split_by_role_and_dependency_closure():
    found = lab_shape(jump=True)
    vms = found["spec"]["components"]
    batches, split = recover.boot_phases(found, vms, recover.boot_batches(found, vms))
    assert batches[:split] == [["db"], ["jump"]]
    assert batches[split:] == [["app"], ["web"], ["bastion"]]
    plain = lab_shape(roles=False)
    assert recover.boot_phases(plain, plain["spec"]["components"], [["db"]]) == ([["db"]], None)
