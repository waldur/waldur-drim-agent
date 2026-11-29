"""Operation gates (§9.6): parsing, where the boot stops, gates in validations, refusals."""

import logging

import pytest

from waldur_drim_agent import agent as agent_module
from waldur_drim_agent import gates as gates_module
from waldur_drim_agent.backup import Precondition
from waldur_drim_agent.config import (
    AgentConfig,
    OpenStackConfig,
    StoreConfig,
    ValidationConfig,
)

from .test_agent import FakeCloud, FakeWaldur
from .test_recover import (
    RecoverWaldur,
    back_up,
    gate,
    lab_shape,
    names,
    refs,
    setup,  # noqa: F401 — the recover fixture
    timeline_of,
)
from .test_validate import VALIDATE_TASK, FakeSandbox, ReadableS3, command, key_path  # noqa: F401

LEVEL = "1e7e" + "0" * 28
APPS = "a995" + "0" * 28
TEARDOWN = "7ea2" + "0" * 28
TRANSFER = "75f0" + "0" * 28
CHECKS = "c4ec" + "0" * 28


def new_gate(gate_id, operation, position, **extra):
    return {**gate(gate_id, position, "manual", **extra), "operation": operation}


# --- parsing ------------------------------------------------------------------


def test_spec_gates_are_read_per_operation():
    found = {
        "spec": {
            "gates": [
                new_gate("a", "recover", "before-transfer"),
                new_gate("b", "validate", "before-teardown"),
                new_gate("c", "recover", "before-level", level=2),
                new_gate("d", "failback", "before-switchover"),
            ]
        }
    }
    assert [g["id"] for g in gates_module.operation_gates(found, "recover")] == ["a", "c"]
    assert [g["id"] for g in gates_module.operation_gates(found, "validate")] == ["b"]


def test_the_earlier_recovery_gates_are_recover_gates():
    found = {"spec": {"recovery": {"gates": [gate("a", "after-restore", "manual")]}}}
    assert [(g["id"], g["operation"]) for g in gates_module.operation_gates(found, "recover")] == [
        ("a", "recover")
    ]
    assert gates_module.operation_gates(found, "validate") == []
    # spec.gates, when present, is what counts.
    found["spec"]["gates"] = [new_gate("b", "recover", "before-checks")]
    assert [g["id"] for g in gates_module.operation_gates(found, "recover")] == ["b"]


@pytest.mark.parametrize(
    ("row", "cause"),
    [
        (new_gate("a", "recover", "before-teardown"), "unsupported-operation"),
        (new_gate("a", "validate", "before-handover"), "unsupported-operation"),
        (new_gate("a", "recover", "before-freeze"), "unsupported-operation"),
        (new_gate("a", "recover", "before-level"), "schema-invalid"),
        (new_gate("a", "recover", "before-level", level=1), "schema-invalid"),
        (new_gate("a", "recover", "before-level", level=True), "schema-invalid"),
        ({"operation": "recover", "position": "before-transfer"}, "schema-invalid"),
    ],
)
def test_a_gate_this_operation_cannot_stop_at_is_refused(row, cause):
    operation = row["operation"]
    with pytest.raises(Precondition) as caught:
        gates_module.operation_gates({"spec": {"gates": [row]}}, operation)
    assert caught.value.cause == cause


def test_gates_of_other_operations_are_not_checked_by_this_one():
    found = {
        "spec": {
            "gates": [new_gate("a", "failback", "before-decommission"), {"operation": "validate"}]
        }
    }
    assert gates_module.operation_gates(found, "recover") == []


# --- the boot plan --------------------------------------------------------------


def plan(found, *rows):
    return gates_module.plan_boot(found, found["spec"]["components"], list(rows))


def test_before_level_cuts_the_boot_and_comes_before_before_applications():
    found = lab_shape()  # db 1, app 2, web 3, bastion 4
    level = new_gate(LEVEL, "recover", "before-level", level=2)
    apps = new_gate(APPS, "recover", "before-applications")
    # Listed first, the before-applications gate still waits after the before-level one.
    found_plan = plan(found, apps, level)
    assert found_plan.batches == [["db"], ["app"], ["web"], ["bastion"]]
    assert found_plan.stops == {1: [level, apps]}
    assert found_plan.after == []


def test_before_level_moves_lower_levels_ahead_of_the_application_phase():
    found = lab_shape(jump=True)  # jump: access, level 2, needs only the database
    level = new_gate(LEVEL, "recover", "before-level", level=3)
    found_plan = plan(found, level)
    # Without the gate: db, jump | app, web, bastion; levels 1-2 still all boot first.
    assert found_plan.batches == [["db"], ["jump"], ["app"], ["web"], ["bastion"]]
    assert found_plan.stops == {3: [level]}


def test_a_level_the_manifest_lacks_stops_after_the_last_level():
    found = lab_shape(roles=False)
    level = new_gate(LEVEL, "recover", "before-level", level=9)
    apps = new_gate(APPS, "recover", "before-applications")
    found_plan = plan(found, apps, level)
    assert found_plan.stops == {}
    assert found_plan.after == [level, apps]
    assert (
        "before boot level 9, which the manifest does not have (its last is 4)"
        in found_plan.warnings[0]
    )


def test_before_level_and_before_applications_that_cannot_both_hold_are_refused():
    from .test_validate import vm

    found = lab_shape(jump=True)
    cache = vm("cache", 5, ["vol-cache"], "10.90.0.60", "web-tier")
    cache["role"] = "application"  # level 1, an application
    found["spec"]["components"].append(cache)
    # Before level 2, cache (level 1) boots; the jump host (level 2, needed by
    # no application) would come after it, past the before-applications stop.
    with pytest.raises(Precondition) as caught:
        plan(
            found,
            new_gate(LEVEL, "recover", "before-level", level=2),
            new_gate(APPS, "recover", "before-applications"),
        )
    assert caught.value.cause == "unsupported-operation"
    assert caught.value.references == {"gate": APPS}


# --- recoveries ---------------------------------------------------------------


def recover_with(make, config, found, rows, configure_timeline=True):
    agent, _ = make(gates=[])
    revision = back_up(config, agent.s3_factory(), found)
    agent, waldur, timeline = timeline_of(make, revision, [])
    waldur._command["manifest"]["spec"].pop("recovery")
    waldur._command["manifest"]["spec"]["gates"] = rows
    waldur.gate_states = {g["id"]: "pending" for g in waldur.listed()}
    return agent, waldur, timeline


def test_a_recovery_stops_before_a_boot_level_with_only_the_lower_levels_made(setup):  # noqa: F811
    make, boxes, config, _ = setup
    rows = [
        new_gate(LEVEL, "recover", "before-level", level=3),
        new_gate(TEARDOWN, "validate", "before-teardown"),  # another operation's: ignored
    ]
    agent, waldur, timeline = recover_with(make, config, lab_shape(), rows)
    made_at_gate = {}
    read = waldur.command

    def command(uuid):
        if waldur.waiting_at() == LEVEL and not made_at_gate:
            made_at_gate["servers"] = sorted(
                s["name"] for s in boxes[-1].servers.values() if not s["user_data"]
            )
        return read(uuid)

    waldur.command = command
    agent.poll()
    assert names(waldur)[-1] == "completed"
    assert timeline == ["db", "app", "WAITING_INPUT", "RUNNING", "web", "bastion"]
    assert made_at_gate == {"servers": ["app", "db"]}
    refs_ = [e["instructionsRef"] for e in waldur.events if e.get("state") == "WAITING_INPUT"]
    assert refs_ == [f"manifest:gates/{LEVEL}"]


def test_a_recovery_with_a_missing_level_stops_after_the_last_and_says_so(setup, caplog):  # noqa: F811
    make, boxes, config, _ = setup
    rows = [
        new_gate(CHECKS, "recover", "before-checks"),
        new_gate(LEVEL, "recover", "before-level", level=7),
    ]
    agent, waldur, timeline = recover_with(make, config, lab_shape(), rows)
    with caplog.at_level(logging.INFO):
        agent.poll()
    assert names(waldur)[-1] == "completed"
    assert timeline == ["db", "app", "web", "bastion"] + ["WAITING_INPUT", "RUNNING"] * 2
    refs_ = [e["instructionsRef"] for e in waldur.events if e.get("state") == "WAITING_INPUT"]
    assert refs_ == [f"manifest:gates/{LEVEL}", f"manifest:gates/{CHECKS}"]
    assert "stops before boot level 7, which the manifest does not have" in caplog.text


def test_a_recovery_with_a_gate_it_cannot_stop_at_is_refused_before_anything(setup):  # noqa: F811
    make, boxes, config, _ = setup
    agent, waldur, _ = recover_with(
        make, config, lab_shape(), [new_gate(TEARDOWN, "recover", "before-teardown")]
    )
    agent.poll()
    event = waldur.events[-1]
    assert (event["event"], event["reasonCode"]) == ("failed", "precondition-failed")
    assert refs(event) == {"cause": "unsupported-operation", "gate": TEARDOWN}
    assert all(not box.made for box in boxes)


def test_a_failback_is_refused_as_unsupported(setup):  # noqa: F811
    make, boxes, config, stored = setup
    cmd = command("failback", "f" * 32, {"profile": "dr-site", "recoveryRef": "r" * 32})
    waldur = FakeWaldur(
        [{"uuid": "f" * 32, "state": "PENDING", "last_seq": -1, "operation": "failback"}], cmd
    )
    agent_module.Agent(config, waldur, FakeCloud, lambda *a: ReadableS3()).poll()
    event = waldur.events[-1]
    assert (event["event"], event["reasonCode"]) == ("failed", "precondition-failed")
    assert refs(event) == {"cause": "unsupported-operation"}


# --- validations --------------------------------------------------------------


@pytest.fixture
def validating(key_path):  # noqa: F811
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
        validation=ValidationConfig(probe_image="Rocky 9", probe_flavor="m1.small"),
        signing_key_path=key_path,
    )
    s3 = ReadableS3()
    backup = FakeWaldur(
        [{"uuid": VALIDATE_TASK, "state": "PENDING", "last_seq": -1}],
        command("backup", VALIDATE_TASK),
    )
    agent_module.Agent(config, backup, FakeCloud, lambda *a: s3).poll()
    assert backup.events[-2]["event"] == "package-stored"
    boxes = []
    clock = {"now": 0.0}

    def make(rows, clear_after=1):
        cmd = command("validate", VALIDATE_TASK)
        cmd["manifest"]["spec"]["gates"] = rows
        waldur = RecoverWaldur(
            [{"uuid": VALIDATE_TASK, "state": "PENDING", "last_seq": -1}], cmd, clear_after
        )

        def factory(operation):
            boxes.append(FakeSandbox(operation))
            waldur.box = boxes[-1]
            return boxes[-1]

        def sleep(seconds):
            clock["now"] += seconds

        agent = agent_module.Agent(
            config,
            waldur,
            FakeCloud,
            lambda *a: s3,
            factory,
            sleep=sleep,
            clock=lambda: clock["now"],
        )
        return agent, waldur

    return make, boxes


def snapshot_while_waiting(waldur, boxes):
    """What the sandbox held at each gate, by gate id."""
    seen = {}
    read = waldur.command

    def command(uuid):
        waiting = waldur.waiting_at()
        if waiting and waiting not in seen:
            box = boxes[-1]
            seen[waiting] = {
                "made": list(box.made),
                "deleted": list(box.deleted),
                "servers": sorted(s["name"] for s in box.servers.values() if not s["user_data"]),
                "probes": len([s for s in box.servers.values() if s["user_data"]]),
            }
        return read(uuid)

    waldur.command = command
    return seen


def test_a_validation_waits_at_its_gates_and_keeps_the_clone_until_cleared(validating):
    make, boxes = validating
    rows = [
        new_gate(TEARDOWN, "validate", "before-teardown", timeoutSeconds=3600),
        new_gate(TRANSFER, "validate", "before-transfer"),
        new_gate(CHECKS, "validate", "before-checks"),
        new_gate(LEVEL, "recover", "before-handover"),  # a recover gate: not this operation's
    ]
    agent, waldur = make(rows)
    seen = snapshot_while_waiting(waldur, boxes)
    agent.poll()
    assert names(waldur)[-2:] == ["validation-summary", "completed"]
    summary = waldur.events[-2]
    assert summary["verdict"] == "passed" and summary["tornDown"] is True
    order = [
        e["instructionsRef"].rsplit("/", 1)[1]
        for e in waldur.events
        if e.get("state") == "WAITING_INPUT"
    ]
    assert order == [TRANSFER, CHECKS, TEARDOWN]
    # Nothing made before the transfer gate cleared.
    assert seen[TRANSFER]["made"] == []
    # Everything booted, no checks run yet.
    assert len(seen[CHECKS]["servers"]) == 2
    assert seen[CHECKS]["probes"] == 0
    # The clone, probe included, stands until the teardown gate clears.
    assert seen[TEARDOWN]["deleted"] == [] and seen[TEARDOWN]["probes"] == 1
    box = boxes[-1]
    assert sorted(box.deleted) == sorted(box.made)


def test_a_validation_gate_that_times_out_tears_the_clone_down(validating):
    make, boxes = validating
    agent, waldur = make([new_gate(TEARDOWN, "validate", "before-teardown", timeoutSeconds=60)])
    waldur.timeout.add(TEARDOWN)
    agent.poll()
    # Waldur failed the operation; the run says nothing more.
    assert names(waldur)[-1] == "state-changed"
    assert "validation-summary" not in names(waldur)
    box = boxes[-1]
    assert box.made
    assert sorted(box.deleted) == sorted(box.made)


def test_an_abort_at_a_validation_gate_tears_the_clone_down(validating):
    make, boxes = validating
    agent, waldur = make([new_gate(LEVEL, "validate", "after-restore")])
    waldur.abort_at_gate.add(LEVEL)
    agent.poll()
    assert names(waldur)[-1] == "aborted"
    box = boxes[-1]
    assert box.made  # the volumes were restored before the gate
    assert sorted(box.deleted) == sorted(box.made)


def test_a_validation_with_a_gate_it_cannot_stop_at_is_refused_before_anything(validating):
    make, boxes = validating
    agent, waldur = make([new_gate(TEARDOWN, "validate", "before-handover")])
    agent.poll()
    event = waldur.events[-1]
    assert (event["event"], event["reasonCode"]) == ("failed", "precondition-failed")
    assert refs(event) == {"cause": "unsupported-operation", "gate": TEARDOWN}
    assert all(not box.made for box in boxes)


def test_a_validation_stops_at_before_level_and_before_applications_while_booting(validating):
    make, boxes = validating
    # The package has no depends-on edges (one level) and no roles: both
    # gates stop after the last server booted, before-level first, then the
    # before-checks gate.
    rows = [
        new_gate(CHECKS, "validate", "before-checks"),
        new_gate(APPS, "validate", "before-applications"),
        new_gate(LEVEL, "validate", "before-level", level=2),
    ]
    agent, waldur = make(rows)
    seen = snapshot_while_waiting(waldur, boxes)
    agent.poll()
    assert names(waldur)[-1] == "completed"
    order = [
        e["instructionsRef"].rsplit("/", 1)[1]
        for e in waldur.events
        if e.get("state") == "WAITING_INPUT"
    ]
    assert order == [LEVEL, APPS, CHECKS]
    assert len(seen[LEVEL]["servers"]) == 2 and seen[LEVEL]["probes"] == 0
