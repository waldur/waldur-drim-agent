import json

import httpx
import pytest
import yaml
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

from waldur_drim_agent import agent as agent_module
from waldur_drim_agent import offline, package, signing
from waldur_drim_agent.config import (
    AgentConfig,
    OfflineConfig,
    OpenStackConfig,
    RecoveryConfig,
    RecoveryTargetConfig,
    StoreConfig,
)

from .test_agent import FakeCloud, FakeWaldur
from .test_recover import FakeTarget, gate, package_manifest
from .test_validate import ReadableS3, command

BACKUP_TASK = "0123456789abcdef0123456789abcdef"
APPROVAL = "3f2a" + "0" * 28
SECRET = "5e5e" + "0" * 28
MANUAL = "9c1d" + "0" * 28
RUNBOOK = """## 1. Release

Approval by 2 DR approvers, before the transfer.

Call the CISO.

## 2. Unseal

1 custodian confirm each of vault-unseal, before the application checks.

## 3. DNS

Manual step, before the hand-over.

Point app.example.com at the recovered web tier."""


def write_key(path):
    key = Ed25519PrivateKey.generate()
    path.write_bytes(
        key.private_bytes(
            serialization.Encoding.PEM,
            serialization.PrivateFormat.PKCS8,
            serialization.NoEncryption(),
        )
    )
    return str(path)


@pytest.fixture
def lab(tmp_path):
    s3 = ReadableS3()
    config = AgentConfig(
        # The fixtures build minimal manifests, not schema-complete ones; the
        # schema check has tests of its own.
        schema_path=None,
        waldur_api_url="http://waldur.invalid/api/",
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
        signing_key_path=write_key(tmp_path / "agent.pem"),
        offline=OfflineConfig(log_dir=str(tmp_path / "logs")),
    )
    # A package of a system with three gates, as Waldur froze it at backup.
    backup_command = command("backup", BACKUP_TASK)
    manifest = package_manifest()
    manifest["metadata"]["runbook"] = RUNBOOK
    manifest["spec"]["profiles"] = [
        {"name": "dr-site", "platform": {"vm": {"provider": "openstack"}}}
    ]
    manifest["spec"]["recovery"] = {
        "gates": [
            gate(APPROVAL, "before-transfer", "approval", approvalsRequired=2, timeoutSeconds=600),
            gate(
                SECRET,
                "before-applications",
                "secret",
                secrets=["vault-unseal"],
                confirmationsRequired=1,
            ),
            gate(MANUAL, "before-handover", "manual"),
        ]
    }
    manifest["spec"]["recovery"]["gates"][0]["title"] = "Release"
    manifest["spec"]["recovery"]["gates"][1]["title"] = "Unseal"
    manifest["spec"]["recovery"]["gates"][2]["title"] = "DNS"
    backup_command["manifest"] = manifest
    backup = FakeWaldur([{"uuid": BACKUP_TASK, "state": "PENDING", "last_seq": -1}], backup_command)
    agent_module.Agent(config, backup, FakeCloud, lambda *a: s3).poll()
    stored = backup.events[-2]
    assert stored["event"] == "package-stored"

    boxes, lines, clock = [], [], {"now": 0.0}

    def factory(operation, target):
        boxes.append(FakeTarget(operation))
        return boxes[-1]

    def make(answers=(), on_box=None):
        queue = list(answers)

        def ask(prompt):
            lines.append(f"? {prompt}")
            if not queue:
                raise EOFError
            return queue.pop(0)

        def recovery_factory(operation, target):
            box = factory(operation, target)
            if on_box:
                on_box(box)
            return box

        def sleep(seconds):
            clock["now"] += seconds

        return offline.Offline(
            config, lambda *a: s3, recovery_factory, ask, lines.append, sleep, lambda: clock["now"]
        )

    return make, s3, boxes, lines, config, stored


def recover(tool, stored, **kwargs):
    args = {
        "index_sha256": stored["indexChecksum"],
        "waldur_is_unavailable": True,
        "operator": "olga",
    }
    args.update(kwargs)
    return tool.recover(None, "sys", "dr-site", **args)


def report_of(s3, stored):
    prefix = f"sys/{stored['revision']}/recoveries/"
    keys = [k for k in s3.objects if k.startswith(prefix) and k.endswith("/report.json")]
    assert len(keys) == 1
    data = s3.objects[keys[0]]
    assert signing.verify(s3.objects[keys[0] + ".pub"], data, s3.objects[keys[0] + ".sig"])
    return json.loads(data), keys[0]


def recovered(box):
    return sorted(s["name"] for s in box.servers.values() if not s["user_data"])


def sign_validation(s3, stored, key_path, index_sha=None, verdict="passed", run="v" * 32):
    signer = signing.Signer.load(key_path)
    body = {
        "kind": "DRIMValidationReport",
        "revision": stored["revision"],
        "infosystemId": "sys",
        "verdict": verdict,
        "finishedAt": "2026-11-20T00:00:00+00:00",
        "package": {"indexSha256": index_sha or stored["indexChecksum"]},
    }
    data = json.dumps(body).encode()
    prefix = f"sys/{stored['revision']}/validations/{run}/report.json"
    s3.objects[prefix] = data
    s3.objects[prefix + ".sig"] = signer.sign(data)
    s3.objects[prefix + ".pub"] = signer.public_pem()
    return signer.fingerprint()


# --- list and verify ---


def test_list_shows_the_complete_revisions_and_their_validation(lab, tmp_path):
    make, s3, _, lines, config, stored = lab
    s3.objects["sys/2999-01-01T00-00-00Z/snapshots/vm/db-1/disk-0"] = b"still being written"
    rows = make().packages()
    assert [r["revision"] for r in rows] == [stored["revision"]]
    row = rows[0]
    assert row["indexSha256"] == stored["indexChecksum"]
    assert row["disks"] == 3
    assert row["validation"] is None
    fingerprint = sign_validation(s3, stored, write_key(tmp_path / "validator.pem"))
    config.offline.trusted_report_keys = [fingerprint]
    row = make().packages(store_name="st1", infosystem="sys")[0]
    assert row["validation"]["verdict"] == "passed"
    assert row["validation"]["signed"] and row["validation"]["trusted"]
    assert stored["indexChecksum"] in lines[-1]


def test_verify_checks_every_artifact_and_needs_an_anchor(lab):
    make, s3, _, lines, _, stored = lab
    assert make().verify(None, "sys", index_sha256=stored["indexChecksum"]) == offline.EXIT_OK
    assert make().verify(None, "sys") == offline.EXIT_UNTRUSTED
    assert make().verify(None, "sys", index_sha256="0" * 64) == offline.EXIT_FAILED
    key = f"sys/{stored['revision']}/snapshots/vm/db-1/disk-1"
    s3.objects[key] = s3.objects[key][:-9] + b"corrupted"
    assert make().verify(None, "sys", index_sha256=stored["indexChecksum"]) == offline.EXIT_FAILED
    assert any(line.startswith("MISMATCH snapshots/vm/db-1/disk-1") for line in lines)


def test_verify_checks_the_manifest_against_the_configured_schema(lab, tmp_path):
    make, _, _, lines, config, stored = lab
    schema = tmp_path / "schema.json"
    schema.write_text(json.dumps({"type": "object", "required": ["notInTheManifest"]}))
    config.schema_path = str(schema)
    assert make().verify(None, "sys", index_sha256=stored["indexChecksum"]) == offline.EXIT_FAILED
    assert any("schema errors" in line for line in lines)


# --- recover ---


def test_an_interactive_recovery_clears_each_gate_with_named_people(lab):
    make, s3, boxes, lines, _, stored = lab
    answers = [
        "olga",  # the operator is no approver
        "bob",
        "bob",  # counted once
        "carol",
        "dan",  # custodian of vault-unseal, by name only
        "nope",
        "DONE",
        "erin",
    ]
    tool = make(answers)
    assert recover(tool, stored) == offline.EXIT_OK
    report, key = report_of(s3, stored)
    assert report["kind"] == "DRIMOfflineRecoveryReport"
    assert report["outcome"]["status"] == "completed"
    assert report["revision"] == stored["revision"]
    assert report["package"]["indexSha256"] == stored["indexChecksum"]
    assert report["trust"] == {"anchor": "index-sha256"}
    assert report["target"]["profile"] == "dr-site" and report["target"]["projectId"] == "p-dr"
    assert report["operator"] == "olga"
    decisions = {g["gate"]: g for g in report["gates"]}
    assert [a["by"] for a in decisions[APPROVAL]["actions"]] == ["bob", "carol"]
    assert decisions[SECRET]["actions"][0] == {
        **decisions[SECRET]["actions"][0],
        "secret": "vault-unseal",
        "by": "dan",
    }
    assert decisions[MANUAL]["actions"][0]["by"] == "erin"
    assert all(g["decision"] == "cleared" and g["clearedAt"] for g in report["gates"])
    assert report["recovered"]["components"] == ["db-1", "web-1"]
    assert "Whoever runs the recovery does not count as an approver." in " ".join(lines)
    assert any("Point app.example.com" in line for line in lines)  # the gate's instructions
    # The events are kept beside the report.
    events = [
        json.loads(line)
        for line in s3.objects[key.replace("report.json", "events.jsonl")].splitlines()
    ]
    assert [e["event"] for e in events][:2] == ["accepted", "started"]
    assert events[-1]["event"] == "completed"
    assert [e["seq"] for e in events] == list(range(len(events)))
    # The system stays.
    box = boxes[0]
    assert recovered(box) == ["db-1", "web-1"]
    assert not set(box.volume_gib) & set(box.deleted)


def test_nothing_is_made_before_the_first_gate_clears(lab):
    make, s3, boxes, _, _, stored = lab
    tool = make(["bob"])  # the second approver never comes: the prompt ends
    assert recover(tool, stored) == offline.EXIT_ABORTED
    assert boxes[0].made == []
    report, _ = report_of(s3, stored)
    assert report["outcome"]["status"] == "aborted"
    assert {g["gate"]: g["decision"] for g in report["gates"]}[APPROVAL] == "aborted"


def test_a_wrong_index_sha_is_refused_before_anything(lab):
    make, s3, boxes, _, _, stored = lab
    with pytest.raises(offline.Refused):
        recover(make(), stored, index_sha256="0" * 64)
    assert boxes == []
    assert not [k for k in s3.objects if "/recoveries/" in k]


def test_a_tampered_disk_is_refused_before_anything_is_created(lab):
    make, s3, boxes, _, _, stored = lab
    key = f"sys/{stored['revision']}/snapshots/vm/db-1/disk-1"
    s3.objects[key] = s3.objects[key][:-9] + b"corrupted"
    # Verified in full before the first gate, and before anything is made.
    assert recover(make(["bob", "carol"]), stored) == offline.EXIT_REFUSED
    assert boxes[0].made == []
    report, _ = report_of(s3, stored)
    assert (
        report["outcome"]["status"] == "failed"
        and report["outcome"]["reasonCode"] == "validation-failed"
    )
    assert {g["decision"] for g in report["gates"]} == {"not-reached"}


def test_without_verify_first_a_tampered_disk_is_caught_while_restoring_and_torn_down(lab):
    make, s3, boxes, _, _, stored = lab
    key = f"sys/{stored['revision']}/snapshots/vm/db-1/disk-1"
    s3.objects[key] = s3.objects[key][:-9] + b"corrupted"
    assert recover(make(), stored, gates_mode="skip", verify_first=False) == offline.EXIT_FAILED
    box = boxes[0]
    assert box.made and sorted(box.deleted) == sorted(box.made)
    report, _ = report_of(s3, stored)
    assert any("--no-verify-first" in w for w in report["warnings"])


def test_a_tampered_small_artifact_is_refused_before_anything_is_made(lab):
    make, s3, boxes, _, _, stored = lab
    key = f"sys/{stored['revision']}/snapshots/vm/db-1/disk-0.meta.json"
    s3.objects[key] = s3.objects[key] + b" "
    assert recover(make(), stored, gates_mode="skip") == offline.EXIT_REFUSED
    assert boxes[0].made == []


def copy_revision(s3, stored, revision="2027-01-01T00-00-00Z"):
    old = f"sys/{stored['revision']}/"
    for key in [k for k in s3.objects if k.startswith(old)]:
        s3.objects[f"sys/{revision}/" + key[len(old) :]] = s3.objects[key]
    return revision


def test_a_byte_identical_copy_under_another_revision_is_refused(lab):
    make, s3, boxes, _, _, stored = lab
    revision = copy_revision(s3, stored)
    # The copy's index has the same SHA-256, but names its own revision.
    with pytest.raises(offline.Refused):
        recover(make(), stored, revision=revision, gates_mode="skip")
    assert boxes == []
    with pytest.raises(offline.Refused):
        make().verify(None, "sys", revision, index_sha256=stored["indexChecksum"])


def test_a_tampered_manifest_is_refused_before_anything(lab):
    make, s3, boxes, _, _, stored = lab
    key = f"sys/{stored['revision']}/manifest.yaml"
    s3.objects[key] = s3.objects[key].replace(b"approvalsRequired: 2", b"approvalsRequired: 0")
    with pytest.raises(offline.Refused):
        recover(make(), stored, gates_mode="skip")
    assert boxes == []


def test_a_signed_validation_report_with_a_pinned_key_is_an_anchor(lab, tmp_path):
    make, s3, boxes, _, config, stored = lab
    validator = write_key(tmp_path / "validator.pem")
    fingerprint = sign_validation(s3, stored, validator)
    # Not pinned: refused.
    with pytest.raises(offline.Refused):
        recover(make(), stored, index_sha256=None, gates_mode="skip")
    assert boxes == []
    config.offline.trusted_report_keys = [fingerprint]
    assert recover(make(), stored, index_sha256=None, gates_mode="skip") == offline.EXIT_OK
    report, _ = report_of(s3, stored)
    assert report["trust"]["anchor"] == "signed-validation-report"
    assert report["trust"]["publicKeyFingerprint"] == fingerprint


def test_a_validation_report_naming_another_index_or_badly_signed_is_no_anchor(lab, tmp_path):
    make, s3, boxes, _, config, stored = lab
    validator = write_key(tmp_path / "validator.pem")
    config.offline.trusted_report_keys = [
        sign_validation(s3, stored, validator, index_sha="1" * 64)
    ]
    with pytest.raises(offline.Refused):
        recover(make(), stored, index_sha256=None, gates_mode="skip")
    sign_validation(s3, stored, validator)
    key = f"sys/{stored['revision']}/validations/{'v' * 32}/report.json"
    s3.objects[key] = s3.objects[key].replace(b"passed", b"passes")  # signature no longer matches
    with pytest.raises(offline.Refused):
        recover(make(), stored, index_sha256=None, gates_mode="skip")
    assert boxes == []


def test_trusting_the_store_is_allowed_only_explicitly_and_recorded(lab):
    make, s3, _, _, _, stored = lab
    with pytest.raises(offline.Refused):
        recover(make(), stored, index_sha256=None, gates_mode="skip")
    assert (
        recover(make(), stored, index_sha256=None, trust_store=True, gates_mode="skip")
        == offline.EXIT_OK
    )
    report, _ = report_of(s3, stored)
    assert report["trust"] == {"anchor": "trust-store"}
    assert any("--trust-store" in w for w in report["warnings"])


def test_gates_from_a_file(lab, tmp_path):
    make, s3, _, _, _, stored = lab
    path = tmp_path / "gates.yaml"
    decisions = [
        {"gate": APPROVAL, "action": "approve", "by": "bob", "at": "2026-11-25T04:00:00Z"},
        {"gate": APPROVAL, "action": "approve", "by": "carol"},
        {"gate": SECRET, "action": "confirm", "secret": "vault-unseal", "by": "dan"},
        {"gate": MANUAL, "action": "complete", "by": "erin"},
    ]
    path.write_text(yaml.safe_dump({"decisions": decisions}))
    assert recover(make(), stored, gates_mode="file", gates_file=str(path)) == offline.EXIT_OK
    report, _ = report_of(s3, stored)
    approval = {g["gate"]: g for g in report["gates"]}[APPROVAL]
    assert approval["actions"][0] == {
        "action": "approve",
        "by": "bob",
        "at": "2026-11-25T04:00:00Z",
    }


@pytest.mark.parametrize(
    "decisions",
    [
        # A secret's value is never accepted.
        [
            {
                "gate": SECRET,
                "action": "confirm",
                "secret": "vault-unseal",
                "by": "dan",
                "value": "s3cret",
            }
        ],
        # The same approver twice is one approval.
        [
            {"gate": APPROVAL, "action": "approve", "by": "bob"},
            {"gate": APPROVAL, "action": "approve", "by": "bob"},
        ],
        # The operator does not approve their own recovery.
        [
            {"gate": APPROVAL, "action": "approve", "by": "olga"},
            {"gate": APPROVAL, "action": "approve", "by": "bob"},
        ],
        [{"gate": "ffff" + "0" * 28, "action": "complete", "by": "erin"}],
    ],
)
def test_a_gates_file_that_does_not_clear_every_gate_is_refused_up_front(lab, tmp_path, decisions):
    make, _, boxes, _, _, stored = lab
    complete = [
        {"gate": APPROVAL, "action": "approve", "by": "x1"},
        {"gate": APPROVAL, "action": "approve", "by": "x2"},
        {"gate": SECRET, "action": "confirm", "secret": "vault-unseal", "by": "dan"},
        {"gate": MANUAL, "action": "complete", "by": "erin"},
    ]
    kinds = {d["gate"] for d in decisions}
    path = tmp_path / "gates.yaml"
    path.write_text(
        yaml.safe_dump({"decisions": [d for d in complete if d["gate"] not in kinds] + decisions})
    )
    with pytest.raises(offline.Refused):
        recover(make(), stored, gates_mode="file", gates_file=str(path))
    assert boxes == []


def test_skipping_gates_needs_the_flag_and_is_recorded(lab):
    make, s3, boxes, _, _, stored = lab
    with pytest.raises(offline.Refused):
        recover(make(), stored, gates_mode="skip", waldur_is_unavailable=False)
    assert boxes == []
    assert recover(make(), stored, gates_mode="skip") == offline.EXIT_OK
    report, _ = report_of(s3, stored)
    assert {g["decision"] for g in report["gates"]} == {"skipped"}
    assert any("skipped" in w for w in report["warnings"])


def test_ctrl_c_aborts_and_tears_down(lab):
    make, s3, boxes, _, _, stored = lab
    tools = []

    def on_box(box):
        box.on_server = lambda: tools[0].interrupt()  # Ctrl-C while the first server boots

    tool = make(on_box=on_box)
    tools.append(tool)
    assert recover(tool, stored, gates_mode="skip") == offline.EXIT_ABORTED
    box = boxes[0]
    assert box.made and sorted(box.deleted) == sorted(box.made)
    report, _ = report_of(s3, stored)
    assert report["outcome"]["status"] == "aborted"


def test_keep_on_failure_keeps_what_an_aborted_offline_run_made(lab):
    make, _, boxes, _, config, stored = lab
    config.recovery.targets["dr-site"].keep_on_failure = True
    tools = []

    def on_box(box):
        box.on_server = lambda: tools[0].interrupt()

    tools.append(make(on_box=on_box))
    assert recover(tools[0], stored, gates_mode="skip") == offline.EXIT_ABORTED
    assert boxes[0].made and boxes[0].deleted == []


def test_reconcile_lists_the_offline_recoveries(lab):
    make, _, _, _, _, stored = lab
    assert recover(make(), stored, gates_mode="skip") == offline.EXIT_OK
    rows = make().reconcile(None, "sys")
    assert len(rows) == 1
    assert rows[0]["outcome"] == "completed" and rows[0]["signed"] and rows[0]["signedByThisAgent"]
    assert rows[0]["revision"] == stored["revision"]


def test_the_command_line_never_talks_to_waldur(lab, tmp_path, monkeypatch, capsys):
    _, s3, boxes, _, config, stored = lab

    def no_waldur(*args, **kwargs):
        raise AssertionError("an offline run contacted Waldur")

    monkeypatch.setattr(httpx.Client, "send", no_waldur)
    monkeypatch.setattr(agent_module.api_module, "WaldurDR", no_waldur)
    monkeypatch.setattr(package, "s3_client", lambda *a: s3)
    monkeypatch.setattr(
        offline.Offline,
        "_target_box",
        lambda self, operation, target: boxes.append(FakeTarget(operation)) or boxes[-1],
    )
    monkeypatch.setattr(offline.time, "sleep", lambda s: None)
    path = tmp_path / "agent.yaml"
    path.write_text(yaml.safe_dump(json.loads(config.model_dump_json())))
    base = ["offline"]
    assert agent_module.main([*base, "list", "-c", str(path)]) == 0
    assert (
        agent_module.main(
            [
                *base,
                "verify",
                "-c",
                str(path),
                "--infosystem",
                "sys",
                "--index-sha256",
                stored["indexChecksum"],
            ]
        )
        == 0
    )
    code = agent_module.main(
        [
            *base,
            "recover",
            "-c",
            str(path),
            "--infosystem",
            "sys",
            "--target",
            "dr-site",
            "--gates",
            "skip",
            "--index-sha256",
            stored["indexChecksum"],
            "--yes-waldur-is-unavailable",
        ]
    )
    assert code == 0
    assert recovered(boxes[0]) == ["db-1", "web-1"]
    assert (
        agent_module.main(
            [
                *base,
                "recover",
                "-c",
                str(path),
                "--infosystem",
                "sys",
                "--target",
                "dr-site",
                "--gates",
                "skip",
                "--index-sha256",
                stored["indexChecksum"],
            ]
        )
        == offline.EXIT_REFUSED
    )
    assert "REFUSED" in capsys.readouterr().err


def test_cleanup_bases_deletes_the_bases_no_volume_clones_from(lab):
    from waldur_drim_agent import sandbox as sandbox_module

    make, _, boxes, lines, _, _ = lab

    def configure(box):
        box.base_images = lambda: [("img-1", "db-1-disk-0-base"), ("img-2", "web-1-disk-0-base")]

        def delete_image(image_id):
            if image_id == "img-2":
                raise sandbox_module.ImageInUse(image_id)
            box.deleted.append(image_id)

        box.delete_image = delete_image

    tool = make(on_box=configure)
    assert tool.cleanup_bases("dr-site") == offline.EXIT_FAILED
    assert boxes[0].deleted == ["img-1"]
    assert "web-1-disk-0-base: still the base of a volume; kept" in lines
    with pytest.raises(offline.Refused):
        tool.cleanup_bases("elsewhere")


def test_the_report_says_why_and_the_log_has_the_incident(lab, caplog):
    import logging

    make, s3, _, lines, _, stored = lab
    key = f"sys/{stored['revision']}/snapshots/vm/db-1/disk-1"
    s3.objects[key] = s3.objects[key][:-9] + b"corrupted"
    with caplog.at_level(logging.ERROR):
        assert recover(make(), stored, gates_mode="skip") == offline.EXIT_REFUSED
    report, key = report_of(s3, stored)
    outcome = report["outcome"]
    assert outcome["cause"] == "artifact-mismatch"
    assert outcome["detail"]["artifact"] == "snapshots/vm/db-1/disk-1"
    assert any(outcome["incident"] in r.getMessage() and r.exc_info for r in caplog.records)
    events = [
        json.loads(line)
        for line in s3.objects[key.replace("report.json", "events.jsonl")].splitlines()
    ]
    assert events[-1]["detail"]["cause"] == "artifact-mismatch"
    assert any(outcome["incident"] in line for line in lines)


def test_ctrl_c_is_an_operator_abort(lab):
    make, s3, _, _, _, stored = lab
    tools = []

    def on_box(box):
        box.on_server = lambda: tools[0].interrupt()

    tools.append(make(on_box=on_box))
    assert recover(tools[0], stored, gates_mode="skip") == offline.EXIT_ABORTED
    report, _ = report_of(s3, stored)
    assert report["outcome"]["cause"] == "operator-abort" and report["outcome"]["incident"]


def test_offline_recovery_boots_the_application_tier_after_before_applications(lab, tmp_path):
    from .test_recover import back_up, lab_shape

    make, s3, boxes, lines, config, _ = lab
    found = lab_shape(jump=True)
    found["spec"]["profiles"] = [{"name": "dr-site", "platform": {"vm": {"provider": "openstack"}}}]
    found["spec"]["recovery"] = {"gates": [gate(MANUAL, "before-applications", "manual")]}
    revision = back_up(config, s3, found)
    timeline = []

    def on_box(box):
        box.open_targets = {("db", 5432)}
        create = box.create_server

        def create_server(name, *args, **kwargs):
            if not kwargs.get("user_data"):
                timeline.append(name)
            return create(name, *args, **kwargs)

        box.create_server = create_server

    tool = make(on_box=on_box)
    say = tool.say

    def record(line):
        if line.startswith("[WAITING_INPUT]"):
            timeline.append("gate")
        say(line)

    tool.say = record
    path = tmp_path / "gates.yaml"
    path.write_text(
        yaml.safe_dump({"decisions": [{"gate": MANUAL, "action": "complete", "by": "erin"}]})
    )
    assert (
        tool.recover(
            None,
            "sys",
            "dr-site",
            revision=revision,
            gates_mode="file",
            gates_file=str(path),
            trust_store=True,
            waldur_is_unavailable=True,
            operator="olga",
        )
        == offline.EXIT_OK
    )
    assert timeline == ["db", "jump", "gate", "app", "web", "bastion"]


def test_offline_recovery_stops_before_a_boot_level_of_spec_gates(lab, tmp_path):
    from .test_recover import back_up, lab_shape

    make, s3, boxes, lines, config, _ = lab
    found = lab_shape()  # db 1, app 2, web 3, bastion 4
    found["spec"]["profiles"] = [{"name": "dr-site", "platform": {"vm": {"provider": "openstack"}}}]
    found["spec"]["gates"] = [
        {**gate(MANUAL, "before-level", "manual", level=3), "operation": "recover"},
        {**gate(APPROVAL, "before-teardown", "manual"), "operation": "validate"},
    ]
    revision = back_up(config, s3, found)
    timeline = []

    def on_box(box):
        box.open_targets = {("db", 5432)}
        create = box.create_server

        def create_server(name, *args, **kwargs):
            if not kwargs.get("user_data"):
                timeline.append(name)
            return create(name, *args, **kwargs)

        box.create_server = create_server

    tool = make(on_box=on_box)
    say = tool.say

    def record(line):
        if line.startswith("[WAITING_INPUT]"):
            timeline.append("gate")
        say(line)

    tool.say = record
    path = tmp_path / "gates.yaml"
    path.write_text(
        yaml.safe_dump({"decisions": [{"gate": MANUAL, "action": "complete", "by": "erin"}]})
    )
    assert (
        tool.recover(
            None,
            "sys",
            "dr-site",
            revision=revision,
            gates_mode="file",
            gates_file=str(path),
            trust_store=True,
            waldur_is_unavailable=True,
            operator="olga",
        )
        == offline.EXIT_OK
    )
    assert timeline == ["db", "app", "gate", "web", "bastion"]
    report, _ = report_of(s3, {"revision": revision})
    assert [(g["gate"], g["position"], g["level"], g["decision"]) for g in report["gates"]] == [
        (MANUAL, "before-level", 3, "cleared")
    ]
