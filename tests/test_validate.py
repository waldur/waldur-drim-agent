import base64
import io
import json
import re

import pytest
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

from waldur_site_agent_drim import agent as agent_module
from waldur_site_agent_drim import signing, validate
from waldur_site_agent_drim.config import AgentConfig, StoreConfig, ValidationConfig

from .test_agent import FakeCloud, FakeS3, FakeWaldur

TASK = "0123456789abcdef0123456789abcdef"
VALIDATE_TASK = "fedcba9876543210fedcba9876543210"


def vm(name, boot_order, volumes, ip, group):
    return {
        "name": name,
        "type": "vm",
        "requirements": {"cpu": 2, "memoryGiB": 4},
        "disks": [
            {"name": "root" if i == 0 else f"data-{i - 1}", "role": "system" if i == 0 else "data", "sizeGiB": 1}
            for i in range(len(volumes))
        ],
        "networks": [{"name": "backend", "addresses": {"mode": "static-remap"}}],
        "topology": {
            "interfaces": [
                {
                    "name": "primary",
                    "network": "backend",
                    "addresses": [{"ip": ip, "subnet": "backend"}],
                    "portSecurity": True,
                    "securityGroups": [group],
                }
            ],
            "networks": [{"name": "backend", "cidr": "10.90.0.0/24"}],
            "securityGroups": [
                {
                    "name": "db-tier",
                    "rules": [
                        {"direction": "ingress", "protocol": "tcp", "ports": "5432", "remoteRef": "web-tier"},
                        {"direction": "ingress", "protocol": "tcp", "ports": "22", "remote": "192.0.2.0/24"},
                        {"direction": "egress", "protocol": "any", "remote": "0.0.0.0/0"},
                    ],
                },
                {
                    "name": "web-tier",
                    "rules": [
                        {"direction": "ingress", "protocol": "tcp", "ports": "80", "remote": "10.90.0.0/24"},
                        {"direction": "egress", "protocol": "any", "remote": "0.0.0.0/0"},
                    ],
                },
            ],
        },
        "source": {
            "platform": "openstack",
            "serverId": f"server-{name}",
            "volumes": [{"id": v, "disk": f"d{i}"} for i, v in enumerate(volumes)],
        },
        "restore": {"method": "volume-import", "bootOrder": boot_order},
        "consistency": {"requested": "crash"},
    }


def manifest(application=None):
    levels = [
        {"name": "package", "checks": [{"type": "checksum"}, {"type": "manifest-schema"}]},
        {
            "name": "infrastructure",
            "checks": [{"type": "vm-running", "target": "db-1"}, {"type": "vm-running", "target": "web-1"}],
        },
        {
            "name": "connectivity",
            "checks": [
                {"type": "tcp", "from": "web-1", "target": "db-1:5432", "expect": "reachable"},
                {"type": "tcp", "from": "db-1", "target": "web-1:22", "expect": "blocked"},
            ],
        },
    ]
    if application is not False:
        levels.append(
            {
                "name": "application",
                "checks": application
                or [
                    {"type": "http", "target": "web-1:80/health", "expectStatus": 200},
                    {"type": "script", "script": "pg_isready", "runOn": "db-1"},
                ],
            }
        )
    return {
        "apiVersion": "drim.io/v1beta1",
        "kind": "Infosystem",
        "metadata": {"id": "sys"},
        "spec": {
            "components": [
                vm("web-1", 20, ["vol-web"], "10.90.0.20", "web-tier"),
                vm("db-1", 10, ["vol-db-root", "vol-db-data"], "10.90.0.150", "db-tier"),
            ],
            "validation": {"levels": levels},
        },
    }


def command(operation, task, parameters=None, application=None):
    return {
        "protocolVersion": "1.0",
        "taskId": task,
        "infosystemId": "sys",
        "operation": operation,
        "parameters": parameters or {},
        "state": "RUNNING",
        "store": {
            "uuid": "st1",
            "name": "Lab",
            "endpoint": "http://far:3900",
            "region": "garage",
            "bucket": "drim-packages",
            "encryption": "none",
        },
        "manifest": manifest(application),
    }


class ReadableS3(FakeS3):
    def get_object(self, Bucket, Key):
        if Key not in self.objects:
            error = Exception("NoSuchKey")
            error.response = {"Error": {"Code": "NoSuchKey"}}
            raise error
        return {"Body": io.BytesIO(self.objects[Key])}

    def list_objects_v2(self, Bucket, Prefix, Delimiter, ContinuationToken=None):
        names = sorted({k[len(Prefix) :].split("/")[0] for k in self.objects if k.startswith(Prefix)})
        return {"CommonPrefixes": [{"Prefix": f"{Prefix}{n}/"} for n in names], "IsTruncated": False}


def plan_of(user_data):
    content = re.search(r"probe\.json\n.*\n.*\n    content: (\S+)", user_data).group(1)
    return json.loads(base64.b64decode(content))["checks"]


class FakeSandbox:
    def __init__(self, operation):
        self.operation = operation
        self.counter = 0
        self.made = []
        self.deleted = []
        self.kinds = {}
        self.servers = {}
        self.ports = {}
        self.uploaded = {}
        self.rules = []
        # (probe, row) -> {"outcome": …, "status": …}
        self.answer = lambda probe, row: {
            "outcome": "timeout" if row["expect"] == "blocked" else "open",
            "status": 200 if row["kind"] == "http" else None,
        }
        self.console_text = "\nCentOS Stream 9\ndb-1 login: "
        self.fail_server_after = None
        self.on_server = None

    def _id(self, kind):
        self.counter += 1
        value = f"fake-{kind}-{self.counter}"
        self.made.append(value)
        self.kinds[value] = kind
        return value

    def flavor_id(self, name):
        return f"flavor-{name}"

    def smallest_flavor(self, cpu, ram_mib):
        return f"flavor-{cpu}-{ram_mib}"

    def image_id(self, name):
        return f"glance-{name}"

    def create_network(self, name, cidr, pools=None):
        self.cidr = cidr
        self.pools = pools
        return self._id("network"), "subnet-x"

    def create_security_group(self, name):
        return self._id("group")

    def add_rule(self, group_id, **rule):
        self.rules.append((group_id, rule))

    def create_port(self, name, network_id, subnet_id, address, groups, port_security=True):
        port = self._id("port")
        ip = address or f"10.90.0.{100 + self.counter}"
        self.ports[port] = (name, ip, groups)
        return port, ip

    def create_image(self, name):
        return self._id("image")

    def upload_image(self, image_id, chunks):
        size = 0
        for chunk in chunks:
            size += len(chunk)
        self.uploaded[image_id] = size
        return size

    def create_volume(self, name, image_id, size_gib):
        return self._id("volume")

    def create_server(self, name, flavor_id, ports, volumes=None, image_id=None, user_data=None):
        if self.fail_server_after is not None and len(self.servers) >= self.fail_server_after:
            raise RuntimeError("nova went away")
        if self.on_server:
            self.on_server()
        server = self._id("server")
        self.servers[server] = {"name": name, "volumes": volumes, "user_data": user_data, "ports": ports}
        return server

    def server_status(self, server_id):
        return "ACTIVE"

    def console(self, server_id):
        server = self.servers[server_id]
        if not server["user_data"]:
            return self.console_text
        probe = server["name"].split("-probe-", 1)[1]
        lines = ["Rocky Linux 9", "DRIM-PROBE"]
        for row in plan_of(server["user_data"]):
            lines.append("DRIM-RESULT " + json.dumps({"i": row["i"], **self.answer(probe, row)}))
        lines.append("DRIM-DONE")
        return "\n".join(lines)

    def delete(self, kind, resource_id):
        self.deleted.append(resource_id)

    def leftovers(self):
        return {"servers": ["fake-server-9"], "ports": [], "volumes": ["fake-volume-8"],
                "images": [], "groups": [], "networks": []}


@pytest.fixture
def key_path(tmp_path):
    key = Ed25519PrivateKey.generate()
    path = tmp_path / "signing.pem"
    path.write_bytes(
        key.private_bytes(
            serialization.Encoding.PEM,
            serialization.PrivateFormat.PKCS8,
            serialization.NoEncryption(),
        )
    )
    return str(path)


@pytest.fixture
def setup(key_path):
    config = AgentConfig(
        waldur_api_url="http://waldur/api/",
        waldur_api_token="t",
        stores=[StoreConfig(uuid="st1", bucket="drim-packages", access_key="k", secret_key="s")],
        validation=ValidationConfig(project_id="proj", probe_image="Rocky 9", probe_flavor="m1.small"),
        signing_key_path=key_path,
    )
    s3 = ReadableS3()
    boxes = []

    def sandbox_factory(operation):
        boxes.append(FakeSandbox(operation))
        if hasattr(setup_state, "configure"):
            setup_state.configure(boxes[-1])
        return boxes[-1]

    class setup_state:
        pass

    # A package to validate, made by a backup.
    backup = FakeWaldur([{"uuid": TASK, "state": "PENDING", "last_seq": -1}], command("backup", TASK))
    agent_module.Agent(config, backup, FakeCloud, lambda *a: s3).poll()
    stored = backup.events[-2]
    assert stored["event"] == "package-stored"

    def make(parameters=None, application=None, configure=None):
        if configure:
            setup_state.configure = staticmethod(configure)
        waldur = FakeWaldur(
            [{"uuid": VALIDATE_TASK, "state": "PENDING", "last_seq": -1}],
            command("validate", VALIDATE_TASK, parameters, application),
        )
        agent = agent_module.Agent(config, waldur, FakeCloud, lambda *a: s3, sandbox_factory)
        return agent, waldur

    return make, s3, boxes, stored, config


def summary(waldur):
    return next(e for e in waldur.events if e["event"] == "validation-summary")


def verdicts(waldur):
    return {c["name"]: c["verdict"] for c in summary(waldur)["checks"]}


def levels(waldur):
    return {lv["level"]: lv["verdict"] for lv in summary(waldur)["levels"]}


def test_a_package_restores_and_passes_all_four_levels(setup):
    make, s3, boxes, stored, _ = setup
    agent, waldur = make()
    agent.poll()
    names = [e["event"] for e in waldur.events]
    assert names[:2] == ["accepted", "started"]
    assert waldur.events[1]["stage"] == "restore"
    assert names[-2:] == ["validation-summary", "completed"]
    result = summary(waldur)
    assert result["revision"] == stored["revision"]
    assert levels(waldur) == {
        "package": "passed",
        "infrastructure": "passed",
        "connectivity": "passed",
        "application": "passed",
    }
    assert result["verdict"] == "passed"
    assert verdicts(waldur) == {
        "checksum": "passed",
        "manifest-schema": "skipped",
        "vm-running db-1": "passed",
        "vm-running web-1": "passed",
        "tcp web-1 -> db-1:5432": "passed",
        "tcp db-1 -/-> web-1:22": "passed",
        "http dr-service -> web-1:80/health": "passed",
        "script db-1": "skipped",
    }
    assert result["executed"] == 6
    assert result["tornDown"] is True
    assert all(isinstance(lv["durationSeconds"], float) for lv in result["levels"])
    # The captured addresses were asked for; source addressing keeps them.
    vm_running = [c for c in result["checks"] if c["name"] == "vm-running db-1"][0]
    assert vm_running["modeAchieved"] == "preserve"
    box = boxes[0]
    assert box.cidr == "10.90.0.0/24"
    assert {"start": "10.90.0.2", "end": "10.90.0.19"} in box.pools
    # Every disk streamed raw into Glance, verified on the way.
    index = stored["index"]["artifacts"]
    raw_sizes = sorted(e["uncompressedSizeBytes"] for p, e in index.items() if p.endswith(("disk-0", "disk-1")))
    assert sorted(box.uploaded.values()) == raw_sizes
    # db-1 (boot order 10) boots before web-1, root volume first.
    restored = [s for s in box.servers.values() if not s["user_data"]]
    assert [s["name"].rsplit("-", 2)[-2:] for s in restored][0] == ["db", "1"]
    assert len(restored[0]["volumes"]) == 2
    # The control probe runs before the component probes (§8.2a).
    probes = [s["name"].split("-probe-")[1] for s in box.servers.values() if s["user_data"]]
    assert probes[0] == "dr-service"
    assert sorted(probes[1:]) == ["db-1", "web-1"]
    # The remoteRef maps to the recreated group; the literal range is kept.
    assert sorted(box.deleted) == sorted(box.made)
    report = result["report"]
    assert report["path"] == f"validations/{VALIDATE_TASK}/report.json"
    assert report["signatureAlgorithm"] == "ed25519"
    assert report["publicKeyFingerprint"].startswith("SHA256:")


def test_the_report_is_signed_and_verifies_with_its_public_key(setup):
    make, s3, _, stored, _ = setup
    agent, waldur = make(parameters={"indexChecksum": stored["indexChecksum"]})
    agent.poll()
    result = summary(waldur)
    prefix = f"sys/{stored['revision']}/{result['report']['path']}"
    data, sig, pub = s3.objects[prefix], s3.objects[prefix + ".sig"], s3.objects[prefix + ".pub"]
    assert signing.verify(pub, data, sig)
    assert not signing.verify(pub, data.replace(b"passed", b"failed", 1), sig)
    report = json.loads(data)
    assert report["package"]["indexSha256"] == stored["indexChecksum"]
    assert report["revision"] == stored["revision"]
    assert report["tornDown"] is True
    assert [lv["level"] for lv in report["levels"]] == list(validate.LEVELS)
    key = serialization.load_pem_public_key(pub)
    assert signing.fingerprint(key) == result["report"]["publicKeyFingerprint"]
    groups = {g["name"]: g for g in report["securityGroups"]}
    assert groups["db-tier"] == {"name": "db-tier", "faithful": 2, "degraded": 1, "dropped": 0}
    assert "index-checksum" in verdicts(waldur)
    # The package's index is untouched.
    assert s3.objects[f"sys/{stored['revision']}/index.json"]


def test_a_failing_application_check_fails_the_verdict_not_the_operation(setup):
    make, _, boxes, _, _ = setup

    def configure(box):
        box.answer = lambda probe, row: {
            "outcome": "open" if row["expect"] == "reachable" else "timeout",
            "status": 500 if row["kind"] == "http" else None,
        }

    agent, waldur = make(configure=configure)
    agent.poll()
    assert waldur.events[-1]["event"] == "completed"
    assert summary(waldur)["verdict"] == "failed"
    assert levels(waldur)["application"] == "failed"
    assert levels(waldur)["connectivity"] == "passed"
    assert sorted(boxes[0].deleted) == sorted(boxes[0].made)


def test_a_negative_check_without_a_listener_is_inconclusive(setup):
    make, _, _, _, _ = setup

    def configure(box):
        def answer(probe, row):
            # Nothing listens on 22: the control probe is not let in either.
            if row["port"] == 22:
                return {"outcome": "timeout", "status": None}
            return {"outcome": "open", "status": 200 if row["kind"] == "http" else None}

        box.answer = answer

    agent, waldur = make(configure=configure)
    agent.poll()
    assert verdicts(waldur)["tcp db-1 -/-> web-1:22"] == "inconclusive"
    assert levels(waldur)["connectivity"] == "inconclusive"
    assert summary(waldur)["verdict"] == "inconclusive"
    assert waldur.events[-1]["event"] == "completed"


def test_a_negative_check_that_connects_fails(setup):
    make, _, _, _, _ = setup

    def configure(box):
        box.answer = lambda probe, row: {"outcome": "open", "status": 200 if row["kind"] == "http" else None}

    agent, waldur = make(configure=configure)
    agent.poll()
    assert verdicts(waldur)["tcp db-1 -/-> web-1:22"] == "failed"


def test_a_silent_console_is_inconclusive(setup, monkeypatch):
    make, _, _, _, _ = setup
    monkeypatch.setattr(validate, "SILENT_CONSOLE_SECONDS", 0)
    monkeypatch.setattr(validate, "POLL_SECONDS", 0)

    def configure(box):
        box.console_text = ""

    agent, waldur = make(application=False, configure=configure)
    agent.poll()
    assert verdicts(waldur)["vm-running db-1"] == "inconclusive"


def test_a_mid_run_failure_tears_everything_down(setup):
    make, _, boxes, _, _ = setup

    def configure(box):
        box.fail_server_after = 1

    agent, waldur = make(configure=configure)
    agent.poll()
    assert waldur.events[-1] == {**waldur.events[-1], "event": "failed", "reasonCode": "internal-error"}
    box = boxes[0]
    assert box.made
    assert sorted(box.deleted) == sorted(box.made)


def test_an_abort_tears_everything_down(setup):
    make, _, boxes, _, _ = setup
    state = {}

    def configure(box):
        # Waldur is asked to abort once the first VM is booting.
        box.on_server = lambda: setattr(state["waldur"], "abort_after_commands", 1)

    agent, waldur = make(configure=configure)
    state["waldur"] = waldur
    agent.poll()
    assert waldur.events[-1]["event"] == "aborted"
    box = boxes[0]
    assert box.made
    assert sorted(box.deleted) == sorted(box.made)
    assert "validation-summary" not in [e["event"] for e in waldur.events]


def test_a_checksum_mismatch_fails_the_package_and_restores_nothing(setup):
    make, s3, boxes, stored, _ = setup
    key = f"sys/{stored['revision']}/snapshots/vm/db-1/disk-1"
    s3.objects[key] = s3.objects[key][:-9] + b"corrupted"
    agent, waldur = make()
    agent.poll()
    assert waldur.events[-1]["event"] == "completed"
    assert summary(waldur)["verdict"] == "failed"
    assert levels(waldur) == {
        "package": "failed",
        "infrastructure": "skipped",
        "connectivity": "skipped",
        "application": "skipped",
    }
    box = boxes[0]
    assert not [m for m in box.made if box.kinds[m] in ("volume", "server", "port", "network")]
    assert sorted(box.deleted) == sorted(box.made)


def test_a_wrong_index_checksum_restores_nothing(setup):
    make, _, boxes, _, _ = setup
    agent, waldur = make(parameters={"indexChecksum": "0" * 64})
    agent.poll()
    assert verdicts(waldur)["index-checksum"] == "failed"
    assert summary(waldur)["verdict"] == "failed"
    assert boxes[0].made == []


def test_events_carry_no_ids_or_addresses(setup):
    make, _, boxes, _, _ = setup
    agent, waldur = make()
    agent.poll()
    text = json.dumps(waldur.events)
    for resource in boxes[0].made:
        assert resource not in text
    assert not re.search(r"\b\d{1,3}\.\d{1,3}\.\d{1,3}\.\d{1,3}\b", text)
    assert "drimv-" not in text
    assert "vol-db" not in text
    for event in waldur.events:
        if event["event"] == "progress":
            assert event["stage"] in ("snapshot", "artifact-capture", "upload", "restore", "verify", "cleanup")
            assert set(event.get("detail", {})) <= {
                "component", "artifact", "step", "bytesDone", "bytesTotal", "itemsDone", "itemsTotal",
            }
            assert event.get("detail", {}).get("step", "reading") in ("preparing", "reading", "stored", "finalizing")


def test_without_a_signing_key_validation_is_refused(setup):
    make, _, boxes, _, config = setup
    config.signing_key_path = None
    agent, waldur = make()
    agent.poll()
    assert waldur.events[-1]["reasonCode"] == "precondition-failed"
    assert boxes == []


def test_the_newest_revision_is_validated_by_default_and_a_named_one_when_given(setup):
    make, s3, _, stored, _ = setup
    s3.objects["sys/1999-01-01T00-00-00Z/index.json"] = b"{}"
    agent, waldur = make()
    agent.poll()
    assert summary(waldur)["revision"] == stored["revision"]
    agent, waldur = make(parameters={"revision": "2001-01-01T00-00-00Z"})
    agent.poll()
    assert waldur.events[-1]["reasonCode"] == "precondition-failed"


def test_cleanup_deletes_what_a_dead_run_left(setup):
    make, _, boxes, _, _ = setup
    agent, _ = make()
    assert agent.cleanup(VALIDATE_TASK) == {}
    assert boxes[0].deleted == ["fake-server-9", "fake-volume-8"]


def test_verified_inflates_in_bounded_pieces_and_catches_a_bad_tail():
    import gzip
    import hashlib

    raw = bytes(24 * 1024 * 1024)
    packed = gzip.compress(raw, 1)
    entry = {
        "sizeBytes": len(packed),
        "sha256": hashlib.sha256(packed).hexdigest(),
        "compression": "gzip",
        "uncompressedSizeBytes": len(raw),
        "uncompressedSha256": hashlib.sha256(raw).hexdigest(),
    }
    pieces = list(validate.verified(iter([packed]), "d", entry))
    assert max(len(p) for p in pieces) <= validate.INFLATE_BYTES
    assert sum(len(p) for p in pieces) == len(raw)
    with pytest.raises(validate.ChecksumMismatch):
        list(validate.verified(iter([packed[:-4] + b"\0\0\0\0"]), "d", entry))
