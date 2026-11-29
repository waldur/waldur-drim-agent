import base64
import io
import json
import re

import pytest
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

from waldur_drim_agent import agent as agent_module
from waldur_drim_agent import signing, validate
from waldur_drim_agent import validate as validate_module
from waldur_drim_agent.config import AgentConfig, OpenStackConfig, StoreConfig, ValidationConfig

from .test_agent import FakeCloud, FakeS3, FakeWaldur

TASK = "0123456789abcdef0123456789abcdef"
VALIDATE_TASK = "fedcba9876543210fedcba9876543210"


def vm(name, boot_order, volumes, ip, group):
    return {
        "name": name,
        "type": "vm",
        "requirements": {"cpu": 2, "memoryGiB": 4},
        "disks": [
            {
                "name": "root" if i == 0 else f"data-{i - 1}",
                "role": "system" if i == 0 else "data",
                "sizeGiB": 1,
            }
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
                        {
                            "direction": "ingress",
                            "protocol": "tcp",
                            "ports": "5432",
                            "remoteRef": "web-tier",
                        },
                        {
                            "direction": "ingress",
                            "protocol": "tcp",
                            "ports": "22",
                            "remote": "192.0.2.0/24",
                        },
                        {"direction": "egress", "protocol": "any", "remote": "0.0.0.0/0"},
                    ],
                },
                {
                    "name": "web-tier",
                    "rules": [
                        {
                            "direction": "ingress",
                            "protocol": "tcp",
                            "ports": "80",
                            "remote": "10.90.0.0/24",
                        },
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
            "checks": [
                {"type": "vm-running", "target": "db-1"},
                {"type": "vm-running", "target": "web-1"},
            ],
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
        names = sorted(
            {k[len(Prefix) :].split("/")[0] for k in self.objects if k.startswith(Prefix)}
        )
        return {
            "CommonPrefixes": [{"Prefix": f"{Prefix}{n}/"} for n in names],
            "IsTruncated": False,
        }


def plan_of(user_data):
    content = re.search(r"plan\.json\n.*\n.*\n    content: (\S+)", user_data).group(1)
    return json.loads(base64.b64decode(content))


class FakeSandbox:
    def __init__(self, operation):
        self.operation = operation
        self.counter = 0
        self.made = []
        self.deleted = []
        self.kinds = {}
        self.servers = {}
        self.ports = {}
        self.volume_gib = {}
        self.uploaded = {}
        self.rules = []
        self.quotas = None
        self.keys = []
        self.console_text = "\nRocky Linux 9\ndb-1 login: "
        self.fail_server_after = None
        self.on_server = None
        # What the guests answer, per component.
        self.listening = {"web-1": {22, 80}, "db-1": {22, 5432}}
        self.reachable = True
        self.key_accepted = True
        self.answer = None  # (row, component) -> {"rc":…, "out":…} overrides
        self.break_uploads = 0  # uploads that break off in transit

    def _id(self, kind):
        self.counter += 1
        value = f"fake-{kind}-{self.counter}"
        self.made.append(value)
        self.kinds[value] = kind
        return value

    def open(self):
        return self._id("project")

    def set_quotas(self, **limits):
        self.quotas = limits

    def flavor(self, name):
        return f"flavor-{name}", 1, 2048

    def smallest_flavor(self, cpu, ram_mib):
        return f"flavor-{cpu}-{ram_mib}", cpu, ram_mib

    def image_id(self, name):
        return f"glance-{name}"

    def create_keypair(self, name, public_key):
        self.keys.append(public_key)
        self.made.append(name)
        self.kinds[name] = "keypair"
        return name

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
        if self.break_uploads:
            self.break_uploads -= 1
            next(iter(chunks), None)
            raise ConnectionError("upload broke off")
        size = 0
        for chunk in chunks:
            size += len(chunk)
        self.uploaded[image_id] = size
        return size

    def create_volume(self, name, image_id, size_gib):
        volume = self._id("volume")
        self.volume_gib[volume] = size_gib
        return volume

    def create_server(
        self, name, flavor_id, ports, volumes=None, image_id=None, user_data=None, key_name=None
    ):
        if self.fail_server_after is not None and len(self.servers) >= self.fail_server_after:
            raise RuntimeError("nova went away")
        if self.on_server:
            self.on_server()
        server = self._id("server")
        self.servers[server] = {
            "name": name,
            "volumes": volumes,
            "user_data": user_data,
            "ports": ports,
            "key_name": key_name,
        }
        return server

    def server_status(self, server_id):
        return "ACTIVE"

    def _component(self, host):
        for server in self.servers.values():
            if server["user_data"]:
                continue
            for port in server["ports"]:
                if self.ports[port][1] == host:
                    return server["name"].split("-", 2)[2], server
        return None, None

    def _guest(self, row):
        component, server = self._component(row["host"]) if row["host"] else ("dr-service", None)
        if self.answer:
            found = self.answer(row, component)
            if found is not None:
                return found
        kind = row["kind"]
        if kind == "unit":
            return {"rc": 0, "out": "active"}
        if kind == "disks":
            sizes = [self.volume_gib[v] * 1024**3 for v in server["volumes"]]
            return {"rc": 0, "out": "\n".join(f"{s} disk" for s in sizes) + "\n67108864 rom"}
        if kind == "listening":
            return {
                "rc": 0,
                "out": "\n".join(
                    f"LISTEN 0 128 0.0.0.0:{p} 0.0.0.0:*"
                    for p in sorted(self.listening.get(component, ()))
                ),
            }
        if kind == "tcp":
            target = next(
                (
                    c
                    for c, ports in self.listening.items()
                    if row["port"] in ports and f"p={row['port']}\n" in row["script"]
                ),
                None,
            )
            if row["expect"] == "blocked":
                return {"rc": 0, "out": "timeout"}
            return {"rc": 0, "out": "open" if target else "refused"}
        if kind == "http":
            return {"rc": 0, "out": "200 0"}
        if kind == "isolation":
            return {"rc": 0, "out": "leaks=0"}
        if kind == "script":
            return {"rc": 0, "out": ""}
        raise AssertionError(kind)

    def console(self, server_id):
        server = self.servers[server_id]
        if not server["user_data"]:
            return self.console_text
        plan = plan_of(server["user_data"])
        lines = ["Rocky Linux 9", "DRIM-PROBE"]
        for row in plan["access"]:
            ok = self.reachable and self.key_accepted
            lines.append(
                "DRIM-CHECK "
                + json.dumps(
                    {
                        "i": row["i"],
                        "rc": 0 if ok else 1,
                        "out": "ok" if ok else ("auth" if self.reachable else "connect"),
                    }
                )
            )
        lines.append('DRIM-PHASE {"name":"access","seconds":3.5}')
        for number, phase in enumerate(plan["phases"]):
            for row in phase:
                if row["host"] and not (self.reachable and self.key_accepted):
                    lines.append(
                        "DRIM-CHECK " + json.dumps({"i": row["i"], "skipped": "no-access"})
                    )
                    continue
                lines.append("DRIM-CHECK " + json.dumps({"i": row["i"], **self._guest(row)}))
            lines.append(f'DRIM-PHASE {{"name":"phase-{number}","seconds":{number + 1}.0}}')
        lines.append("DRIM-DONE")
        return "\n".join(lines)

    def delete(self, kind, resource_id):
        self.deleted.append(resource_id)

    def find_project(self):
        return "fake-project-99"

    def leftovers(self):
        return {"servers": ["fake-server-9"], "volumes": ["fake-volume-8"]}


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
    boxes = []

    def sandbox_factory(operation):
        boxes.append(FakeSandbox(operation))
        if hasattr(setup_state, "configure"):
            setup_state.configure(boxes[-1])
        return boxes[-1]

    class setup_state:
        pass

    # A package to validate, made by a backup.
    backup = FakeWaldur(
        [{"uuid": TASK, "state": "PENDING", "last_seq": -1}], command("backup", TASK)
    )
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


def test_a_package_restores_into_a_new_tenant_and_passes_all_four_levels(setup):
    make, s3, boxes, stored, config = setup
    config.validation.guest_units = {"*": ["demo-listener"]}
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
        "guest-access db-1": "passed",
        "vm-running web-1": "passed",
        "guest-access web-1": "passed",
        "unit db-1 demo-listener": "passed",
        "disks db-1": "passed",
        "listening db-1:5432": "passed",
        "unit web-1 demo-listener": "passed",
        "disks web-1": "passed",
        "listening web-1:80": "passed",
        "tcp web-1 -> db-1:5432": "passed",
        "tcp db-1 -/-> web-1:22": "passed",
        "http dr-service -> web-1:80/health": "passed",
        "script db-1": "passed",
        "isolation web-1": "passed",
        "isolation db-1": "passed",
    }
    assert result["executed"] == 17
    assert result["tornDown"] is True
    vm_running = [c for c in result["checks"] if c["name"] == "vm-running db-1"][0]
    assert vm_running["modeAchieved"] == "preserve"
    box = boxes[0]
    # A project of its own, sized for the run, with a throwaway key.
    assert box.kinds[box.made[0]] == "project"
    assert box.quotas["instances"] == 2 + 1 + 2
    assert box.quotas["volumes"] == 3 + 2
    assert box.keys[0].startswith("ssh-ed25519 ")
    assert box.cidr == "10.90.0.0/24"
    assert {"start": "10.90.0.2", "end": "10.90.0.19"} in box.pools
    index = stored["index"]["artifacts"]
    raw_sizes = sorted(
        e["uncompressedSizeBytes"] for p, e in index.items() if p.endswith(("disk-0", "disk-1"))
    )
    assert sorted(box.uploaded.values()) == raw_sizes
    restored = [s for s in box.servers.values() if not s["user_data"]]
    assert restored[0]["name"].endswith("db-1")
    assert len(restored[0]["volumes"]) == 2
    assert all(s["key_name"] == box.made[1] for s in restored)
    # One probe, holding the run's private key, checks from the sources.
    probes = [s for s in box.servers.values() if s["user_data"]]
    assert len(probes) == 1
    assert "plan.json" in probes[0]["user_data"]
    plan = plan_of(probes[0]["user_data"])
    flow = [r for r in plan["phases"][1] if r["kind"] == "tcp" and r["expect"] == "reachable"][0]
    web_ip = [p[1] for p in box.ports.values() if p[0].endswith("web-1-0")][0]
    assert flow["host"] == web_ip  # run on web-1, the check's source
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


def test_the_manifest_is_checked_against_the_schema_and_can_fail(setup, tmp_path):
    make, _, _, _, config = setup
    schema = tmp_path / "schema.json"
    schema.write_text(json.dumps({"type": "object", "required": ["apiVersion", "spec"]}))
    config.schema_path = str(schema)
    agent, waldur = make()
    agent.poll()
    assert verdicts(waldur)["manifest-schema"] == "passed"
    schema.write_text(json.dumps({"type": "object", "required": ["notInTheManifest"]}))
    agent, waldur = make()
    agent.poll()
    assert verdicts(waldur)["manifest-schema"] == "failed"
    assert summary(waldur)["verdict"] == "failed"


def test_a_failing_application_check_fails_the_verdict_not_the_operation(setup):
    make, _, boxes, _, _ = setup

    def configure(box):
        box.answer = (
            lambda row, component: {"rc": 0, "out": "500 0"} if row["kind"] == "http" else None
        )

    agent, waldur = make(configure=configure)
    agent.poll()
    assert waldur.events[-1]["event"] == "completed"
    assert summary(waldur)["verdict"] == "failed"
    assert levels(waldur)["application"] == "failed"
    assert levels(waldur)["connectivity"] == "passed"
    assert sorted(boxes[0].deleted) == sorted(boxes[0].made)


def test_a_failing_script_check_fails(setup):
    make, _, _, _, _ = setup

    def configure(box):
        box.answer = (
            lambda row, component: {"rc": 1, "out": "sha256sum: WARNING"}
            if row["kind"] == "script"
            else None
        )

    agent, waldur = make(configure=configure)
    agent.poll()
    assert verdicts(waldur)["script db-1"] == "failed"


def test_a_negative_check_without_a_listener_is_inconclusive(setup):
    make, _, _, _, _ = setup

    def configure(box):
        box.listening["web-1"] = {80}  # nothing on 22

    agent, waldur = make(configure=configure)
    agent.poll()
    assert verdicts(waldur)["tcp db-1 -/-> web-1:22"] == "inconclusive"
    # 22 is only named by the negative: no listening verdict of its own.
    assert "listening web-1:22" not in verdicts(waldur)
    assert levels(waldur)["connectivity"] == "inconclusive"
    assert summary(waldur)["verdict"] == "inconclusive"
    assert waldur.events[-1]["event"] == "completed"


def test_a_negative_check_that_connects_fails(setup):
    make, _, _, _, _ = setup

    def configure(box):
        box.answer = (
            lambda row, component: {"rc": 0, "out": "open"} if row["kind"] == "tcp" else None
        )

    agent, waldur = make(configure=configure)
    agent.poll()
    assert verdicts(waldur)["tcp db-1 -/-> web-1:22"] == "failed"


def test_a_positive_check_to_a_closed_port_fails(setup):
    make, _, _, _, _ = setup

    def configure(box):
        box.listening["db-1"] = {22}

    agent, waldur = make(configure=configure)
    agent.poll()
    assert verdicts(waldur)["listening db-1:5432"] == "failed"
    assert verdicts(waldur)["tcp web-1 -> db-1:5432"] == "failed"


def test_a_guest_that_rejects_the_key_is_inconclusive(setup):
    make, _, _, _, _ = setup

    def configure(box):
        box.key_accepted = False

    agent, waldur = make(configure=configure)
    agent.poll()
    found = verdicts(waldur)
    assert found["guest-access db-1"] == "inconclusive"
    assert found["vm-running db-1"] == "passed"  # its console showed a login prompt
    assert found["disks db-1"] == "inconclusive"
    assert found["tcp web-1 -> db-1:5432"] == "inconclusive"
    assert found["http dr-service -> web-1:80/health"] == "passed"  # from the probe itself
    assert summary(waldur)["verdict"] == "inconclusive"
    reasons = [c for c in summary(waldur)["checks"] if c["name"] == "guest-access db-1"]
    assert reasons


def test_a_silent_console_is_settled_by_ssh(setup, monkeypatch):
    make, _, _, _, _ = setup
    monkeypatch.setattr(validate, "SILENT_CONSOLE_SECONDS", 0)
    monkeypatch.setattr(validate, "POLL_SECONDS", 0)

    def configure(box):
        box.console_text = ""

    agent, waldur = make(application=False, configure=configure)
    agent.poll()
    assert verdicts(waldur)["vm-running db-1"] == "passed"

    def unreachable(box):
        box.console_text = ""
        box.reachable = False

    agent, waldur = make(application=False, configure=unreachable)
    agent.poll()
    assert verdicts(waldur)["vm-running db-1"] == "inconclusive"


def test_a_missing_disk_and_an_inactive_unit_fail(setup):
    make, _, _, _, config = setup
    config.validation.guest_units = {"db-1": ["postgresql"]}

    def configure(box):
        def answer(row, component):
            if row["kind"] == "disks" and component == "db-1":
                return {"rc": 0, "out": "10737418240 disk\n67108864 rom"}
            if row["kind"] == "unit":
                return {"rc": 3, "out": "inactive"}
            return None

        box.answer = answer

    agent, waldur = make(configure=configure)
    agent.poll()
    found = verdicts(waldur)
    assert found["disks db-1"] == "failed"
    assert found["disks web-1"] == "passed"
    assert found["unit db-1 postgresql"] == "failed"
    assert levels(waldur)["infrastructure"] == "failed"


def test_a_restored_vm_reaching_outside_fails_isolation(setup):
    make, _, boxes, _, _ = setup

    def configure(box):
        box.answer = lambda row, component: (
            {"rc": 0, "out": "leaks=1"}
            if row["kind"] == "isolation" and component == "web-1"
            else None
        )

    agent, waldur = make(configure=configure)
    agent.poll()
    assert verdicts(waldur)["isolation web-1"] == "failed"
    assert verdicts(waldur)["isolation db-1"] == "passed"
    plan = plan_of([s for s in boxes[0].servers.values() if s["user_data"]][0]["user_data"])
    isolation = [r for r in plan["phases"][1] if r["kind"] == "isolation"][0]
    assert "1.1.1.1:443" in isolation["script"]


def test_a_mid_run_failure_tears_everything_down(setup):
    make, _, boxes, _, _ = setup

    def configure(box):
        box.fail_server_after = 1

    agent, waldur = make(configure=configure)
    agent.poll()
    assert waldur.events[-1] == {
        **waldur.events[-1],
        "event": "failed",
        "reasonCode": "internal-error",
    }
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
            assert event["stage"] in (
                "snapshot",
                "artifact-capture",
                "upload",
                "restore",
                "verify",
                "cleanup",
            )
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
            )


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
    # A backup still being written: no index yet, so not a candidate.
    s3.objects["sys/2999-01-01T00-00-00Z/snapshots/vm/db-1/disk-0"] = b"partial"
    agent, waldur = make()
    agent.poll()
    assert summary(waldur)["revision"] == stored["revision"]
    agent, waldur = make(parameters={"revision": "2001-01-01T00-00-00Z"})
    agent.poll()
    assert waldur.events[-1]["reasonCode"] == "precondition-failed"


def test_cleanup_deletes_what_a_dead_run_left(setup):
    make, _, boxes, _, _ = setup
    agent, _ = make()
    # The run's own project, found by name and marker, goes with its contents.
    assert agent.cleanup(VALIDATE_TASK) == {}
    assert boxes[0].deleted == ["fake-project-99"]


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


def test_an_upload_that_breaks_off_is_retried_from_the_store(setup, monkeypatch):
    make, _, boxes, _, _ = setup
    monkeypatch.setattr(validate_module, "UPLOAD_RETRY_SECONDS", 0)

    def configure(box):
        box.break_uploads = 2  # the first two uploads break off

    agent, waldur = make(configure=configure)
    agent.poll()
    assert summary(waldur)["verdict"] == "passed"
    box = boxes[-1]
    # The broken images were deleted at once; every disk landed in full.
    broken = [i for i in box.made if i.startswith("fake-image") and i not in box.uploaded]
    assert len(broken) == 2
    assert set(broken) <= set(box.deleted)


def test_an_upload_that_keeps_breaking_off_fails_the_run_and_tears_down(setup, monkeypatch):
    make, _, boxes, _, _ = setup
    monkeypatch.setattr(validate_module, "UPLOAD_RETRY_SECONDS", 0)

    def configure(box):
        box.break_uploads = 99

    agent, waldur = make(configure=configure)
    agent.poll()
    assert waldur.events[-1]["event"] == "failed"
    box = boxes[-1]
    assert sorted(box.deleted) == sorted(box.made)


HOSTILE = ("reboot", "$(id)", "`id`", ";id", "|id", "&&id")


@pytest.mark.parametrize(
    "value",
    [
        "fe80::1%eth0",
        "fe80::1%$(id)",
        "1.2.3.4;id",
        " 1.2.3.4",
        "1.2.3.4\nid",
        "-oProxyCommand=id",
        "::ffff:1.2.3.4%x",
    ],
)
def test_only_plain_ip_literals_count_as_addresses(value):
    assert validate._address(value) is None
    with pytest.raises(ValueError):
        validate.tcp_script(value, 22, 1)


def test_script_builders_refuse_hostile_ports_and_paths():
    with pytest.raises(ValueError):
        validate.tcp_script("10.0.0.1", "22;id", 1)
    with pytest.raises(ValueError):
        validate.http_script("10.0.0.1", 80, "/x';id;'", 200, 1)
    with pytest.raises(ValueError):
        validate.isolation_script(["10.0.0.1"], ["10.0.0.1:53;id"])
    assert "[fe80::1]" in validate.http_script("fe80::1", 80, "/", 200, 1)


def test_hostile_manifest_values_never_reach_a_script(setup):
    import subprocess
    import time

    make, s3, boxes, _, config = setup
    config.validation.isolation_targets = ["1.1.1.1:443", "8.8.8.8:53;reboot", "$(id):1"]

    def hostile(command):
        for component in command["manifest"]["spec"]["components"]:
            topology = component["topology"]
            topology["interfaces"][0]["floatingIps"] = [
                "1.2.3.4;reboot",
                "fe80::1%`id`",
                "192.0.2.7",
            ]
            topology["networks"][0]["gateway"] = "10.90.0.1$(id)"
        levels = command["manifest"]["spec"]["validation"]["levels"]
        levels[2]["checks"].append(
            {"type": "tcp", "from": "web-1", "target": "db-1:5432;id", "expect": "reachable"}
        )
        levels[3]["checks"].append(
            {"type": "http", "target": "web-1:80/x';reboot;'", "expectStatus": 200}
        )
        return command

    time.sleep(1.1)  # a newer revision than the fixture's
    backup = FakeWaldur(
        [{"uuid": TASK, "state": "PENDING", "last_seq": -1}], hostile(command("backup", TASK))
    )
    agent_module.Agent(config, backup, FakeCloud, lambda *a: s3).poll()
    assert backup.events[-1]["event"] == "completed"
    agent, waldur = make()
    waldur._command = hostile(waldur._command)
    agent.poll()
    assert waldur.events[-1]["event"] == "completed"
    probe = [s for s in boxes[-1].servers.values() if s["user_data"]][0]
    plan = plan_of(probe["user_data"])
    scripts = [r["script"] for r in plan["access"] + plan["phases"][0] + plan["phases"][1]]
    isolation = [s for s in scripts if "leaks" in s][0]
    assert "for a in 192.0.2.7; do" in isolation  # the plain one stays
    for script in scripts:
        if "pg_isready" in script:  # the policy's own script check
            continue
        for bad in HOSTILE:
            assert bad not in script, (bad, script)
        assert subprocess.run(["bash", "-n"], input=script.encode(), check=False).returncode == 0


@pytest.mark.parametrize(
    "revision", ["../../other-system/2026-01-01T00-00-00Z", "2026-01-01T00-00-00Z/../x", "latest"]
)
def test_a_revision_that_is_not_a_timestamp_is_refused(setup, revision):
    make, s3, boxes, _, _ = setup
    read = []
    original = s3.get_object
    s3.get_object = lambda Bucket, Key: read.append(Key) or original(Bucket, Key)
    agent, waldur = make(parameters={"revision": revision})
    agent.poll()
    assert waldur.events[-1]["reasonCode"] == "precondition-failed"
    assert read == [] and boxes[-1].made == []


def test_an_index_naming_a_path_outside_the_package_restores_nothing(setup):
    make, s3, boxes, stored, _ = setup
    key = f"sys/{stored['revision']}/index.json"
    index = json.loads(s3.objects[key])
    index["artifacts"]["../../other-system/secret"] = {
        "sizeBytes": 1,
        "sha256": "0" * 64,
        "compression": "none",
    }
    s3.objects[key] = json.dumps(index).encode()
    read = []
    original = s3.get_object
    s3.get_object = lambda Bucket, Key: read.append(Key) or original(Bucket, Key)
    agent, waldur = make()
    agent.poll()
    assert summary(waldur)["verdict"] == "failed"
    assert levels(waldur)["package"] == "failed"
    assert not [k for k in read if ".." in k]
    assert not [m for m in boxes[-1].made if boxes[-1].kinds[m] in ("volume", "server")]
    assert ".." not in json.dumps(waldur.events)


def test_the_reader_lists_and_reads_only_valid_names():
    from waldur_drim_agent import package

    s3 = ReadableS3()
    s3.objects["sys/2026-01-01T00-00-00Z/index.json"] = b"{}"
    s3.objects["sys/..%2fx/index.json"] = b"{}"
    s3.objects["sys/not-a-revision/index.json"] = b"{}"
    reader = package.PackageReader(s3, "b", "sys")
    assert reader.revisions() == ["2026-01-01T00-00-00Z"]
    for revision, path in [
        ("../x", "index.json"),
        ("2026-01-01T00-00-00Z", "../index.json"),
        ("2026-01-01T00-00-00Z", "/etc/passwd"),
        ("2026-01-01T00-00-00Z", "a//b"),
    ]:
        with pytest.raises(ValueError):
            reader.key(revision, path)
    with pytest.raises(ValueError):
        package.PackageReader(s3, "b", "../sys")


def test_the_schema_check_uses_the_configured_schema_not_the_packages(setup, tmp_path):
    import time

    make, s3, _, _, config = setup
    permissive = tmp_path / "permissive.json"
    permissive.write_text(json.dumps({"type": "object"}))
    config.schema_path = str(permissive)
    time.sleep(1.1)  # a newer revision, shipping the permissive schema
    backup = FakeWaldur(
        [{"uuid": TASK, "state": "PENDING", "last_seq": -1}], command("backup", TASK)
    )
    agent_module.Agent(config, backup, FakeCloud, lambda *a: s3).poll()
    revision = backup.events[-2]["revision"]
    assert f"sys/{revision}/representation-info/drim-schema-v1beta1.json" in s3.objects
    strict = tmp_path / "strict.json"
    strict.write_text(json.dumps({"type": "object", "required": ["notInTheManifest"]}))
    config.schema_path = str(strict)
    agent, waldur = make()
    agent.poll()
    assert verdicts(waldur)["manifest-schema"] == "failed"
    config.schema_path = None
    agent, waldur = make()
    agent.poll()
    assert verdicts(waldur)["manifest-schema"] == "skipped"


def test_print_fingerprint_shows_the_key_to_register_without_contacting_waldur(
    key_path, tmp_path, capsys, monkeypatch
):
    import yaml

    def no_waldur(*args, **kwargs):
        raise AssertionError("no Waldur client may be made")

    monkeypatch.setattr(agent_module.api_module, "WaldurDR", no_waldur)
    path = tmp_path / "agent.yaml"
    path.write_text(
        yaml.safe_dump(
            {
                "waldur_api_url": "http://waldur/api/",
                "waldur_api_token": "t",
                "stores": [],
                "signing_key_path": key_path,
            }
        )
    )
    assert agent_module.main(["-c", str(path), "--print-fingerprint"]) == 0
    out = capsys.readouterr().out.splitlines()
    signer = signing.Signer.load(key_path)
    assert out[0] == signer.fingerprint() and out[0].startswith("SHA256:")
    assert "BEGIN PUBLIC KEY" in out[1]
    path.write_text(
        yaml.safe_dump({"waldur_api_url": "http://w/", "waldur_api_token": "t", "stores": []})
    )
    assert agent_module.main(["-c", str(path), "--print-fingerprint"]) == 2


def test_a_port_the_source_left_unfiltered_keeps_port_security_with_an_open_group(setup):
    import time

    make, s3, boxes, _, config = setup
    cmd = command("backup", TASK)
    cmd["manifest"]["spec"]["components"][0]["topology"]["interfaces"][0]["portSecurity"] = False
    time.sleep(1.1)
    backup = FakeWaldur([{"uuid": TASK, "state": "PENDING", "last_seq": -1}], cmd)
    agent_module.Agent(config, backup, FakeCloud, lambda *a: s3).poll()

    def configure(box):
        box.port_security = {}
        original = box.create_port

        def create_port(name, network_id, subnet_id, address, groups, port_security=True):
            port, ip = original(name, network_id, subnet_id, address, groups, port_security)
            box.port_security[name] = (port_security, list(groups))
            return port, ip

        box.create_port = create_port

    agent, waldur = make(configure=configure)
    agent.poll()
    assert waldur.events[-1]["event"] == "completed"
    box = boxes[-1]
    assert all(on for on, _ in box.port_security.values())
    web = next(v for k, v in box.port_security.items() if k.endswith("web-1-0"))
    open_group = web[1][0]
    rules = [r for g, r in box.rules if g == open_group]
    assert {(r["direction"], r["ethertype"]) for r in rules} == {
        ("ingress", "IPv4"),
        ("ingress", "IPv6"),
        ("egress", "IPv4"),
        ("egress", "IPv6"),
    }
    assert all(set(r) == {"direction", "ethertype"} for r in rules)


def test_a_copy_of_another_revision_fails_its_identity(setup):
    make, s3, boxes, stored, _ = setup
    old = f"sys/{stored['revision']}/"
    for key in [k for k in s3.objects if k.startswith(old)]:
        s3.objects["sys/2027-01-01T00-00-00Z/" + key[len(old) :]] = s3.objects[key]
    agent, waldur = make(
        parameters={"revision": "2027-01-01T00-00-00Z", "indexChecksum": stored["indexChecksum"]}
    )
    agent.poll()
    assert verdicts(waldur)["index-checksum"] == "passed"
    assert verdicts(waldur)["index-identity"] == "failed"
    assert summary(waldur)["verdict"] == "failed"
    assert not [m for m in boxes[-1].made if boxes[-1].kinds[m] in ("volume", "server", "image")]
