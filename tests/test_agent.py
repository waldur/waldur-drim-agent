import gzip
import hashlib
import io
import json

import httpx
import pytest
import yaml

from waldur_drim_agent import agent as agent_module
from waldur_drim_agent import api as api_module
from waldur_drim_agent import cloud as cloud_module
from waldur_drim_agent.config import AgentConfig, OpenStackConfig, RbdConfig, StoreConfig

TASK = "0123456789abcdef0123456789abcdef"
# Cinder ids, as the rbd command line requires.
VOL_WEB = "11111111-1111-4111-8111-111111111111"
VOL_DB_ROOT = "22222222-2222-4222-8222-222222222222"
VOL_DB_DATA = "33333333-3333-4333-8333-333333333333"
SNAPSHOT_IDS = [f"aaaaaaa{n}-aaaa-4aaa-8aaa-aaaaaaaaaaaa" for n in range(1, 10)]


def rbd_command():
    cmd = command()
    ids = {"vol-web": VOL_WEB, "vol-db-root": VOL_DB_ROOT, "vol-db-data": VOL_DB_DATA}
    for component in cmd["manifest"]["spec"]["components"]:
        for volume in component["source"]["volumes"]:
            volume["id"] = ids[volume["id"]]
    return cmd


def component(name, boot_order, volumes, requested="crash"):
    return {
        "name": name,
        "type": "vm",
        "disks": [
            {"name": "root" if i == 0 else f"data-{i - 1}", "role": "system" if i == 0 else "data"}
            for i in range(len(volumes))
        ],
        "source": {
            "platform": "openstack",
            "serverId": f"server-{name}",
            "volumes": [{"id": v, "disk": f"d{i}"} for i, v in enumerate(volumes)],
        },
        "restore": {"bootOrder": boot_order},
        "consistency": {"requested": requested},
    }


def command(requested="crash", operation="backup"):
    return {
        "protocolVersion": "1.0",
        "taskId": TASK,
        "infosystemId": "sys",
        "operation": operation,
        "parameters": {},
        "state": "RUNNING",
        "store": {
            "uuid": "st1",
            "name": "Lab",
            "endpoint": "http://far:3900",
            "region": "garage",
            "bucket": "drim-packages",
            "encryption": "none",
        },
        "manifest": {
            "apiVersion": "drim.io/v1beta1",
            "metadata": {"id": "sys"},
            "spec": {
                "components": [
                    component("web-1", 20, ["vol-web"], requested),
                    component("db-1", 10, ["vol-db-root", "vol-db-data"], requested),
                ]
            },
        },
    }


class FakeWaldur:
    def __init__(self, operations, command):
        self.operations = operations
        self._command = command
        self.events = []
        self.abort_after_commands = None
        self.command_reads = 0

    def pending(self):
        return self.operations

    def command(self, uuid):
        self.command_reads += 1
        result = json.loads(json.dumps(self._command))
        if self.abort_after_commands and self.command_reads > self.abort_after_commands:
            result["parameters"]["abortRequested"] = True
        return result

    def post_event(self, uuid, payload):
        self.events.append(payload)
        return {"applied": True}


class FakeS3:
    def __init__(self):
        self.objects, self.uploads = {}, {}
        self.endpoint = None
        # A store without SSE-KMS takes the request and ignores it.
        self.sse_kms = True
        self.encryption_asked = {}

    def _encrypt(self, key, sse):
        self.encryption_asked[key] = sse
        if sse and self.sse_kms:
            return {"ServerSideEncryption": sse["ServerSideEncryption"]}
        return {}

    def create_multipart_upload(self, Bucket, Key, ContentType=None, **sse):
        upload_id = f"u{len(self.uploads)}-{Key}"
        self.uploads[upload_id] = (Key, {})
        return {"UploadId": upload_id, **self._encrypt(Key, sse)}

    def upload_part(self, Bucket, Key, UploadId, PartNumber, Body):
        self.uploads[UploadId][1][PartNumber] = Body
        return {"ETag": f"e{PartNumber}"}

    def complete_multipart_upload(self, Bucket, Key, UploadId, MultipartUpload):
        key, parts = self.uploads.pop(UploadId)
        self.objects[key] = b"".join(parts[n] for n in sorted(parts))

    def abort_multipart_upload(self, Bucket, Key, UploadId):
        self.uploads.pop(UploadId, None)

    def put_object(self, Bucket, Key, Body, ContentType=None, **sse):
        self.objects[Key] = Body
        return self._encrypt(Key, sse)

    def delete_object(self, Bucket, Key):
        self.objects.pop(Key, None)


class FakeCloud:
    def __init__(self, name):
        self.name = name
        self.made, self.deleted = [], []
        self.stopped, self.started = [], []
        self.fail_download = False
        self.counter = 0
        self.foreign = set()  # ids that belong to another project

    def volume_project(self, volume_id):
        return "p-other" if volume_id in self.foreign else "p-sys"

    def server_project(self, server_id):
        return "p-other" if server_id in self.foreign else "p-sys"

    def _id(self, kind):
        self.counter += 1
        value = f"{kind}-{self.counter}"
        if kind == "snapshot":
            value = SNAPSHOT_IDS[self.counter - 1]
        self.made.append(value)
        return value

    def snapshot(self, volume_id, name):
        return self._id("snapshot")

    def wait_snapshot(self, snapshot_id):
        pass

    def snapshot_size_bytes(self, snapshot_id):
        return 8192

    def volume_from_snapshot(self, snapshot_id, name):
        return self._id("volume")

    def upload_to_image(self, volume_id, name):
        return self._id("image")

    def image_chunks(self, image_id):
        if self.fail_download:
            raise RuntimeError("glance went away")
        yield b"\x00" * 4096
        yield f"disk of {image_id}".encode()

    def delete_image(self, image_id):
        self.deleted.append(image_id)

    def delete_volume(self, volume_id):
        self.deleted.append(volume_id)

    def delete_snapshot(self, snapshot_id):
        self.deleted.append(snapshot_id)

    def stop(self, server_id):
        self.stopped.append(server_id)

    def start(self, server_id):
        self.started.append(server_id)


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
                endpoint="http://127.0.0.1:3900",
                waldur_endpoint="http://far:3900",
                access_key="k",
                secret_key="s",
            )
        ],
    )
    s3, clouds, s3_args = FakeS3(), [], []

    def s3_factory(*args):
        s3_args.append(args)
        return s3

    def cloud_factory(name):
        clouds.append(FakeCloud(name))
        return clouds[-1]

    def make(cmd=None, operations=None, rbd=None):
        config.rbd = rbd
        waldur = FakeWaldur(
            operations
            if operations is not None
            else [{"uuid": TASK, "state": "PENDING", "last_seq": -1}],
            cmd or command(),
        )
        return (
            agent_module.Agent(config, waldur, cloud_factory, s3_factory),
            waldur,
        )

    return make, s3, clouds, s3_args


def events(waldur):
    return [e["event"] for e in waldur.events]


def test_a_backup_stores_a_verifiable_package_and_reports_it(setup):
    make, s3, clouds, s3_args = setup
    agent, waldur = make()
    assert agent.poll() == 1
    assert events(waldur)[:2] == ["accepted", "started"]
    assert events(waldur)[-2:] == ["package-stored", "completed"]
    assert [e["seq"] for e in waldur.events] == list(range(len(waldur.events)))
    assert all(e["taskId"] == TASK for e in waldur.events)
    # The configured endpoint wins over the one Waldur names.
    assert s3_args[0][0] == "http://127.0.0.1:3900"
    stored = waldur.events[-2]
    prefix = f"sys/{stored['revision']}/"
    index = json.loads(s3.objects[prefix + "index.json"])
    assert index == stored["index"]
    assert stored["indexChecksum"] == hashlib.sha256(s3.objects[prefix + "index.json"]).hexdigest()
    for path, entry in index["artifacts"].items():
        data = s3.objects[prefix + path]
        assert hashlib.sha256(data).hexdigest() == entry["sha256"], path
        assert len(data) == entry["sizeBytes"], path
    disk = index["artifacts"]["snapshots/vm/db-1/disk-1"]
    raw = gzip.decompress(s3.objects[prefix + "snapshots/vm/db-1/disk-1"])
    assert hashlib.sha256(raw).hexdigest() == disk["uncompressedSha256"]
    meta = json.loads(s3.objects[prefix + "snapshots/vm/db-1/disk-1.meta.json"])
    assert meta["source"]["volumeId"] == "vol-db-data"
    manifest = yaml.safe_load(s3.objects[prefix + "manifest.yaml"])
    assert manifest["spec"]["components"][0]["consistency"]["method"] == "independent-snapshots"
    assert stored["consistency"]["db-1"]["achieved"] == "crash"
    # Three disks: a snapshot, volume and image each, all deleted.
    cloud = clouds[0]
    assert cloud.name == "overcloud"
    assert len(cloud.made) == 9
    assert sorted(cloud.deleted) == sorted(cloud.made)


def test_quiesced_powers_off_and_starts_in_boot_order(setup):
    make, _, clouds, _ = setup
    agent, waldur = make(command(requested="quiesced"))
    agent.poll()
    assert events(waldur)[-1] == "completed"
    assert clouds[0].started == ["server-db-1", "server-web-1"]
    assert waldur.events[-2]["consistency"]["web-1"] == {
        "requested": "quiesced",
        "achieved": "quiesced",
        "method": "vm-poweroff",
    }


def test_temporaries_are_deleted_when_the_capture_fails(setup, monkeypatch):
    make, s3, clouds, _ = setup
    monkeypatch.setattr(FakeCloud, "image_chunks", lambda self, image: iter_fail())
    agent, waldur = make()
    agent.poll()
    assert waldur.events[-1] == {
        **waldur.events[-1],
        "event": "failed",
        "reasonCode": "internal-error",
    }
    assert sorted(clouds[0].deleted) == sorted(clouds[0].made)
    assert s3.uploads == {}


def iter_fail():
    raise RuntimeError("glance went away")
    yield b""  # pragma: no cover


def test_an_abort_stops_before_the_next_disk(setup):
    make, _, clouds, _ = setup
    agent, waldur = make()
    waldur.abort_after_commands = 2  # the run's own read, then the first check
    agent.poll()
    assert events(waldur)[-1] == "aborted"
    assert sorted(clouds[0].deleted) == sorted(clouds[0].made)


def test_a_store_without_credentials_fails_the_precondition(setup):
    make, _, clouds, _ = setup
    cmd = command()
    cmd["store"] = {**cmd["store"], "uuid": "other", "bucket": "elsewhere"}
    agent, waldur = make(cmd)
    agent.poll()
    assert waldur.events[-1]["reasonCode"] == "precondition-failed"
    assert clouds == []


def test_a_store_asking_for_client_side_encryption_is_refused(setup):
    make, s3, clouds, _ = setup
    cmd = command()
    cmd["store"] = {**cmd["store"], "encryption": "client-side"}
    agent, waldur = make(cmd)
    agent.poll()
    event = waldur.events[-1]
    assert event["reasonCode"] == "precondition-failed"
    assert event["detail"]["cause"] == "unsupported-operation"
    # Refused before the cloud or the store was touched.
    assert clouds == []
    assert s3.objects == {}


@pytest.mark.parametrize(
    ("setting", "recorded"), [("sse-kms", "sse-kms"), ("none", "none"), (None, "none")]
)
def test_a_package_records_only_the_encryption_that_holds(setup, setting, recorded):
    make, s3, _, _ = setup
    cmd = command()
    cmd["store"] = {**cmd["store"], "encryption": setting}
    agent, waldur = make(cmd)
    agent.poll()
    assert events(waldur)[-1] == "completed"
    stored = waldur.events[-2]
    index = json.loads(s3.objects[f"sys/{stored['revision']}/index.json"])
    assert index["encryption"] == {"mode": recorded}


def test_sse_kms_is_asked_for_on_every_object(setup):
    make, s3, _, _ = setup
    cmd = command()
    cmd["store"] = {**cmd["store"], "encryption": "sse-kms"}
    agent, waldur = make(cmd)
    agent.config.stores[0] = agent.config.stores[0].model_copy(update={"kms_key_id": "key-1"})
    agent.poll()
    assert events(waldur)[-1] == "completed"
    assert s3.objects
    assert set(s3.encryption_asked) == set(s3.objects)
    assert all(
        sse == {"ServerSideEncryption": "aws:kms", "SSEKMSKeyId": "key-1"}
        for sse in s3.encryption_asked.values()
    )


def test_a_store_that_does_not_confirm_sse_kms_fails_the_backup(setup):
    make, s3, clouds, _ = setup
    s3.sse_kms = False
    cmd = command()
    cmd["store"] = {**cmd["store"], "encryption": "sse-kms"}
    agent, waldur = make(cmd)
    agent.poll()
    event = waldur.events[-1]
    assert event["reasonCode"] == "precondition-failed"
    assert event["detail"]["cause"] == "unsupported-operation"
    # No plain text is left behind, and nothing in the cloud either.
    assert s3.objects == {}
    assert s3.uploads == {}
    assert all(sorted(c.made) == sorted(c.deleted) for c in clouds)


def test_without_sse_kms_nothing_is_asked_of_the_store(setup):
    make, s3, _, _ = setup
    agent, waldur = make()
    agent.poll()
    assert events(waldur)[-1] == "completed"
    assert not any(s3.encryption_asked.values())


def test_other_operations_are_refused(setup):
    make, _, _, _ = setup
    agent, waldur = make(command(operation="restore"))
    agent.poll()
    assert waldur.events[-1]["reasonCode"] == "precondition-failed"


def test_an_operation_running_before_a_restart_is_failed(setup):
    make, _, clouds, _ = setup
    agent, waldur = make(operations=[{"uuid": TASK, "state": "RUNNING", "last_seq": 4}])
    agent.poll()
    assert waldur.events == [{**waldur.events[0], "event": "aborted", "seq": 5}]
    assert waldur.events[0]["detail"]["cause"] == "interrupted"
    assert waldur.events[0]["detail"]["incident"].startswith(TASK[:8] + "-")
    assert clouds == []


def test_cloud_waits_fail_on_an_error_status():
    with pytest.raises(RuntimeError):
        cloud_module.Cloud._wait(lambda: "error", ("available",), 10, "volume v")


def test_progress_says_which_disk_and_how_far(setup):
    make, _, _, _ = setup
    agent, waldur = make()
    agent.poll()
    details = [e["detail"] for e in waldur.events if e["event"] == "progress" and "detail" in e]
    # Disks interleave when exported in parallel; each one's own steps are in order.
    for path in (
        "snapshots/vm/web-1/disk-0",
        "snapshots/vm/db-1/disk-0",
        "snapshots/vm/db-1/disk-1",
    ):
        assert [d["step"] for d in details if d.get("artifact") == path] == [
            "preparing",
            "reading",
            "stored",
        ]
    stored = [d for d in details if d["step"] == "stored"]
    assert [d["itemsDone"] for d in stored] == [1, 2, 3]
    assert all(d["itemsTotal"] == 3 for d in stored)
    assert details[-1] == {"step": "finalizing", "itemsDone": 3, "itemsTotal": 3}
    percents = [e["progressPercent"] for e in waldur.events if "progressPercent" in e]
    assert percents == sorted(percents)
    assert [e["seq"] for e in waldur.events] == list(range(len(waldur.events)))


def test_disks_are_exported_at_once_up_to_the_limit(setup, monkeypatch):
    make, _, _, _ = setup
    import threading

    together = threading.Barrier(3, timeout=5)
    original = FakeCloud.image_chunks

    def chunks(self, image_id):
        together.wait()  # all three disks must be reading at the same time
        yield from original(self, image_id)

    monkeypatch.setattr(FakeCloud, "image_chunks", chunks)
    agent, waldur = make()
    agent.poll()
    assert events(waldur)[-1] == "completed"


def test_one_disk_at_a_time_when_configured(setup):
    make, _, _, _ = setup
    agent, waldur = make()
    agent.config.parallel_disks = 1
    agent.poll()
    details = [e["detail"] for e in waldur.events if "detail" in e and "artifact" in e["detail"]]
    paths = [d["artifact"] for d in details]
    # Strictly one after another: each disk's events form one block.
    blocks = [p for i, p in enumerate(paths) if i == 0 or paths[i - 1] != p]
    assert len(blocks) == 3


class FakeProcess:
    calls: list = []

    def __init__(self, argv, stdout=None, stderr=None, fail=False):
        FakeProcess.calls.append(argv)
        spec = argv[-2]
        data = b"" if fail else (("rbd:" + spec).encode() * 100)
        self.stdout = io.BytesIO(data)
        self.stderr = io.BytesIO(b"rbd: error opening image" if fail else b"")
        self.code = 1 if fail else 0

    def wait(self):
        return self.code

    def kill(self):
        pass


def test_rbd_reads_the_cinder_snapshot_without_temporaries(setup, monkeypatch):
    make, s3, clouds, _ = setup
    FakeProcess.calls = []
    monkeypatch.setattr(cloud_module.subprocess, "Popen", FakeProcess)
    agent, waldur = make(
        rbd_command(), rbd=RbdConfig(pool="volumes", command=["ssh", "ctrl", "rbd"], mode="export")
    )
    agent.poll()
    assert events(waldur)[-1] == "completed"
    # Disks are read in parallel, so the exports start in any order.
    assert [
        "ssh",
        "ctrl",
        "rbd",
        "export",
        "--no-progress",
        f"volumes/volume-{VOL_WEB}@snapshot-{SNAPSHOT_IDS[0]}",
        "-",
    ] in FakeProcess.calls
    # Only the snapshots were made, and deleted.
    cloud = clouds[0]
    assert cloud.made == SNAPSHOT_IDS[:3]
    assert sorted(cloud.deleted) == sorted(cloud.made)
    stored = waldur.events[-2]
    assert stored["capture"]["method"] == "rbd-export"
    prefix = f"sys/{stored['revision']}/"
    raw = gzip.decompress(s3.objects[prefix + "snapshots/vm/db-1/disk-1"])
    assert raw == f"rbd:volumes/volume-{VOL_DB_DATA}@snapshot-{SNAPSHOT_IDS[2]}".encode() * 100
    steps = {e["detail"]["step"] for e in waldur.events if "detail" in e}
    assert "preparing" not in steps


def test_rbd_diff_is_the_default_and_stores_raw(setup, monkeypatch):
    make, s3, _, _ = setup
    payload = b"allocated" * 1000

    class DiffProcess(FakeProcess):
        def __init__(self, argv, **kw):
            super().__init__(argv)
            stream = bytearray(b"rbd diff v1\n")
            stream += b"s" + (8192 * 4).to_bytes(8, "little")
            stream += (
                b"w" + (8192).to_bytes(8, "little") + len(payload).to_bytes(8, "little") + payload
            )
            stream += b"e"
            self.stdout = io.BytesIO(bytes(stream))

    FakeProcess.calls = []
    monkeypatch.setattr(cloud_module.subprocess, "Popen", DiffProcess)
    agent, waldur = make(rbd_command(), rbd=RbdConfig(command=["rbd"]))
    agent.poll()
    assert events(waldur)[-1] == "completed"
    assert FakeProcess.calls[0][1] == "export-diff"
    stored = waldur.events[-2]
    assert stored["capture"]["method"] == "rbd-export-diff"
    raw = gzip.decompress(s3.objects[f"sys/{stored['revision']}/snapshots/vm/web-1/disk-0"])
    assert raw == bytes(8192) + payload + bytes(8192 * 4 - 8192 - len(payload))


def test_a_failed_rbd_export_fails_the_operation_and_cleans_up(setup, monkeypatch):
    make, s3, clouds, _ = setup
    monkeypatch.setattr(
        cloud_module.subprocess, "Popen", lambda argv, **kw: FakeProcess(argv, fail=True)
    )
    agent, waldur = make(rbd_command(), rbd=RbdConfig(command=["rbd"], mode="export"))
    agent.poll()
    assert waldur.events[-1]["reasonCode"] == "internal-error"
    assert sorted(clouds[0].deleted) == sorted(clouds[0].made)
    assert s3.uploads == {}


def test_posting_an_event_is_retried_until_waldur_answers(monkeypatch):
    answers = [
        httpx.ConnectError("down"),
        httpx.Response(502),
        httpx.Response(200, json={"applied": True}),
    ]

    def handler(request):
        answer = answers.pop(0)
        if isinstance(answer, Exception):
            raise answer
        return answer

    monkeypatch.setattr(api_module.time, "sleep", lambda seconds: None)
    api = api_module.WaldurDR("http://waldur/api/", "t")
    api.client = httpx.Client(base_url="http://waldur/api/", transport=httpx.MockTransport(handler))
    assert api.post_event(TASK, {"seq": 0, "event": "accepted"}) == {"applied": True}
    assert answers == []


def test_a_refused_event_is_not_retried(monkeypatch):
    calls = []

    def handler(request):
        calls.append(request)
        return httpx.Response(400, json={"seq": "bad"})

    api = api_module.WaldurDR("http://waldur/api/", "t")
    api.client = httpx.Client(base_url="http://waldur/api/", transport=httpx.MockTransport(handler))
    with pytest.raises(httpx.HTTPStatusError):
        api.post_event(TASK, {"seq": 0, "event": "accepted"})
    assert len(calls) == 1


def test_a_personal_access_token_is_sent_as_bearer():
    assert api_module.authorization("w_1767225600_abc") == "Bearer w_1767225600_abc"
    assert api_module.authorization("0123456789abcdef") == "Token 0123456789abcdef"


@pytest.mark.parametrize(
    "change",
    [
        {"bucket": "someone-elses"},  # matched by uuid, another bucket
        {"endpoint": "http://attacker.example:9000"},
    ],
)
def test_a_command_naming_another_bucket_or_endpoint_is_refused(setup, change):
    make, s3, clouds, s3_args = setup
    cmd = command()
    cmd["store"] = {**cmd["store"], **change}
    agent, waldur = make(cmd)
    agent.poll()
    assert waldur.events[-1]["reasonCode"] == "precondition-failed"
    assert s3_args == [] and clouds == [] and s3.objects == {}


def test_a_store_without_a_configured_endpoint_is_refused(setup):
    make, _, clouds, s3_args = setup
    agent, waldur = make()
    agent.config.stores[0] = agent.config.stores[0].model_copy(update={"endpoint": None})
    agent.poll()
    assert waldur.events[-1]["reasonCode"] == "precondition-failed"
    assert s3_args == [] and clouds == []


@pytest.mark.parametrize("foreign", ["vol-db-data", "server-web-1"])
def test_a_volume_or_server_of_another_project_is_refused_untouched(setup, foreign):
    make, s3, clouds, _ = setup

    def cloud_factory(name):
        clouds.append(FakeCloud(name))
        clouds[-1].foreign.add(foreign)
        return clouds[-1]

    agent, waldur = make(command(requested="quiesced"))
    agent.cloud_factory = cloud_factory
    agent.poll()
    assert waldur.events[-1]["reasonCode"] == "precondition-failed"
    cloud = clouds[0]
    assert cloud.made == [] and cloud.stopped == [] and cloud.started == []
    assert s3.objects == {}


def test_without_allowed_projects_backups_are_refused(setup):
    make, _, clouds, _ = setup
    agent, waldur = make()
    agent.config.openstack.allowed_projects = []
    agent.poll()
    assert waldur.events[-1]["reasonCode"] == "precondition-failed"
    assert clouds[0].made == []


@pytest.mark.parametrize(
    "hostile",
    ["vol;touch /tmp/pwned", "$(reboot)", "11111111-1111-4111-8111-111111111111 x", "../../etc"],
)
def test_a_hostile_volume_id_never_reaches_rbd(setup, monkeypatch, hostile):
    make, _, clouds, _ = setup
    FakeProcess.calls = []
    monkeypatch.setattr(cloud_module.subprocess, "Popen", FakeProcess)
    cmd = rbd_command()
    cmd["manifest"]["spec"]["components"][0]["source"]["volumes"][0]["id"] = hostile
    agent, waldur = make(cmd, rbd=RbdConfig(command=["ssh", "ceph", "rbd"]))
    agent.poll()
    assert waldur.events[-1]["reasonCode"] == "precondition-failed"
    assert FakeProcess.calls == [] and clouds[0].made == []


def test_rbd_arguments_stay_one_shell_token():
    import shlex

    reader = cloud_module.RbdReader("volumes", ["ssh", "ceph", "rbd"])
    argv = reader.argv(VOL_WEB, SNAPSHOT_IDS[0])
    remote = " ".join(argv[2:])  # what ssh hands the remote shell
    assert shlex.split(remote) == [
        "rbd",
        "export-diff",
        "--no-progress",
        f"volumes/volume-{VOL_WEB}@snapshot-{SNAPSHOT_IDS[0]}",
        "-",
    ]
    for bad in ("x; id", "$(id)", "a b"):
        with pytest.raises(ValueError):
            reader.argv(bad, SNAPSHOT_IDS[0])
        with pytest.raises(ValueError):
            reader.argv(VOL_WEB, bad)
    with pytest.raises(ValueError):
        cloud_module.RbdReader("volumes;id", ["rbd"]).argv(VOL_WEB, SNAPSHOT_IDS[0])


def test_reading_the_command_survives_a_deploy_answering_500(monkeypatch):
    answers = [
        httpx.Response(500),
        httpx.ConnectError("down"),
        httpx.Response(503),
        httpx.Response(200, json={"taskId": TASK}),
    ]

    def handler(request):
        answer = answers.pop(0)
        if isinstance(answer, Exception):
            raise answer
        return answer

    monkeypatch.setattr(api_module.time, "sleep", lambda seconds: None)
    api = api_module.WaldurDR("http://waldur/api/", "t")
    api.client = httpx.Client(base_url="http://waldur/api/", transport=httpx.MockTransport(handler))
    assert api.command(TASK) == {"taskId": TASK}
    assert answers == []


def test_a_waldur_that_stays_down_is_unavailable_and_a_404_is_not_retried(monkeypatch):
    calls = []

    def handler(request):
        calls.append(request)
        return httpx.Response(500 if "command" in str(request.url) else 404)

    monkeypatch.setattr(api_module.time, "sleep", lambda seconds: None)
    api = api_module.WaldurDR("http://waldur/api/", "t")
    api.client = httpx.Client(base_url="http://waldur/api/", transport=httpx.MockTransport(handler))
    with pytest.raises(api_module.Unavailable):
        api.command(TASK)
    assert len(calls) == api_module.READ_ATTEMPTS
    with pytest.raises(httpx.HTTPStatusError):
        api.pending()
    assert len(calls) == api_module.READ_ATTEMPTS + 1


def test_a_backup_carries_on_when_its_abort_check_cannot_reach_waldur(setup):
    make, _, _, _ = setup
    agent, waldur = make()
    original = waldur.command
    reads = {"n": 0}

    def flaky(uuid):
        reads["n"] += 1
        if reads["n"] > 1:  # every read after the first: Waldur is deploying
            raise api_module.Unavailable("down")
        return original(uuid)

    waldur.command = flaky
    agent.poll()
    assert events(waldur)[-1] == "completed"


def test_the_log_file_survives_a_restart_and_rotates(tmp_path):
    import logging

    log = tmp_path / "agent.log"
    config = AgentConfig(
        # The fixtures build minimal manifests, not schema-complete ones; the
        # schema check has tests of its own.
        schema_path=None,
        waldur_api_url="http://w/",
        waldur_api_token="t",
        stores=[],
        log_file=str(log),
        log_max_bytes=2048,
        log_backups=2,
    )
    root = logging.getLogger()
    before = list(root.handlers)
    try:
        agent_module.setup_logging(config)
        logging.getLogger("waldur_drim_agent").info("before the restart")
        agent_module.setup_logging(config)  # a restart
        logging.getLogger("waldur_drim_agent").info("after the restart")
        text = log.read_text()
        assert "before the restart" in text and "after the restart" in text
        for n in range(100):
            logging.getLogger("waldur_drim_agent").info("line %d %s", n, "x" * 40)
        assert (tmp_path / "agent.log.1").exists()
        assert not (tmp_path / "agent.log.3").exists()
    finally:
        for handler in list(root.handlers):
            if handler not in before:
                root.removeHandler(handler)
                handler.close()
