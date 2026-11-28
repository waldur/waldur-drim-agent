import json
import logging
import re

import pytest
import requests
from botocore.exceptions import ClientError, EndpointConnectionError
from openstack import exceptions as os_exceptions

from waldur_drim_agent import failures, validate

from .test_agent import TASK, FakeCloud, FakeS3, command
from .test_agent import setup as agent_setup  # noqa: F401 — the fixture

SECRET_TEXT = "server 4f1c2a9e-0000-4000-8000-000000000001 at 10.20.30.40 on ctrl-host.internal"


def http_error(status, url, message):
    response = requests.Response()
    response.status_code = status
    response.request = requests.Request("POST", url).prepare()
    return os_exceptions.HttpException(message=f"{message} ({SECRET_TEXT})", response=response)


def client_error(code):
    return ClientError({"Error": {"Code": code, "Message": SECRET_TEXT}}, "PutObject")


@pytest.mark.parametrize(
    ("error", "operation", "expected"),
    [
        (
            http_error(
                413,
                "http://cinder:8776/v3/p/volumes",
                "VolumeSizeExceedsAvailableQuota: Requested volume exceeds allowed gigabytes quota",
            ),
            "",
            ("internal-error", "quota-exceeded", {"resource": "volume", "limit": "gigabytes"}),
        ),
        (
            http_error(
                403,
                "http://nova:8774/v2.1/servers",
                "Quota exceeded for cores: Requested 4, but already used 20",
            ),
            "",
            ("internal-error", "quota-exceeded", {"resource": "compute", "limit": "cores"}),
        ),
        (
            http_error(
                409, "http://neutron:9696/v2.0/ports", "Quota exceeded for resources: ['port']."
            ),
            "",
            ("internal-error", "quota-exceeded", {"resource": "network", "limit": "ports"}),
        ),
        (
            http_error(500, "http://glance:9292/v2/images/x/file", "Internal Server Error"),
            "",
            ("internal-error", "cloud-api-error", {"resource": "image"}),
        ),
        (
            client_error("AccessDenied"),
            "backup",
            ("storage-error", "store-denied", {"resource": "store"}),
        ),
        (
            client_error("NoSuchKey"),
            "validate",
            ("storage-error", "object-missing", {"resource": "store"}),
        ),
        (
            client_error("InternalError"),
            "backup",
            ("storage-error", "upload-failed", {"resource": "store"}),
        ),
        (
            EndpointConnectionError(endpoint_url="http://10.20.30.40:3900"),
            "validate",
            ("storage-error", "store-unreachable", {"resource": "store"}),
        ),
        (
            failures.WaitTimeout("server 4f1c still BUILD", "compute"),
            "",
            ("internal-error", "cloud-api-error", {"resource": "compute"}),
        ),
        (
            validate.ChecksumMismatch("snapshots/vm/db-1/disk-0"),
            "",
            ("validation-failed", "artifact-mismatch", {"artifact": "snapshots/vm/db-1/disk-0"}),
        ),
        (RuntimeError(SECRET_TEXT), "", ("internal-error", "unexpected", {})),
    ],
)
def test_every_family_maps_to_a_cause(error, operation, expected):
    reason, cause, references = failures.classify(error, operation)
    assert (reason, cause, {k: v for k, v in references.items() if v is not None}) == expected
    assert cause in failures.REASON_CAUSES[reason]


def test_a_detail_keeps_only_allowed_keys_and_safe_values():
    detail = failures.safe_detail(
        "quota-exceeded",
        {
            "resource": "volume",
            "limit": "gigabytes",
            "component": "db-1",
            "artifact": "../../etc/passwd",
            "gate": "10.0.0.1",
            "profile": "lab dr; rm",
            "message": SECRET_TEXT,
        },
        "01234567-0001",
    )
    assert detail == {
        "cause": "quota-exceeded",
        "component": "db-1",
        "resource": "volume",
        "limit": "gigabytes",
        "incident": "01234567-0001",
    }
    assert failures.safe_detail("made-up", {})["cause"] == "unexpected"
    assert failures.safe_detail("cloud-api-error", {"resource": "dns"}) == {
        "cause": "cloud-api-error"
    }


def assert_clean(waldur):
    text = json.dumps(waldur.events)
    assert "10.20.30.40" not in text and "ctrl-host" not in text and "4f1c2a9e" not in text
    assert not re.search(r"\b\d{1,3}\.\d{1,3}\.\d{1,3}\.\d{1,3}\b", text)
    assert "Traceback" not in text


def run_failing(agent_setup, monkeypatch, attribute, error, operation_command=None):
    make, s3, clouds, _ = agent_setup

    def raise_it(*args, **kwargs):
        raise error

    agent, waldur = make(operation_command or command())
    if attribute.startswith("cloud."):
        monkeypatch.setattr(FakeCloud, attribute.split(".", 1)[1], raise_it)
    else:
        monkeypatch.setattr(FakeS3, attribute.split(".", 1)[1], raise_it)
    agent.poll()
    return waldur


def failed(waldur):
    event = waldur.events[-1]
    assert event["event"] == "failed"
    return event


def test_a_quota_error_names_the_resource_and_limit_and_nothing_else(
    agent_setup, monkeypatch, caplog
):  # noqa: F811
    error = http_error(
        413, "http://cinder:8776/v3/p/snapshots", "Requested exceeds allowed gigabytes quota"
    )
    with caplog.at_level(logging.ERROR):
        waldur = run_failing(agent_setup, monkeypatch, "cloud.snapshot", error)
    event = failed(waldur)
    assert event["reasonCode"] == "internal-error"
    detail = event["detail"]
    assert {k: v for k, v in detail.items() if k != "incident"} == {
        "cause": "quota-exceeded",
        "resource": "volume",
        "limit": "gigabytes",
    }
    assert re.match(rf"^{TASK[:8]}-\d{{4}}$", detail["incident"])
    assert_clean(waldur)
    # The operator finds the whole story in the log under the incident.
    records = [r for r in caplog.records if detail["incident"] in r.getMessage()]
    assert records and records[0].levelno == logging.ERROR
    text = logging.Formatter().format(records[0])
    assert "Traceback" in text and "10.20.30.40" in text


def test_a_store_that_refuses_is_a_storage_error(agent_setup, monkeypatch):  # noqa: F811
    waldur = run_failing(
        agent_setup, monkeypatch, "s3.create_multipart_upload", client_error("AccessDenied")
    )
    event = failed(waldur)
    assert (event["reasonCode"], event["detail"]["cause"], event["detail"]["resource"]) == (
        "storage-error",
        "store-denied",
        "store",
    )
    assert_clean(waldur)


def test_an_unexpected_error_is_unexpected_with_an_incident(agent_setup, monkeypatch, caplog):  # noqa: F811
    with caplog.at_level(logging.ERROR):
        waldur = run_failing(agent_setup, monkeypatch, "cloud.snapshot", RuntimeError(SECRET_TEXT))
    event = failed(waldur)
    assert event["reasonCode"] == "internal-error"
    assert (
        set(event["detail"]) == {"cause", "incident"} and event["detail"]["cause"] == "unexpected"
    )
    assert_clean(waldur)
    assert any(event["detail"]["incident"] in r.getMessage() and r.exc_info for r in caplog.records)


def test_a_store_mismatch_is_a_precondition_with_its_cause(agent_setup):  # noqa: F811
    make, _, _, _ = agent_setup
    cmd = command()
    cmd["store"] = {**cmd["store"], "bucket": "someone-elses"}
    agent, waldur = make(cmd)
    agent.poll()
    event = failed(waldur)
    assert event["reasonCode"] == "precondition-failed"
    assert event["detail"]["cause"] == "store-mismatch"
    assert "someone-elses" not in json.dumps(waldur.events)


def test_a_component_outside_the_allowed_projects_is_named(agent_setup):  # noqa: F811
    make, _, clouds, _ = agent_setup
    agent, waldur = make()

    def cloud_factory(name):
        clouds.append(FakeCloud(name))
        clouds[-1].foreign.add("vol-db-data")
        return clouds[-1]

    agent.cloud_factory = cloud_factory
    agent.poll()
    detail = failed(waldur)["detail"]
    assert {k: v for k, v in detail.items() if k != "incident"} == {
        "cause": "project-not-allowed",
        "component": "db-1",
        "resource": "volume",
    }
    assert "vol-db-data" not in json.dumps(waldur.events)


def test_an_abort_says_it_was_requested(agent_setup):  # noqa: F811
    make, _, _, _ = agent_setup
    agent, waldur = make()
    waldur.abort_after_commands = 2
    agent.poll()
    assert waldur.events[-1]["event"] == "aborted"
    assert waldur.events[-1]["detail"] == {"cause": "abort-requested"}


def test_every_cause_belongs_to_one_reason_code():
    seen = [c for causes in failures.REASON_CAUSES.values() for c in causes]
    assert len(seen) == len(set(seen))
    assert set(failures.REASON_CAUSES) == {
        "precondition-failed",
        "validation-failed",
        "storage-error",
        "input-timeout",
        "internal-error",
        "aborted",
    }
