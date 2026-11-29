"""The copy of the DRIM specification's schema that the agent bundles."""

import hashlib
import json
from pathlib import Path

import jsonschema

from waldur_drim_agent.config import BUNDLED_SCHEMA, AgentConfig

SPEC = Path(BUNDLED_SCHEMA).parent


def test_bundled_files_match_their_pin():
    pin = json.loads((SPEC / "SPEC.json").read_text())
    for name, entry in pin["files"].items():
        digest = hashlib.sha256((SPEC / name).read_bytes()).hexdigest()
        assert digest == entry["sha256"], f"{name} differs from the spec commit {pin['commit']}"


def test_the_bundled_schema_is_the_specifications():
    schema = json.loads(BUNDLED_SCHEMA.read_text())
    jsonschema.Draft202012Validator.check_schema(schema)
    assert schema["$id"] == "https://drim.waldur.com/schemas/v1beta1/manifest.schema.json"
    assert "gate" in schema["$defs"]


def test_manifests_are_checked_against_it_by_default():
    config = AgentConfig(waldur_api_url="https://w/api/", waldur_api_token="t", stores=[])
    assert config.schema_path == str(BUNDLED_SCHEMA)
