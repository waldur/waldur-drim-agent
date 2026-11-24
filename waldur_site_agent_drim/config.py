"""The agent's configuration file."""

from __future__ import annotations

from pathlib import Path
from typing import Optional

import yaml
from pydantic import BaseModel, Field


class StoreConfig(BaseModel):
    """Credentials for a package store, which Waldur never hands out.

    A store is matched to a command's by ``uuid`` when given, else by
    ``bucket``. ``endpoint`` overrides the address Waldur names, for a store
    the agent reaches by another route (``127.0.0.1``, say).
    """

    uuid: Optional[str] = None
    bucket: str
    endpoint: Optional[str] = None
    region: Optional[str] = None
    access_key: str
    secret_key: str
    verify_ssl: bool = True


class OpenStackConfig(BaseModel):
    """The cloud the agent captures from, as an entry of ``clouds.yaml``."""

    cloud: str = "overcloud"


class AgentConfig(BaseModel):
    """The whole configuration."""

    waldur_api_url: str
    waldur_api_token: str
    waldur_verify_ssl: bool = True
    poll_interval: int = Field(default=30, ge=5)
    openstack: OpenStackConfig = OpenStackConfig()
    stores: list[StoreConfig]
    # The DRIM JSON schema to ship in each package's representation-info.
    schema_path: Optional[str] = None

    def store_for(self, store: dict) -> StoreConfig:
        """The configured credentials for a command's store."""
        for candidate in self.stores:
            if candidate.uuid and candidate.uuid == store.get("uuid"):
                return candidate
        for candidate in self.stores:
            if not candidate.uuid and candidate.bucket == store.get("bucket"):
                return candidate
        msg = f"No credentials configured for the store {store.get('name')!r}"
        raise LookupError(msg)


def load(path: str) -> AgentConfig:
    """Read the configuration from a YAML file."""
    data = yaml.safe_load(Path(path).read_text())
    return AgentConfig(**data)
