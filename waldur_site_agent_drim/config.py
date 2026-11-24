"""The agent's configuration file."""

from __future__ import annotations

from pathlib import Path
from typing import Literal, Optional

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


class RbdConfig(BaseModel):
    """Reading Cinder snapshots straight from Ceph RBD, the fast path.

    ``command`` is how to run ``rbd``: ``[rbd, --id, drim]`` where the agent
    runs, or over SSH on a host that reaches Ceph. The agent appends
    ``export-diff --no-progress <pool>/volume-<id>@snapshot-<id> -``
    (``mode: diff``, the default: only allocated data moves, the raw disk is
    rebuilt next to the store) or ``export …`` (``mode: export``). Cinder's
    RBD driver names images and snapshots that way.

    The Ceph account it uses MUST be read-only: ``mon 'profile rbd'`` and
    ``osd 'profile rbd-read-only pool=<pool>'``. A backup only reads; an
    account that can write to the cloud's pools turns the DR service into a
    way to destroy the very data it protects. Do not reuse the cloud's own
    account (``client.openstack`` and the like).
    """

    pool: str = "volumes"
    command: list[str]
    mode: Literal["diff", "export"] = "diff"


class AgentConfig(BaseModel):
    """The whole configuration."""

    waldur_api_url: str
    waldur_api_token: str
    waldur_verify_ssl: bool = True
    poll_interval: int = Field(default=30, ge=5)
    # Disks exported (and, on restore, imported) at a time. Each also keeps
    # two parts uploading, so the store sees up to twice this many requests
    # and the agent holds about 3 x 64 MiB per disk. Lower it to spare a busy
    # Ceph or store; 1 runs disks one after another.
    parallel_disks: int = Field(default=4, ge=1, le=32)
    openstack: OpenStackConfig = OpenStackConfig()
    # When set, disks are read from Ceph instead of through Glance.
    rbd: Optional[RbdConfig] = None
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
