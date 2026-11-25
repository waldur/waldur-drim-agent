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


class ValidationConfig(BaseModel):
    """Where and how a package is restored to be validated (§8.3).

    Each run makes a project of its own (``drim-val-<operation>``) in
    ``domain_id``, gives the agent's user ``member_role`` there, restores
    into it on networks with no router, and deletes the project with
    everything in it at the end. ``project_id`` (or ``cloud``, a
    ``clouds.yaml`` entry scoped to a project) names an existing project to
    use instead; then only what the run made is deleted.
    """

    project_id: Optional[str] = None
    cloud: Optional[str] = None
    domain_id: str = "default"
    member_role: str = "member"
    # The probe VM that runs the checks: an image with python3, ssh and
    # cloud-init (Rocky 9, say), and a flavor that boots it.
    probe_image: str
    probe_flavor: str
    # A component's flavor is the smallest one that meets its requirements;
    # name one here per component to override that.
    flavor_overrides: dict[str, str] = {}
    # ``source`` restores each network with its captured CIDR and asks for
    # each interface's captured address, so literal-CIDR rules keep their
    # meaning; the networks have no router, so nothing clashes. ``ephemeral``
    # numbers them from ``network_cidr`` instead.
    addressing: Literal["source", "ephemeral"] = "source"
    network_cidr: str = "10.199.0.0/24"
    # Seconds a restored VM, or the probe, has to boot.
    boot_timeout: int = Field(default=600, ge=30)
    # Seconds the probe keeps trying the run's key on a restored guest.
    guest_access_timeout: int = Field(default=300, ge=30)
    # Login names tried with the run's key, in order.
    ssh_users: list[str] = ["rocky", "cloud-user", "almalinux", "centos", "ubuntu", "debian", "fedora"]
    # systemd units that must be active, per component name or "*" for all.
    guest_units: dict[str, list[str]] = {}
    # Addresses a restored VM must not reach (host:port, tcp), beside the
    # source's floating addresses and gateways.
    isolation_targets: list[str] = ["1.1.1.1:443", "8.8.8.8:53"]
    # Disks restored at a time; defaults to ``parallel_disks``.
    parallel_restores: Optional[int] = Field(default=None, ge=1, le=32)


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
    # Restoring a package to validate it; without it validations are refused.
    validation: Optional[ValidationConfig] = None
    # The Ed25519 private key (PEM) that signs each validation report.
    # Without it validations are refused: an unsigned report is no evidence.
    signing_key_path: Optional[str] = None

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
