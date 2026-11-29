"""The agent's configuration file."""

from __future__ import annotations

from pathlib import Path
from typing import Literal, Optional

import yaml
from pydantic import BaseModel, Field, model_validator

# The DRIM manifest schema, copied from the specification (spec/SPEC.json).
BUNDLED_SCHEMA = Path(__file__).parent / "spec" / "manifest.schema.json"


class StoreConfig(BaseModel):
    """Credentials for a package store, which Waldur never hands out.

    A store is matched to a command's by ``uuid`` when given, else by
    ``bucket``. The agent always writes to the configured ``endpoint`` and
    ``bucket``, never to what a command names: a command naming another
    bucket, or another endpoint than ``waldur_endpoint`` (the address Waldur
    knows the store by, when the agent reaches it by another route such as
    ``127.0.0.1``; ``endpoint`` when unset), is refused.
    """

    uuid: Optional[str] = None
    bucket: str
    # Required: a store without one is refused.
    endpoint: Optional[str] = None
    waldur_endpoint: Optional[str] = None
    region: Optional[str] = None
    access_key: str
    secret_key: str
    verify_ssl: bool = True
    # The KMS key for SSE-KMS, when the store's encryption is "sse-kms";
    # unset, the bucket's default key.
    kms_key_id: Optional[str] = None


class OpenStackConfig(BaseModel):
    """The cloud the agent captures from, as an entry of ``clouds.yaml``.

    ``allowed_projects`` are the project ids whose servers and volumes a
    backup may snapshot, read, stop and start. The ids in a command come from
    Waldur, and the agent's credentials reach every project; a server or
    volume of any other project is refused before anything is touched.
    Without it backups are refused.
    """

    cloud: str = "overcloud"
    allowed_projects: list[str] = []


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
    ssh_users: list[str] = [
        "rocky",
        "cloud-user",
        "almalinux",
        "centos",
        "ubuntu",
        "debian",
        "fedora",
    ]
    # systemd units that must be active, per component name or "*" for all.
    guest_units: dict[str, list[str]] = {}
    # Addresses a restored VM must not reach (host:port, tcp), beside the
    # source's floating addresses and gateways.
    isolation_targets: list[str] = ["1.1.1.1:443", "8.8.8.8:53"]
    # How often a validation waiting at a gate re-reads its command.
    gate_poll_interval: int = Field(default=15, ge=10, le=30)
    # Disks restored at a time; defaults to ``parallel_disks``.
    parallel_restores: Optional[int] = Field(default=None, ge=1, le=32)


class RecoveryTargetConfig(BaseModel):
    """Where a recovery to one DR profile lands (§10).

    Keyed in ``recovery.targets`` by the profile's DRIM name, the slug Waldur
    sends as the recover command's ``parameters.profile``. The project must
    exist; the agent's user needs a role in it (``cloud``, a ``clouds.yaml``
    entry scoped to the project, is the alternative).
    """

    project_id: Optional[str] = None
    cloud: Optional[str] = None
    # An external network: the recreated subnets are routed to it, so the
    # recovered system is reachable. Without one they stay unrouted, and
    # routing is part of the hand-over.
    external_network: Optional[str] = None
    # Manifest network name -> an existing network (name or id) of the
    # target to attach to instead of recreating it.
    networks: dict[str, str] = {}
    # Component name -> flavor, over the profile's flavorMapping and the
    # smallest flavor that fits.
    flavor_overrides: dict[str, str] = {}
    # Keep what a failed or aborted recovery made, for inspection.
    keep_on_failure: bool = False

    @model_validator(mode="after")
    def _names_a_project(self) -> RecoveryTargetConfig:
        if not (self.project_id or self.cloud):
            msg = "a recovery target names its project_id or a cloud scoped to it"
            raise ValueError(msg)
        return self


class RecoveryConfig(BaseModel):
    """Recovering a package into a DR profile's target (§8.3 ``recovery`` mode)."""

    targets: dict[str, RecoveryTargetConfig] = {}
    # The probe VM that checks startup gates (§6.4) from inside the target:
    # an image with python3, bash, ssh and cloud-init, and a flavor for it.
    # Without them a recovery whose manifest has tcp or http startup gates
    # is refused.
    probe_image: Optional[str] = None
    probe_flavor: Optional[str] = None
    # Seconds a server has to boot.
    boot_timeout: int = Field(default=600, ge=30)
    # Login names the probe tries on a component a gate is checked from.
    ssh_users: list[str] = [
        "rocky",
        "cloud-user",
        "almalinux",
        "centos",
        "ubuntu",
        "debian",
        "fedora",
    ]
    # Check every disk in full before anything is made (the package is read
    # twice). Without it disks are checked while they restore, and a
    # mismatch tears down what was made.
    verify_first: bool = False
    # How often a recovery waiting at a gate re-reads its command.
    gate_poll_interval: int = Field(default=15, ge=10, le=30)
    # Disks restored at a time; defaults to ``parallel_disks``.
    parallel_restores: Optional[int] = Field(default=None, ge=1, le=32)


class OfflineConfig(BaseModel):
    """Break-glass recovery without Waldur (``waldur-drim-agent offline``)."""

    # Fingerprints (``SHA256:<hex>``) of the keys whose signed validation
    # reports may vouch for a package's index when no --index-sha256 is given.
    trusted_report_keys: list[str] = []
    # Where the local event log and a copy of the recovery report go.
    log_dir: str = "."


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
    # The DRIM JSON schema manifests are checked against and that each package
    # ships in its representation-info. Defaults to the copy of the DRIM
    # specification's schema bundled with the agent; null skips the check.
    schema_path: Optional[str] = str(BUNDLED_SCHEMA)
    # Restoring a package to validate it; without it validations are refused.
    validation: Optional[ValidationConfig] = None
    # Recovering into a DR profile's target; without it recoveries are refused.
    recovery: Optional[RecoveryConfig] = None
    # The Ed25519 private key (PEM) that signs each validation report.
    # Without it validations are refused: an unsigned report is no evidence.
    signing_key_path: Optional[str] = None
    offline: OfflineConfig = OfflineConfig()
    # The agent's own log file, appended to across restarts and rotated at
    # log_max_bytes, keeping log_backups old files. Without it the log goes
    # to stderr only (redirect with >>, not >, to keep it across restarts).
    log_file: Optional[str] = None
    log_max_bytes: int = Field(default=50 * 1024 * 1024, ge=1024)
    log_backups: int = Field(default=5, ge=0)

    def store_for(self, store: dict) -> StoreConfig:
        """The configured credentials for a command's store."""
        for candidate in self.stores:
            if candidate.uuid and candidate.uuid == store.get("uuid"):
                return candidate
        for candidate in self.stores:
            if not candidate.uuid and candidate.bucket == store.get("bucket"):
                return candidate
        from waldur_drim_agent.failures import Precondition  # noqa: PLC0415

        msg = f"No credentials configured for the store {store.get('name')!r}"
        raise Precondition(msg, "store-not-configured", resource="store")


def load(path: str) -> AgentConfig:
    """Read the configuration from a YAML file."""
    data = yaml.safe_load(Path(path).read_text())
    return AgentConfig(**data)
