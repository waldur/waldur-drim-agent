"""The validation tenant: where a package is restored to be checked (§8.3).

Each run gets a project of its own, ``drim-val-<first 8 of the operation>``,
made for it and deleted with everything in it at the end: a restore into a
tenant that never held the infosystem is what proves the package restores
anywhere. ``validation.project_id`` names an existing project instead. The
run's SSH keypair is per run too, and deleted with it.

Everything made here carries the operation it was made for, as a name
prefix (``drimv-<first 8 of the operation>-``) and a marker: the description
(``drim-validation <operation>``) of networks, subnets, ports and security
groups, the metadata (``drim-operation``) of servers and volumes and a tag
(``drim-operation:<operation>``) on images. A run deletes what it made on
every exit path; ``leftovers`` finds what a run that died did not, for the
``cleanup`` command.
"""

from __future__ import annotations

import base64
import logging
import re
import time
from collections.abc import Iterable
from typing import Any, Callable, Optional

from waldur_drim_agent.failures import TargetUnusable, WaitFailed, WaitTimeout, resource_of

logger = logging.getLogger(__name__)

POLL_SECONDS = 3
IMAGE_TIMEOUT = 3 * 60 * 60
VOLUME_TIMEOUT = 60 * 60
DELETE_TIMEOUT = 10 * 60
BUSY_VOLUME = ("in-use", "attaching", "detaching", "reserved", "creating", "downloading")
# In the order teardown deletes them.
UUID = re.compile(r"^[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}$")
KINDS = (
    "servers",
    "ports",
    "volumes",
    "images",
    "groups",
    "routers",
    "networks",
    "keypairs",
    "projects",
)


BASE_TAG = "drim-base"


class ImageInUse(Exception):
    """Glance refuses to delete an image a volume still clones from."""


def marker(operation: str) -> str:
    """The description of what a run makes."""
    return f"drim-validation {operation}"


def image_tag(operation: str) -> str:
    """The tag on a run's images."""
    return f"drim-operation:{operation}"


def prefix(operation: str) -> str:
    """The name prefix of what a run makes."""
    return f"drimv-{operation[:8]}-"


def project_name(operation: str) -> str:
    """The name of a run's own project."""
    return f"drim-val-{operation[:8]}"


class Sandbox:
    """OpenStack calls in the validation project."""

    def __init__(  # noqa: PLR0913
        self,
        operation: str,
        cloud: str,
        project_id: Optional[str] = None,
        scoped_cloud: Optional[str] = None,
        domain_id: str = "default",
        role: str = "member",
        connect: Optional[Callable[..., Any]] = None,
    ) -> None:
        """Remember where to work; ``open`` connects."""
        if connect is None:
            import openstack  # noqa: PLC0415 — heavy, and only the agent needs it

            connect = openstack.connect
        self._connect = connect
        self.cloud, self.scoped_cloud = cloud, scoped_cloud
        self.project_id = project_id
        self.domain_id, self.role = domain_id, role
        self.operation = operation
        self.marker = marker(operation)
        self.name_prefix = prefix(operation)
        self.metadata = {"drim-operation": operation}
        self._admin: Any = None
        self.conn: Any = None

    @property
    def admin(self) -> Any:
        """The agent's own (admin) connection."""
        if self._admin is None:
            self._admin = self._connect(cloud=self.cloud)
        return self._admin

    def _scope(self, project_id: str) -> None:
        # A bare string is taken for a project name; the id goes in a dict.
        self.conn = self.admin.connect_as_project({"id": project_id})
        self.project_id = project_id

    def open(self) -> Optional[str]:
        """Connect to the run's tenant; returns the project when it was made here."""
        if self.scoped_cloud:
            self.conn = self._connect(cloud=self.scoped_cloud)
            self.project_id = self.conn.current_project_id
            return None
        if self.project_id:
            self._scope(self.project_id)
            return None
        identity = self.admin.identity
        project = identity.create_project(
            name=project_name(self.operation),
            domain_id=self.domain_id,
            description=self.marker,
            is_enabled=True,
        )
        try:
            role = identity.find_role(self.role, ignore_missing=False)
            identity.assign_project_role_to_user(project, self.admin.current_user_id, role)
            self._scope(project.id)
        except Exception:
            identity.delete_project(project.id, ignore_missing=True)
            raise
        return project.id

    def set_quotas(self, **limits: int) -> None:
        """Quotas of a project made for the run: what it needs, a little more."""
        admin, project = self.admin, self.project_id
        admin.set_compute_quotas(
            project,
            instances=limits["instances"],
            cores=limits["cores"],
            ram=limits["ram"],
            key_pairs=limits.get("key_pairs", 10),
        )
        admin.set_volume_quotas(
            project, volumes=limits["volumes"], gigabytes=limits["gigabytes"], snapshots=0
        )
        admin.set_network_quotas(
            project,
            network=limits["networks"],
            subnet=limits["networks"],
            port=limits["ports"],
            security_group=limits["groups"],
            security_group_rule=limits["rules"],
            router=0,
            floatingip=0,
        )

    def flavor(self, name_or_id: str) -> tuple[str, int, int]:
        """A flavor's id, vCPUs and RAM (MiB)."""
        found = self.conn.compute.find_flavor(name_or_id, ignore_missing=False)
        return found.id, int(found.vcpus or 0), int(found.ram or 0)

    def create_keypair(self, name: str, public_key: str) -> str:
        """Import the run's public key; returns its name."""
        return self.conn.compute.create_keypair(name=name, public_key=public_key).name

    # --- waiting -------------------------------------------------------

    @staticmethod
    def _wait(read: Callable[[], str], wanted: tuple, timeout: int, what: str) -> str:
        deadline = time.monotonic() + timeout
        while True:
            status = read()
            if status in wanted:
                return status
            if status in ("error", "ERROR", "killed", "deleted"):
                msg = f"{what} went to {status}"
                raise WaitFailed(msg, resource_of(what) or "compute")
            if time.monotonic() > deadline:
                msg = f"{what} still {status}"
                raise WaitTimeout(msg, resource_of(what) or "compute")
            time.sleep(POLL_SECONDS)

    # --- lookups -------------------------------------------------------

    def flavor_id(self, name_or_id: str) -> str:
        """A flavor by name or id."""
        return self.conn.compute.find_flavor(name_or_id, ignore_missing=False).id

    def smallest_flavor(self, cpu: int, ram_mib: int) -> tuple[str, int, int]:
        """The smallest enabled flavor with at least ``cpu`` vCPUs and ``ram_mib``."""
        candidates = [
            flavor
            for flavor in self.conn.compute.flavors(details=True)
            if not getattr(flavor, "is_disabled", False)
            and (flavor.vcpus or 0) >= cpu
            and (flavor.ram or 0) >= ram_mib
        ]
        if not candidates:
            msg = f"no flavor has {cpu} vCPUs and {ram_mib} MiB"
            raise TargetUnusable(msg, "flavor-unavailable", resource="compute")
        best = min(candidates, key=lambda f: (f.vcpus, f.ram, f.disk or 0, f.name))
        return best.id, int(best.vcpus), int(best.ram)

    def image_id(self, name_or_id: str) -> str:
        """An active image by id, or by a name exactly one image has.

        The image must be public or owned by this project: an image someone
        else shared, or a second image under the same name, is refused
        rather than booted with the run's key in its user-data.
        """
        image = None
        if UUID.match(name_or_id):
            image = self.conn.image.find_image(name_or_id, ignore_missing=True)
            if image is not None and image.id != name_or_id:
                image = None
        if image is None:
            matches = [i for i in self.conn.image.images(name=name_or_id) if i.name == name_or_id]
            if len(matches) > 1:
                msg = f"{len(matches)} images are named {name_or_id!r}; name it by id"
                raise TargetUnusable(msg, "probe-image-unusable", resource="image")
            if not matches:
                msg = f"no image {name_or_id!r}"
                raise TargetUnusable(msg, "probe-image-unusable", resource="image")
            image = matches[0]
        if image.visibility != "public" and image.owner != self.project_id:
            msg = f"the image {name_or_id!r} is neither public nor owned by the project"
            raise TargetUnusable(msg, "probe-image-unusable", resource="image")
        if image.status != "active":
            msg = f"the image {name_or_id!r} is {image.status}"
            raise TargetUnusable(msg, "probe-image-unusable", resource="image")
        return image.id

    # --- network -------------------------------------------------------

    def create_network(
        self,
        name: str,
        cidr: str,
        allocation_pools: Optional[list[dict[str, str]]] = None,
        gateway_ip: Optional[str] = None,
    ) -> tuple[str, str]:
        """A network with one subnet; returns network and subnet.

        Without ``gateway_ip`` (a validation's networks) the subnet has no
        gateway: nothing routes in or out.
        """
        network = self.conn.network.create_network(name=name, description=self.marker)
        attrs: dict[str, Any] = {
            "network_id": network.id,
            "name": name,
            "description": self.marker,
            "ip_version": 4,
            "cidr": cidr,
            "gateway_ip": gateway_ip,
            "enable_dhcp": True,
        }
        if allocation_pools:
            attrs["allocation_pools"] = allocation_pools
        try:
            subnet = self.conn.network.create_subnet(**attrs)
        except Exception:
            self.conn.network.delete_network(network.id, ignore_missing=True)
            raise
        return network.id, subnet.id

    def find_network(self, name_or_id: str) -> tuple[str, str, str]:
        """An existing network: its id, its first IPv4 subnet and that subnet's CIDR."""
        network = self.conn.network.find_network(name_or_id, ignore_missing=False)
        for subnet in self.conn.network.subnets(network_id=network.id):
            if int(subnet.ip_version or 4) == 4:  # noqa: PLR2004
                return network.id, subnet.id, subnet.cidr
        msg = f"network {name_or_id} has no IPv4 subnet"
        raise TargetUnusable(msg, "target-not-configured", resource="network")

    def create_router(self, name: str, external_network: str) -> str:
        """A router with its gateway on ``external_network``."""
        external = self.conn.network.find_network(external_network, ignore_missing=False)
        router = self.conn.network.create_router(
            name=name,
            description=self.marker,
            external_gateway_info={"network_id": external.id},
        )
        return router.id

    def add_router_interface(self, router_id: str, subnet_id: str) -> None:
        """Attach a subnet to a router, at the subnet's gateway address."""
        # Positional: the keyword is subnet_id in older SDKs, subnet in newer.
        self.conn.network.add_interface_to_router(router_id, subnet_id)

    def set_port_groups(self, port_id: str, groups: list[str]) -> None:
        """Replace a port's security groups."""
        self.conn.network.update_port(port_id, security_groups=groups)

    def create_security_group(self, name: str) -> str:
        """An empty group: Neutron's default egress rules are removed."""
        group = self.conn.network.create_security_group(name=name, description=self.marker)
        for rule in list(self.conn.network.security_group_rules(security_group_id=group.id)):
            self.conn.network.delete_security_group_rule(rule.id, ignore_missing=True)
        return group.id

    def add_rule(self, group_id: str, **rule: Any) -> None:
        """One rule; ``rule`` holds Neutron's attribute names."""
        self.conn.network.create_security_group_rule(
            security_group_id=group_id,
            **{k: v for k, v in rule.items() if v is not None},
        )

    def create_port(
        self,
        name: str,
        network_id: str,
        subnet_id: str,
        address: Optional[str],
        security_groups: list[str],
        port_security: bool = True,
    ) -> tuple[str, str]:
        """A port, at ``address`` when it is free; returns its id and address."""
        attrs: dict[str, Any] = {
            "name": name,
            "description": self.marker,
            "network_id": network_id,
            "port_security_enabled": port_security,
            "security_groups": security_groups if port_security else [],
        }
        port = None
        if address:
            try:
                port = self.conn.network.create_port(
                    fixed_ips=[{"subnet_id": subnet_id, "ip_address": address}], **attrs
                )
            except Exception as e:  # taken or outside the subnet: any address will do
                logger.info("Port %s: captured address unavailable (%s)", name, type(e).__name__)
        if port is None:
            port = self.conn.network.create_port(fixed_ips=[{"subnet_id": subnet_id}], **attrs)
        return port.id, port.fixed_ips[0]["ip_address"]

    # --- disks ---------------------------------------------------------

    def create_image(self, name: str) -> str:
        """An empty raw image, to upload into."""
        image = self.conn.image.create_image(
            name=name,
            disk_format="raw",
            container_format="bare",
            visibility="private",
            tags=[image_tag(self.operation)],
        )
        return image.id

    def upload_image(self, image_id: str, chunks: Iterable[bytes]) -> int:
        """Stream the raw bytes into the image; returns the size Glance stored."""
        from openstack import exceptions  # noqa: PLC0415

        response = self.conn.image.put(
            f"/images/{image_id}/file",
            data=iter(chunks),  # sent chunked: the size is known only at the end
            headers={"Content-Type": "application/octet-stream"},
        )
        exceptions.raise_from_response(response)
        self._wait(
            lambda: self.conn.image.get_image(image_id).status,
            ("active",),
            IMAGE_TIMEOUT,
            f"image {image_id}",
        )
        return int(self.conn.image.get_image(image_id).size or 0)

    def create_volume(self, name: str, image_id: str, size_gib: int) -> str:
        """A volume from an image; returns once it is available."""
        volume = self.conn.block_storage.create_volume(
            name=name,
            size=size_gib,
            image_id=image_id,
            description=self.marker,
            metadata=dict(self.metadata),
        )
        self._wait(
            lambda: self.conn.block_storage.get_volume(volume.id).status,
            ("available",),
            VOLUME_TIMEOUT,
            f"volume {volume.id}",
        )
        return volume.id

    # --- servers -------------------------------------------------------

    def create_server(
        self,
        name: str,
        flavor_id: str,
        ports: list[str],
        volumes: Optional[list[str]] = None,
        image_id: Optional[str] = None,
        user_data: Optional[str] = None,
        key_name: Optional[str] = None,
    ) -> str:
        """Boot from ``volumes`` (root first, data in order) or from ``image_id``."""
        attrs: dict[str, Any] = {
            "name": name,
            "flavor_id": flavor_id,
            "networks": [{"port": port} for port in ports],
            "config_drive": True,
            "metadata": dict(self.metadata),
        }
        if volumes:
            attrs["block_device_mapping"] = [
                {
                    "boot_index": 0 if index == 0 else -1,
                    "uuid": volume,
                    "source_type": "volume",
                    "destination_type": "volume",
                    "delete_on_termination": False,
                }
                for index, volume in enumerate(volumes)
            ]
        else:
            attrs["image_id"] = image_id
        if key_name:
            attrs["key_name"] = key_name
        if user_data:
            attrs["user_data"] = base64.b64encode(user_data.encode()).decode()
        return self.conn.compute.create_server(**attrs).id

    def server_status(self, server_id: str) -> str:
        """``BUILD``, ``ACTIVE``, ``ERROR``…"""
        return self.conn.compute.get_server(server_id).status

    def console(self, server_id: str) -> str:
        """The server's serial console log; empty when the cloud has none."""
        try:
            result = self.conn.compute.get_server_console_output(server_id)
        except Exception:
            return ""
        return (result or {}).get("output") or ""

    # --- deleting ------------------------------------------------------

    def delete_server(self, server_id: str) -> None:
        """Delete a server and wait until it is gone, so its disks are free."""
        self.conn.compute.delete_server(server_id, ignore_missing=True)
        deadline = time.monotonic() + DELETE_TIMEOUT
        while self.conn.compute.find_server(server_id, ignore_missing=True) is not None:
            if time.monotonic() > deadline:
                msg = f"server {server_id} not deleted"
                raise TimeoutError(msg)
            time.sleep(POLL_SECONDS)

    def delete_port(self, port_id: str) -> None:
        """Delete a port."""
        self.conn.network.delete_port(port_id, ignore_missing=True)

    def delete_volume(self, volume_id: str) -> None:
        """Delete a volume once nothing holds it."""
        deadline = time.monotonic() + DELETE_TIMEOUT
        while True:
            volume = self.conn.block_storage.find_volume(volume_id, ignore_missing=True)
            if volume is None:
                return
            if volume.status not in BUSY_VOLUME or time.monotonic() > deadline:
                break
            time.sleep(POLL_SECONDS)
        self.conn.block_storage.delete_volume(volume_id, ignore_missing=True)

    def delete_image(self, image_id: str) -> None:
        """Delete an image; ``ImageInUse`` when a volume still clones from it.

        With Ceph-backed Glance and Cinder a volume made from a raw image is a
        copy-on-write clone of it, and Glance answers 409 until the volume is
        flattened or deleted.
        """
        from openstack import exceptions  # noqa: PLC0415

        try:
            self.conn.image.delete_image(image_id, ignore_missing=True)
        except exceptions.ConflictException as e:
            raise ImageInUse(image_id) from e

    def keep_image(self, image_id: str, name: str) -> None:
        """Keep an image as the base of the volumes cloned from it: its own
        name and a ``drim-base`` tag, for ``cleanup-bases``."""
        self.conn.image.update_image(image_id, name=name)
        self.conn.image.add_tag(image_id, BASE_TAG)

    def base_images(self) -> list[tuple[str, str]]:
        """The kept base images of this project: id and name."""
        return [
            (i.id, i.name)
            for i in self.conn.image.images(owner=self.project_id)
            if BASE_TAG in (i.tags or [])
        ]

    def delete_group(self, group_id: str) -> None:
        """Delete a security group."""
        self.conn.network.delete_security_group(group_id, ignore_missing=True)

    def delete_router(self, router_id: str) -> None:
        """Detach a router from its subnets, then delete it."""
        router = self.conn.network.find_router(router_id, ignore_missing=True)
        if router is None:
            return
        for port in list(
            self.conn.network.ports(device_id=router_id, device_owner="network:router_interface")
        ):
            for fixed in port.fixed_ips or []:
                self.conn.network.remove_interface_from_router(router, fixed["subnet_id"])
        self.conn.network.delete_router(router_id, ignore_missing=True)

    def delete_network(self, network_id: str) -> None:
        """Delete a network with its subnets."""
        self.conn.network.delete_network(network_id, ignore_missing=True)

    def delete_keypair(self, name: str) -> None:
        """Delete the run's keypair."""
        self.conn.compute.delete_keypair(name, ignore_missing=True)

    def delete_project(self, project_id: str) -> None:
        """Empty a run's project of anything left, then delete it."""
        if self.conn is None or self.project_id != project_id:
            self._scope(project_id)
        left = self.leftovers(everything=True)
        left["keypairs"] = [
            k.name for k in self.conn.compute.keypairs() if k.name.startswith(self.name_prefix)
        ]
        for kind in KINDS[:-1]:
            for resource_id in left[kind]:
                try:
                    if kind == "groups":
                        # Neutron keeps a project's default group from its
                        # members; it would outlive the project.
                        self.admin.network.delete_security_group(resource_id, ignore_missing=True)
                        continue
                    self.delete(kind, resource_id)
                except Exception:
                    # The project goes regardless; a straggler is logged.
                    logger.exception("Could not delete %s %s", kind, resource_id)
        self.admin.identity.delete_project(project_id, ignore_missing=True)

    def delete(self, kind: str, resource_id: str) -> None:
        """Delete one resource of a ``KINDS`` kind."""
        {
            "servers": self.delete_server,
            "ports": self.delete_port,
            "volumes": self.delete_volume,
            "images": self.delete_image,
            "groups": self.delete_group,
            "routers": self.delete_router,
            "networks": self.delete_network,
            "keypairs": self.delete_keypair,
            "projects": self.delete_project,
        }[kind](resource_id)

    def find_project(self) -> Optional[str]:
        """The project a run of this operation made, if it is still there."""
        for project in self.admin.identity.projects(name=project_name(self.operation)):
            if project.description == self.marker:
                return project.id
        return None

    def leftovers(self, everything: bool = False) -> dict[str, list[str]]:
        """What a run of this operation made and did not delete.

        ``everything``: all that the (run's own) project holds, including the
        default security group Neutron made in it.
        """
        name = self.name_prefix
        found: dict[str, list[str]] = {kind: [] for kind in KINDS}
        if everything:
            net = self.conn.network
            found["servers"] = [s.id for s in self.conn.compute.servers()]
            found["ports"] = [
                p.id
                for p in net.ports(project_id=self.project_id)
                if not str(p.device_owner or "").startswith("network:")
            ]
            found["volumes"] = [v.id for v in self.conn.block_storage.volumes()]
            found["images"] = [i.id for i in self.conn.image.images(owner=self.project_id)]
            found["groups"] = [g.id for g in net.security_groups(project_id=self.project_id)]
            found["routers"] = [r.id for r in net.routers(project_id=self.project_id)]
            found["networks"] = [n.id for n in net.networks(project_id=self.project_id)]
            return found
        found["keypairs"] = [
            k.name for k in self.conn.compute.keypairs() if k.name.startswith(name)
        ]
        net = self.conn.network
        found["servers"] = [
            s.id
            for s in self.conn.compute.servers(details=True)
            if (s.metadata or {}).get("drim-operation") == self.operation
        ]
        found["ports"] = [
            p.id for p in net.ports(project_id=self.project_id) if p.description == self.marker
        ]
        found["volumes"] = [
            v.id
            for v in self.conn.block_storage.volumes(details=True)
            if (v.metadata or {}).get("drim-operation") == self.operation
        ]
        found["images"] = [
            i.id
            for i in self.conn.image.images(owner=self.project_id)
            if image_tag(self.operation) in (i.tags or []) and (i.name or "").startswith(name)
        ]
        found["groups"] = [
            g.id
            for g in net.security_groups(project_id=self.project_id)
            if g.description == self.marker
        ]
        found["routers"] = [
            r.id for r in net.routers(project_id=self.project_id) if r.description == self.marker
        ]
        found["networks"] = [
            n.id for n in net.networks(project_id=self.project_id) if n.description == self.marker
        ]
        return found


class RecoveryTarget(Sandbox):
    """The project a recovery restores into: an existing one, never made here.

    What the recovery makes carries ``drim-recovery <operation>`` (and the
    ``drim-operation`` metadata) like a validation's does, so ``leftovers``
    finds a dead run's resources; what is handed over keeps the marker as
    provenance. Temporary resources are named ``drimr-<first 8>-``.
    """

    def __init__(self, operation: str, cloud: str, **kwargs: Any) -> None:
        """Remember where to work; ``open`` connects."""
        super().__init__(operation, cloud, **kwargs)
        self.marker = recovery_marker(operation)
        self.name_prefix = recovery_prefix(operation)

    def open(self) -> Optional[str]:
        """Connect to the target project; returns None (it is not ours)."""
        if not (self.scoped_cloud or self.project_id):
            msg = "a recovery target names its project_id or a scoped cloud"
            raise TargetUnusable(msg, "target-not-configured")
        super().open()
        return None


def recovery_marker(operation: str) -> str:
    """The description of what a recovery makes."""
    return f"drim-recovery {operation}"


def recovery_prefix(operation: str) -> str:
    """The name prefix of a recovery's temporary resources."""
    return f"drimr-{operation[:8]}-"
