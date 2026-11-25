"""The validation project: where a package is restored to be checked (§8.3).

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
import time
from collections.abc import Iterable
from typing import Any, Callable, Optional

logger = logging.getLogger(__name__)

POLL_SECONDS = 3
IMAGE_TIMEOUT = 3 * 60 * 60
VOLUME_TIMEOUT = 60 * 60
DELETE_TIMEOUT = 10 * 60
BUSY_VOLUME = ("in-use", "attaching", "detaching", "reserved", "creating", "downloading")
KINDS = ("servers", "ports", "volumes", "images", "groups", "networks")


def marker(operation: str) -> str:
    """The description of what a run makes."""
    return f"drim-validation {operation}"


def image_tag(operation: str) -> str:
    """The tag on a run's images."""
    return f"drim-operation:{operation}"


def prefix(operation: str) -> str:
    """The name prefix of what a run makes."""
    return f"drimv-{operation[:8]}-"


class Sandbox:
    """OpenStack calls in the validation project."""

    def __init__(
        self,
        operation: str,
        project_id: str,
        cloud: str,
        scoped_cloud: Optional[str] = None,
        connect: Optional[Callable[..., Any]] = None,
    ) -> None:
        """Connect to ``scoped_cloud``, or re-scope ``cloud`` to the project."""
        if connect is None:
            import openstack  # noqa: PLC0415 — heavy, and only the agent needs it

            connect = openstack.connect
        if scoped_cloud:
            self.conn = connect(cloud=scoped_cloud)
        else:
            # A bare string is taken for a project name; the id goes in a dict.
            self.conn = connect(cloud=cloud).connect_as_project({"id": project_id})
        self.operation = operation
        self.project_id = project_id
        self.marker = marker(operation)
        self.metadata = {"drim-operation": operation}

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
                raise RuntimeError(msg)
            if time.monotonic() > deadline:
                msg = f"{what} still {status}"
                raise TimeoutError(msg)
            time.sleep(POLL_SECONDS)

    # --- lookups -------------------------------------------------------

    def flavor_id(self, name_or_id: str) -> str:
        """A flavor by name or id."""
        return self.conn.compute.find_flavor(name_or_id, ignore_missing=False).id

    def smallest_flavor(self, cpu: int, ram_mib: int) -> str:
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
            raise LookupError(msg)
        best = min(candidates, key=lambda f: (f.vcpus, f.ram, f.disk or 0, f.name))
        return best.id

    def image_id(self, name_or_id: str) -> str:
        """An image by name or id."""
        return self.conn.image.find_image(name_or_id, ignore_missing=False).id

    # --- network -------------------------------------------------------

    def create_network(
        self, name: str, cidr: str, allocation_pools: Optional[list[dict[str, str]]] = None
    ) -> tuple[str, str]:
        """An isolated network: no router, no gateway; returns network and subnet."""
        network = self.conn.network.create_network(name=name, description=self.marker)
        attrs: dict[str, Any] = {
            "network_id": network.id,
            "name": name,
            "description": self.marker,
            "ip_version": 4,
            "cidr": cidr,
            "gateway_ip": None,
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
        """Delete an image."""
        self.conn.image.delete_image(image_id, ignore_missing=True)

    def delete_group(self, group_id: str) -> None:
        """Delete a security group."""
        self.conn.network.delete_security_group(group_id, ignore_missing=True)

    def delete_network(self, network_id: str) -> None:
        """Delete a network with its subnets."""
        self.conn.network.delete_network(network_id, ignore_missing=True)

    def delete(self, kind: str, resource_id: str) -> None:
        """Delete one resource of a ``KINDS`` kind."""
        {
            "servers": self.delete_server,
            "ports": self.delete_port,
            "volumes": self.delete_volume,
            "images": self.delete_image,
            "groups": self.delete_group,
            "networks": self.delete_network,
        }[kind](resource_id)

    def leftovers(self) -> dict[str, list[str]]:
        """What a run of this operation made and did not delete."""
        name = prefix(self.operation)
        found: dict[str, list[str]] = {kind: [] for kind in KINDS}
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
        found["networks"] = [
            n.id for n in net.networks(project_id=self.project_id) if n.description == self.marker
        ]
        return found
