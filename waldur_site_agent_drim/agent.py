"""The agent's loop: fetch the operations assigned to it and execute them.

Run it where the cloud's APIs and the package store are near, for example on
an OpenStack director::

    waldur_site_drim_agent -c drim-agent.yaml

Operations are executed one at a time. Fetching an operation claims it for
the agent's Waldur user (§9.2). An operation found still running when the agent
starts was interrupted, and is reported failed rather than left hanging.
"""

from __future__ import annotations

import argparse
import logging
import sys
import time
from importlib.metadata import PackageNotFoundError, version
from typing import Any, Callable, Optional

from waldur_site_agent_drim import api as api_module
from waldur_site_agent_drim import config as config_module
from waldur_site_agent_drim import package
from waldur_site_agent_drim.backup import Aborted, Backup, Precondition
from waldur_site_agent_drim.cloud import Cloud, RbdReader

logger = logging.getLogger("waldur_site_agent_drim")


def producer_version() -> str:
    """This plugin's version, recorded in each package."""
    try:
        return version("waldur-site-agent-drim")
    except PackageNotFoundError:
        return "unknown"


def _storage_errors() -> tuple:
    from botocore.exceptions import BotoCoreError, ClientError  # noqa: PLC0415

    return (BotoCoreError, ClientError)


class Agent:
    """Executes the DR operations Waldur assigns to its user."""

    def __init__(
        self,
        config: config_module.AgentConfig,
        api: Optional[api_module.WaldurDR] = None,
        cloud_factory: Optional[Callable[[str], Any]] = None,
        s3_factory: Optional[Callable[..., Any]] = None,
    ) -> None:
        """Set up from the configuration; the factories are for tests."""
        self.config = config
        self.api = api or api_module.WaldurDR(
            config.waldur_api_url, config.waldur_api_token, config.waldur_verify_ssl
        )
        self.cloud_factory = cloud_factory or Cloud
        self.s3_factory = s3_factory or package.s3_client
        # Operations this process has started; any other running one was
        # interrupted by a restart.
        self.started: set[str] = set()

    def poll(self) -> int:
        """Execute what is waiting; returns how many operations were handled."""
        handled = 0
        for operation in self.api.pending():
            uuid = operation["uuid"]
            state = str(operation["state"]).upper()
            if state == "RUNNING" and uuid not in self.started:
                self._fail_interrupted(operation)
            elif state == "PENDING":
                self.execute(operation)
            else:
                continue
            handled += 1
        return handled

    def _fail_interrupted(self, operation: dict[str, Any]) -> None:
        emit = api_module.Emitter(self.api, operation["uuid"], operation["last_seq"])
        logger.warning("Operation %s was interrupted; reporting it failed", operation["uuid"])
        emit("failed", reasonCode="internal-error")

    def execute(self, operation: dict[str, Any]) -> None:
        """Run one operation through to a terminal event."""
        uuid = operation["uuid"]
        self.started.add(uuid)
        emit = api_module.Emitter(self.api, uuid, operation.get("last_seq", -1))
        command = self.api.command(uuid)
        emit("accepted")
        emit("started", stage="snapshot")
        try:
            if command["operation"] != "backup":
                msg = f"this DR service cannot {command['operation']} yet"
                raise Precondition(msg)
            if not command.get("store"):
                msg = "the command names no package store"
                raise Precondition(msg)
            store = self.config.store_for(command["store"])
            s3 = self.s3_factory(
                store.endpoint or command["store"]["endpoint"],
                store.region or command["store"].get("region") or "",
                store.access_key,
                store.secret_key,
                store.verify_ssl,
            )
            stored = Backup(
                command,
                self.cloud_factory(self.config.openstack.cloud),
                s3,
                emit,
                lambda: bool(self.api.command(uuid)["parameters"].get("abortRequested")),
                producer_version(),
                self.config.schema_path,
                RbdReader(self.config.rbd.pool, self.config.rbd.command, self.config.rbd.mode)
                if self.config.rbd
                else None,
                self.config.parallel_disks,
            ).run()
            emit("package-stored", **stored)
        except Aborted:
            emit("aborted")
            return
        except (Precondition, LookupError) as e:
            logger.warning("Operation %s: %s", uuid, e)
            emit("failed", reasonCode="precondition-failed")
            return
        except _storage_errors():
            logger.exception("Operation %s: package store error", uuid)
            emit("failed", reasonCode="storage-error")
            return
        except Exception:
            logger.exception("Operation %s failed", uuid)
            emit("failed", reasonCode="internal-error")
            return
        emit("completed")
        logger.info("Operation %s completed: revision %s", uuid, stored["revision"])

    def run_forever(self) -> None:
        """Poll until stopped; a failed poll is retried at the next interval."""
        while True:
            try:
                self.poll()
            except Exception:
                logger.exception("Polling Waldur failed")
            time.sleep(self.config.poll_interval)


def main(argv: Optional[list[str]] = None) -> int:
    """The ``waldur_site_drim_agent`` command."""
    parser = argparse.ArgumentParser(description=__doc__.split("\n\n")[0])
    parser.add_argument("-c", "--config", required=True, help="the agent's YAML configuration")
    parser.add_argument("--once", action="store_true", help="poll once and exit")
    args = parser.parse_args(argv)
    logging.basicConfig(
        level=logging.INFO, format="%(asctime)s %(levelname)s %(name)s: %(message)s"
    )
    agent = Agent(config_module.load(args.config))
    if args.once:
        agent.poll()
    else:
        agent.run_forever()
    return 0


if __name__ == "__main__":
    sys.exit(main())
