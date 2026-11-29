"""The agent's loop: fetch the operations assigned to it and execute them.

Run it where the cloud's APIs and the package store are near, for example on
an OpenStack director::

    waldur-drim-agent -c drim-agent.yaml

Operations are executed one at a time. Fetching an operation claims it for
the agent's Waldur user (§9.2). An operation found still running when the agent
starts was interrupted, and is reported failed rather than left hanging.
"""

from __future__ import annotations

import argparse
import logging
import logging.handlers
import sys
import time
from importlib.metadata import PackageNotFoundError, version
from typing import Any, Callable, Optional

from waldur_drim_agent import api as api_module
from waldur_drim_agent import config as config_module
from waldur_drim_agent import failures, offline, package, recover, sandbox, signing, validate
from waldur_drim_agent.backup import Aborted, Backup, Precondition, refuse_unapplied_encryption
from waldur_drim_agent.cloud import Cloud, RbdReader

logger = logging.getLogger("waldur_drim_agent")


def producer_version() -> str:
    """This plugin's version, recorded in each package."""
    try:
        return version("waldur-drim-agent")
    except PackageNotFoundError:
        return "unknown"


class Agent:
    """Executes the DR operations Waldur assigns to its user."""

    def __init__(
        self,
        config: config_module.AgentConfig,
        api: Optional[api_module.WaldurDR] = None,
        cloud_factory: Optional[Callable[[str], Any]] = None,
        s3_factory: Optional[Callable[..., Any]] = None,
        sandbox_factory: Optional[Callable[..., Any]] = None,
        recovery_factory: Optional[Callable[..., Any]] = None,
        sleep: Optional[Callable[[float], None]] = None,
        clock: Optional[Callable[[], float]] = None,
    ) -> None:
        """Set up from the configuration; the factories, sleep and clock are for tests."""
        self.config = config
        self.api = api or api_module.WaldurDR(
            config.waldur_api_url, config.waldur_api_token, config.waldur_verify_ssl
        )
        self.cloud_factory = cloud_factory or Cloud
        self.s3_factory = s3_factory or package.s3_client
        self.sandbox_factory = sandbox_factory or self._sandbox
        self.recovery_factory = recovery_factory or self._recovery_target
        self.sleep = sleep or time.sleep
        self.clock = clock
        # Operations this process has started; any other running one was
        # interrupted by a restart.
        self.started: set[str] = set()

    def poll(self) -> int:
        """Execute what is waiting; returns how many operations were handled."""
        handled = 0
        for operation in self.api.pending():
            uuid = operation["uuid"]
            state = str(operation["state"]).upper()
            if state in ("RUNNING", "WAITING_INPUT") and uuid not in self.started:
                self._fail_interrupted(operation)
            elif state == "PENDING":
                self.execute(operation)
            else:
                continue
            handled += 1
        return handled

    def _fail_interrupted(self, operation: dict[str, Any]) -> None:
        uuid = operation["uuid"]
        emit = api_module.Emitter(self.api, uuid, operation["last_seq"])
        kind = str(operation.get("operation") or "")
        try:
            if kind == "validate" and self.config.validation:
                # The restored copy of a run that died with the agent.
                self.cleanup(uuid)
            elif kind == "recover" and self.config.recovery:
                self._cleanup_recovery(uuid)
        except Exception as e:
            reason, detail = failures.report(e, uuid, kind, logger)
            emit("failed", reasonCode=reason, detail={**detail, "cause": "unexpected"})
            return
        incident = failures.incident(uuid)
        logger.error(
            "Operation %s was interrupted by a restart of the agent, incident %s; reported aborted",
            uuid,
            incident,
        )
        emit("aborted", detail={"cause": "interrupted", "incident": incident})

    def _cleanup_recovery(self, uuid: str) -> None:
        """What an interrupted recovery made: deleted, unless the target keeps it."""
        command = self.api.command(uuid)
        target = self._target(command)
        if target.keep_on_failure:
            logger.warning("Keeping what the interrupted recovery %s made (keep_on_failure)", uuid)
            return
        box = self.recovery_factory(command["taskId"], target)
        box.open()
        found = box.leftovers()
        found.pop("projects", None)
        logger.info(
            "Recovery %s left %s",
            uuid,
            ", ".join(f"{len(v)} {k}" for k, v in found.items() if v) or "nothing",
        )
        validate.teardown(box, found)

    def _sandbox(self, operation: str) -> sandbox.Sandbox:
        settings = self.config.validation
        if settings is None:
            msg = "validation is not configured"
            raise Precondition(msg, "target-not-configured")
        return sandbox.Sandbox(
            operation,
            self.config.openstack.cloud,
            project_id=settings.project_id,
            scoped_cloud=settings.cloud,
            domain_id=settings.domain_id,
            role=settings.member_role,
        )

    def _recovery_target(
        self, operation: str, target: config_module.RecoveryTargetConfig
    ) -> sandbox.RecoveryTarget:
        return sandbox.RecoveryTarget(
            operation,
            self.config.openstack.cloud,
            project_id=target.project_id,
            scoped_cloud=target.cloud,
        )

    def _target(self, command: dict[str, Any]) -> config_module.RecoveryTargetConfig:
        """The configured target of the command's DR profile."""
        settings = self.config.recovery
        if settings is None:
            msg = "recovery is not configured"
            raise Precondition(msg, "target-not-configured")
        profile = (command.get("parameters") or {}).get("profile")
        if not profile:
            msg = "the recover command names no DR profile"
            raise Precondition(msg, "profile-missing")
        target = settings.targets.get(str(profile))
        if target is None:
            msg = f"no recovery target is configured for the DR profile {profile!r}"
            raise Precondition(msg, "target-not-configured", profile=str(profile))
        return target

    def _recovery(
        self, command: dict[str, Any], emit: Callable[..., Any], uuid: str
    ) -> recover.Recovery:
        target = self._target(command)
        settings = self.config.recovery
        assert settings is not None  # noqa: S101 — _target checked it
        s3 = self._s3(command)
        return recover.Recovery(
            command,
            self.recovery_factory(command["taskId"], target),
            s3,
            emit,
            lambda: self.api.command(uuid),
            settings,
            target,
            settings.parallel_restores or self.config.parallel_disks,
            sleep=self.sleep,
            clock=self.clock,
            verify_first=settings.verify_first,
        )

    def cleanup(self, operation: str) -> dict[str, list[str]]:
        """Delete what a validation run left; returns what could not be deleted."""
        settings = self.config.validation
        box = self.sandbox_factory(operation)
        if settings is not None and (settings.project_id or settings.cloud):
            box.open()
            found = box.leftovers()
        else:
            # The run's own project, and everything in it.
            project = box.find_project()
            found = {"projects": [project] if project else []}
        logger.info(
            "Operation %s left %s",
            operation,
            ", ".join(f"{len(v)} {k}" for k, v in found.items() if v) or "nothing",
        )
        validate.teardown(box, found)
        return {k: v for k, v in found.items() if v}

    def _s3(self, command: dict[str, Any]) -> Any:
        if not command.get("store"):
            msg = "the command names no package store"
            raise Precondition(msg, "store-not-configured")
        named = command["store"]
        store = self.config.store_for(named)
        if not store.endpoint:
            msg = f"the store {store.bucket!r} has no configured endpoint"
            raise Precondition(msg, "store-not-configured", resource="store")
        if named.get("bucket") != store.bucket:
            msg = f"the command names bucket {named.get('bucket')!r}, not the configured {store.bucket!r}"
            raise Precondition(msg, "store-mismatch", resource="store")
        known = (store.waldur_endpoint or store.endpoint).rstrip("/")
        if named.get("endpoint") and str(named["endpoint"]).rstrip("/") != known:
            msg = f"the command names endpoint {named['endpoint']!r}, not the configured {known!r}"
            raise Precondition(msg, "store-mismatch", resource="store")
        # From here on the configured store is the only one used.
        command["store"] = {**named, "bucket": store.bucket, "endpoint": store.endpoint}
        if store.kms_key_id:
            command["store"]["kms_key_id"] = store.kms_key_id
        return self.s3_factory(
            store.endpoint,
            store.region or named.get("region") or "",
            store.access_key,
            store.secret_key,
            store.verify_ssl,
        )

    def _validation(
        self,
        command: dict[str, Any],
        emit: Callable[..., Any],
        abort: Callable[[], bool],
        uuid: str,
    ) -> validate.Validation:
        settings = self.config.validation
        if settings is None:
            msg = "validation is not configured"
            raise Precondition(msg, "target-not-configured")
        if not self.config.signing_key_path:
            msg = "no signing key is configured: an unsigned report is no evidence"
            raise Precondition(msg, "signing-key-missing")
        try:
            signer = signing.Signer.load(self.config.signing_key_path)
        except signing.SigningKeyError as e:
            raise Precondition(str(e), "signing-key-missing") from e
        s3 = self._s3(command)
        return validate.Validation(
            command,
            self.sandbox_factory(command["taskId"]),
            s3,
            emit,
            abort,
            producer_version(),
            signer,
            settings,
            settings.parallel_restores or self.config.parallel_disks,
            sleep=self.sleep,
            schema_path=self.config.schema_path,
            read_command=lambda: self.api.command(uuid),
            clock=self.clock,
        )

    def execute(self, operation: dict[str, Any]) -> None:
        """Run one operation through to a terminal event."""
        uuid = operation["uuid"]
        self.started.add(uuid)
        emit = api_module.Emitter(self.api, uuid, operation.get("last_seq", -1))
        command = self.api.command(uuid)
        kind = command.get("operation")
        emit("accepted")
        emit("started", stage="restore" if kind in ("validate", "recover") else "snapshot")

        def abort() -> bool:
            try:
                return bool(self.api.command(uuid)["parameters"].get("abortRequested"))
            except api_module.Unavailable:
                # Waldur being down is no reason to stop: carry on, and see
                # an abort at the next check that reaches it.
                logger.warning("Operation %s: cannot read the command; carrying on", uuid)
                return False

        try:
            if kind == "validate":
                summary = self._validation(command, emit, abort, uuid).run()
                emit("validation-summary", **summary)
                emit("completed")
                logger.info(
                    "Operation %s completed: revision %s %s",
                    uuid,
                    summary["revision"],
                    summary["verdict"],
                )
                return
            if kind == "recover":
                recovered = self._recovery(command, emit, uuid).run()
                emit("completed")
                logger.info("Operation %s completed: recovered %s", uuid, recovered)
                return
            if kind != "backup":
                msg = f"this DR service cannot {kind} yet"
                raise Precondition(msg, "unsupported-operation")
            refuse_unapplied_encryption(command.get("store") or {})
            s3 = self._s3(command)
            stored = Backup(
                command,
                self.cloud_factory(self.config.openstack.cloud),
                s3,
                emit,
                abort,
                producer_version(),
                self.config.schema_path,
                RbdReader(self.config.rbd.pool, self.config.rbd.command, self.config.rbd.mode)
                if self.config.rbd
                else None,
                self.config.parallel_disks,
                self.config.openstack.allowed_projects,
            ).run()
            emit("package-stored", **stored)
        except Aborted:
            logger.info("Operation %s aborted as Waldur asked", uuid)
            emit("aborted", detail={"cause": "abort-requested"})
            return
        except recover.Ended as e:
            # Waldur has failed the operation already; nothing more to say.
            logger.warning("Operation %s: %s", uuid, e)
            return
        except Exception as e:
            # One place says why (§9.7): a cause and references for Waldur,
            # the exception and its traceback for the log, under one incident.
            reason, detail = failures.report(e, uuid, str(kind or ""), logger)
            emit("failed", reasonCode=reason, detail=detail)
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


LOG_FORMAT = "%(asctime)s %(levelname)s %(name)s: %(message)s"


def setup_logging(config: config_module.AgentConfig) -> None:
    """Log to stderr and, with ``log_file``, to a rotated file that a
    restart appends to instead of truncating."""
    root = logging.getLogger()
    root.setLevel(logging.INFO)
    formatter = logging.Formatter(LOG_FORMAT)
    for handler in list(root.handlers):
        if getattr(handler, "_drim", False):
            root.removeHandler(handler)
            handler.close()
    handlers: list[logging.Handler] = [logging.StreamHandler()]
    if config.log_file:
        handlers.append(
            logging.handlers.RotatingFileHandler(
                config.log_file,
                mode="a",
                maxBytes=config.log_max_bytes,
                backupCount=config.log_backups,
                encoding="utf-8",
            )
        )
    for handler in handlers:
        handler.setFormatter(formatter)
        handler._drim = True  # type: ignore[attr-defined]
        root.addHandler(handler)


def print_fingerprint(config: config_module.AgentConfig) -> int:
    """Print the signing key's fingerprint and public key; 2 without a usable key."""
    if not config.signing_key_path:
        print("no signing_key_path is configured", file=sys.stderr)  # noqa: T201
        return 2
    try:
        signer = signing.Signer.load(config.signing_key_path)
    except signing.SigningKeyError as e:
        print(e, file=sys.stderr)  # noqa: T201
        return 2
    print(signer.fingerprint())  # noqa: T201
    print(signer.public_pem().decode(), end="")  # noqa: T201
    return 0


def main(argv: Optional[list[str]] = None) -> int:
    """The ``waldur-drim-agent`` command."""
    parser = argparse.ArgumentParser(description=__doc__.split("\n\n")[0])
    parser.add_argument("-c", "--config", help="the agent's YAML configuration")
    parser.add_argument("--once", action="store_true", help="poll once and exit")
    parser.add_argument(
        "--print-fingerprint",
        action="store_true",
        help="print the fingerprint and public key of signing_key_path, to register in Waldur",
    )
    commands = parser.add_subparsers(dest="command")
    cleanup = commands.add_parser(
        "cleanup", help="delete what a validation run left in the validation project"
    )
    cleanup.add_argument("--operation", required=True, help="the operation's UUID")
    offline.add_parser(commands)
    args = parser.parse_args(argv)
    if not args.config:
        parser.error("the configuration (-c) is required")
    config = config_module.load(args.config)
    setup_logging(config)
    if args.command == "offline":
        # Break-glass: the package store only; no Waldur client is made.
        return offline.main(args, config)
    if args.print_fingerprint:
        return print_fingerprint(config)
    agent = Agent(config)
    if args.command == "cleanup":
        left = agent.cleanup(args.operation.replace("-", ""))
        return 1 if left else 0
    if args.once:
        agent.poll()
    else:
        agent.run_forever()
    return 0


if __name__ == "__main__":
    sys.exit(main())
