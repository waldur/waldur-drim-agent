# Recovery

A `recover` operation restores a package revision into a DR profile's
target and hands the system over, running (DRIM §8.3 `recovery` launch
mode). The command names the revision (`parameters.revision`, with its
`indexChecksum`) and the profile (`parameters.profile`, the profile's DRIM
name). The package's own `manifest.yaml` says what to restore; the command's
manifest adds the profiles and the gates (`spec.gates`, see Gates) as the DR
policy had them when the recovery was requested.

## Recovery configuration

```yaml
recovery:
  targets:
    dr-site-frankfurt:          # the profile's DRIM name (parameters.profile)
      project_id: <existing OpenStack project>   # or cloud: <clouds.yaml entry scoped to it>
      external_network: public  # optional: route the recreated subnets to it
      networks:                 # optional: attach to an existing network instead
        backend: dr-backend     #   manifest network -> target network (name or id)
      flavor_overrides:         # optional: component -> flavor
        db-1: m1.xlarge
      keep_on_failure: false    # keep what a failed or aborted run made
  # The probe that checks startup gates from inside the target: an image with
  # python3, bash, ssh and cloud-init, and a flavor for it. Required when the
  # manifest has tcp or http startup gates.
  probe_image: Rocky 9
  probe_flavor: m1.small
  boot_timeout: 600             # seconds a server has to boot
  gate_poll_interval: 15        # 10-30: how often a waiting run re-reads the command
  verify_first: false           # true: read every disk in full before anything is made
  parallel_restores: 4          # default: parallel_disks
```

Without `recovery`, or without a target for the command's profile, the
operation fails with `precondition-failed` before anything is made. The
agent's OpenStack account needs a role in the target project (or use
`cloud`). The project's quotas are not touched.

## What a recovery does

1. **Package.** `index.json` against `indexChecksum` and its own
   `infosystemId` and `revision` against the ones asked for (a byte-identical
   copy of another revision keeps the checksum, not its name), every small
   artifact's size and SHA-256, every disk present. With `verify_first`,
   every disk is also streamed through its compressed and raw SHA-256 here,
   reading the package twice. A mismatch fails the operation with
   `validation-failed` (the artifact in the event's detail) before anything
   is made in the target, and before anyone is asked to clear a gate.
   Without `verify_first` a corrupt disk is caught while it restores, and
   what was made is torn down.
2. **Gates `before-transfer`.**
3. **Transfer.** Each disk streams from the store into Glance, its SHA-256
   checked on the way (§8.1), then a volume is made from each, named
   `<component>-disk-<n>`.
4. **Gates `after-restore`.**
5. **Network.** Each manifest network is recreated under its own name with
   the captured CIDR and gateway, or with the profile's `subnet` for it
   (`from-profile` addressing), or replaced by the target's mapped network.
   Recreated subnets get a router to `external_network` when the target
   names one; without it they are unrouted and routing is part of the
   hand-over. Security groups are recreated under their own names with the
   captured rules, ingress and egress, `remoteRef` mapped to the recreated
   group and literal CIDRs mapped to the renumbered subnet where it moved.
   Each interface gets a port at its captured address when that is free
   and inside the subnet, else one from DHCP.
6. **Boot.** Servers, named after their components, boot level by level of
   the `depends-on` graph, `bootOrder` breaking ties (§6.4); a cycle is
   refused. Before a level boots, the startup gates on its edges must pass:
   the probe VM (on every network, in a group every recovered port admits
   while the run lasts) tries the gate's `target` (`tcp`: a connect;
   `http`: any 2xx/3xx) until it answers. `from: <component>` is honoured
   when that component boots in an earlier level: the probe then runs the
   check there over SSH with the run's throwaway key, which only that
   component's server is booted with. Otherwise, including `from:
   dr-service`, the probe checks from itself. A gate that does not pass
   within its `timeoutSeconds` (600 by default), or whose probe fails, fails
   the recovery with `precondition-failed`, the dependent component in the
   detail, and the dependent is never created (§6.4). `check: none` is
   logged and not waited for; a `script` gate is refused up front.
7. **Gates `before-level` and `before-applications` stop the boot.** A
   `before-level` gate with `level: n` stops once every component of levels
   1 … n−1 has booted and passed its startup gates, before any level-n
   component is created. Level 1 is the components that depend on nothing,
   level n those whose deepest `depends-on` chain is n−1 long. A gate whose
   level the manifest does not have stops after the last level, before the
   `before-checks` gates, and the agent logs (and records in the summary)
   that it did. The `before-applications` gates fall between two boot
   phases (§9.6), decided by each component's `role` (`web`, `application`, `database`,
   `storage`, `access`, `infrastructure`, `other`):
   1. first every component that is not `web` or `application` and whose
      dependency closure (everything it depends on, transitively) holds
      none: the databases, storage, a bastion over the database only;
   2. then the `before-applications` gates: a vault to unseal, a database
      to check, before anything connects to it;
   3. then the `web` and `application` components and everything that
      depends on them (a bastion over the web tier).

   Dependency order and startup gates hold within and across the phases: a
   startup gate from an application component to a database still holds
   the application until the database answers. Progress events say
   `step: booting` while a level boots and `step: waiting` while a startup
   gate waits. A manifest without any roles boots everything first and
   opens the `before-applications` gates after the last component booted;
   the agent logs a warning and the recovery's summary (and an offline
   report) records "manifest has no component roles; before-applications
   gates opened after every component booted". The agent does not run the
   application checks of a recovery: the `before-applications` gate is
   where people run or confirm them.

   Where a `before-level` gate and the `before-applications` gates fall
   between the same two components, the `before-level` gate waits first.
   A `before-level` gate also orders the boot: every component below its
   level boots before any at or above it, phases included. Where that
   would boot a component the applications do not need after an
   application component, the `before-applications` gates cannot stop where
   §9.6 puts them, and the recovery is refused before anything is made
   (`precondition-failed`, `unsupported-operation`, the gate in the
   detail).
8. **Gates `before-checks`, then `before-handover`.** The agent runs no
   application checks in a recovery, so the two follow each other once
   everything is up (and after any gate that stops after the last level).
9. **Hand-over.** The probe, its ports, the admit/control groups (taken off
   the recovered ports first), the run's key and the images are deleted.
   The recovered servers, volumes, ports, networks, router and security
   groups stay, running, and keep their `drim-recovery <operation>`
   description or `drim-operation` metadata as provenance. No floating IPs
   are allocated and DNS is not changed: cut-over is manual (§8.3).

## Base images (Ceph-backed Glance and Cinder)

Each disk is restored through a Glance image, and a volume is made from it.
Where Glance and Cinder share a Ceph cluster, that volume is a copy-on-write
**clone** of the image, so Glance refuses to delete the image (409) for as
long as the volume exists. Cinder has no API to flatten a volume, nor to
write a volume without an image, so the agent cannot avoid this from the
outside. At hand-over it therefore:

- deletes every image it can: on other backends, or where the deployment
  flattens clones, nothing is left;
- keeps an image Glance refuses to delete as part of the recovered system:
  renamed `<component>-disk-<n>-base` (beside the volume
  `<component>-disk-<n>`), tagged `drim-base`, private to the target project,
  and listed in the recovery's summary (`baseImages`, in the agent log and
  in an offline run's report). This is expected, not an error, and logged
  at INFO.

The trade-off: a base image costs no space of its own (the clone shares its
data), but it stays until its volume is flattened (`rbd flatten`, by the
cloud's operators) or deleted. Then delete it:

```bash
waldur-drim-agent offline cleanup-bases -c drim-agent.yaml --target <profile>
```

which deletes every `drim-base` image of the target project no volume clones
from any more, and lists those still in use (exit 1 while any is left).

## Gates

The manifest's `spec.gates` lists the gates of every operation (§9.6):

```yaml
spec:
  gates:
    - {id: 3f2a…, operation: recover, position: before-transfer, kind: approval,
       title: Cross-border release, approvalsRequired: 2, timeoutSeconds: 86400}
    - {id: 9c1d…, operation: recover, position: before-level, level: 2, kind: secret,
       title: Unseal the vault, secrets: [vault-unseal], confirmationsRequired: 3}
    - {id: 41aa…, operation: validate, position: before-teardown, kind: manual,
       title: Inspect the clone, timeoutSeconds: 3600}
```

An operation reads only its own gates. The earlier form, `spec.recovery.gates`
without `operation`, is read as `recover` gates when `spec.gates` is absent.
The positions:

| Position | `recover` | `validate` | Stops |
|---|---|---|---|
| `before-transfer` | ✓ | ✓ | before the disks are moved (in a validation, before the tenant is made) |
| `after-restore` | ✓ | ✓ | volumes made, nothing booted |
| `before-level` + `level` (≥ 2) | ✓ | ✓ | before boot level `level` |
| `before-applications` | ✓ | ✓ | between the infrastructure and the applications |
| `before-checks` | ✓ | ✓ | everything booted; in a validation before the in-guest checks |
| `before-handover` | ✓ | — | before the recovery hands over |
| `before-teardown` | — | ✓ | before the validation's tenant is deleted |

A gate of the operation at a position it does not have (or `failback`'s
`before-freeze`, `before-switchover`, `before-decommission`) refuses the
operation before anything is made: `failed`, `precondition-failed`, cause
`unsupported-operation`, the gate in the detail. A malformed gate (no id, a
`before-level` without an integer `level` of 2 or more) is `schema-invalid`.
This agent does not implement `failback`: a `failback` command fails the same
way, `unsupported-operation`.

At each position, each of the operation's gates there, in list order:

1. the agent posts `state-changed` `{state: WAITING_INPUT, instructionsRef:
   manifest:gates/<id>}`; Waldur opens the gate and people approve, confirm
   or complete it there;
2. every `gate_poll_interval` seconds the agent re-reads the command and
   finds the gate in its `gates` section:
   - `cleared`: it posts `state-changed` `{state: RUNNING}` and goes on;
   - `timed-out` (or the operation already ended): Waldur has failed the
     operation with `input-timeout`; the agent stops, posts nothing more,
     and tears down;
   - `parameters.abortRequested`: it tears down and posts `aborted`.

If Waldur shows neither for `timeoutSeconds` plus ten minutes, the agent
fails the operation itself with `input-timeout`. A validation waits the
same way (`validation.gate_poll_interval`), and deletes its tenant on every
way out: cleared, timed out or aborted at a gate. A validation's level
durations leave out the time spent waiting at gates; `cloneSeconds` does not. A secret gate is just
another wait: custodians act on the target and confirm in Waldur; no secret
value passes through the agent or Waldur.

The events of a recovery with an approval gate before the transfer and a
manual step before the hand-over:

```text
accepted
started              stage=restore
progress             stage=verify   artifact=…, step=reading
state-changed        WAITING_INPUT  instructionsRef=manifest:gates/<approval>
state-changed        RUNNING
progress             stage=restore  component, artifact, step=preparing|reading|stored, bytes, items
progress             stage=verify   component=<dependent>, items   (while a startup gate waits)
progress             stage=restore  itemsDone/itemsTotal (servers up)
state-changed        WAITING_INPUT  instructionsRef=manifest:gates/<manual>
state-changed        RUNNING
progress             stage=cleanup  (hand-over)
progress             stage=restore  step=finalizing, itemsDone/itemsTotal = components recovered
completed
```

## Failure and cleanup

A recovery that fails or is aborted before the hand-over deletes what it
made (servers, ports, volumes, images, groups, router, networks, key),
unless the target sets `keep_on_failure: true`. Networks a target maps are
never deleted. A recovery the agent finds interrupted (`RUNNING` or
`WAITING_INPUT` when it starts) is cleaned up the same way, by its markers
in the target project, and reported failed.

## Schema

Packages backed up from a policy with gates carry `spec.gates` (older ones
`spec.recovery`) in their manifest, and each package ships the schema at
`schema_path`. By default that is the copy of the
[DRIM specification's](https://github.com/waldur/drim-spec) `drim/v1beta1`
manifest schema bundled with the agent (`waldur_drim_agent/spec/`, pinned in
`SPEC.json`), which defines `spec.gates` (`$defs.gate`). Pointing
`schema_path` at an older schema makes `spec` refuse the extra property, and a
validation's `manifest-schema` check of such a package fails.
