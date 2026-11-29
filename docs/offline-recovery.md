# Break-glass recovery without Waldur

When Waldur itself is down, the agent can list, verify and recover packages
from the package store alone, with `waldur-drim-agent offline …`. These
commands never contact Waldur (no API client is even made); everything
Waldur supplies online comes from the agent's configuration, the package and
the operator instead.

## Prerequisites, kept outside Waldur

Keep these where they survive a Waldur outage, on the director next to the
agent, say, and test them before you need them:

- the agent's configuration file with the **store credentials**
  (`stores[]`, with `endpoint`), the **recovery target**
  (`recovery.targets.<profile>` with its `project_id`, `probe_image` and
  `probe_flavor`) and `openstack.cloud`;
- `clouds.yaml` for that cloud;
- the **signing key** (`signing_key_path`): an offline recovery's report is
  signed, and without a key it is refused;
- for the trust anchor (below), either the **index SHA-256** of the revisions
  you would recover, or `offline.trusted_report_keys`:

```yaml
offline:
  trusted_report_keys:          # validation reports signed by these vouch for a package
    - SHA256:3b6f…              # waldur-drim-agent -c drim-agent.yaml --print-fingerprint
  log_dir: /var/log/drim-agent  # the local event log and a copy of each report
```

## Commands

```bash
# What the store holds: infosystems, complete revisions, index SHA-256,
# size, disks, and the newest validation's verdict and signature.
waldur-drim-agent offline list -c drim-agent.yaml [--store <uuid|bucket>] [--infosystem <id>]

# Verify a revision without restoring anything: the index, every artifact's
# SHA-256 (disks streamed, raw and compressed), the manifest against the
# schema_path (by default the bundled DRIM schema). Exit 0 intact and anchored, 1 a mismatch,
# 3 intact but nothing vouches for it.
waldur-drim-agent offline verify -c drim-agent.yaml --infosystem <id> \
    [--revision <rev>|latest] [--index-sha256 <hex>]

# Recover into a configured target.
waldur-drim-agent offline recover -c drim-agent.yaml --infosystem <id> \
    --target <profile> [--revision <rev>|latest] \
    --index-sha256 <hex> \
    --gates interactive|file|skip [--gates-file gates.yaml] [--operator <name>] \
    --yes-waldur-is-unavailable

# Later: the offline recoveries recorded in the store, for Waldur to import.
waldur-drim-agent offline reconcile -c drim-agent.yaml --infosystem <id>
```

`--store` may be left out when one store is configured. `latest` is the
newest **complete** revision: one whose `index.json` exists, never one still
being written. Exit code 2 means refused before anything was made (the
reason is printed); 130 an aborted recovery.

Offline, every disk is verified in full before anything is made, as with
`verify_first` (`--no-verify-first` checks them while they restore instead,
recorded as a warning in the report). A package refused before anything was
made exits 2, like any refusal; a failure once resources exist exits 1.

The recovery is the online one (see Recovery): the same package checks, the
same order, the same teardown on failure or Ctrl-C unless `keep_on_failure`,
the same project and store rules. Only the controller differs: the command
is built from the package's own `manifest.yaml` (its recover gates, from
`spec.gates` or the earlier `spec.recovery.gates`, `spec.profiles` and runbook, as Waldur froze them at backup), checked
against the anchored index before use, and the configured store and target.

## The trust anchor

Online, Waldur's `indexChecksum` says which package is the real one. Offline,
one of these must hold, tried in this order, or nothing is recovered:

1. `--index-sha256 <hex>` equals the SHA-256 of the revision's `index.json`.
   A mismatch is refused outright, never passed on to the next rule.
2. A validation report of that revision (`validations/<run>/report.json`)
   whose Ed25519 signature verifies, whose key's fingerprint is in
   `offline.trusted_report_keys`, and which names the same infosystem,
   revision and index SHA-256. The key is the one pinned in the config,
   never the `.pub` next to the report alone. A verdict other than `passed`
   is recorded as a warning.
3. `--trust-store`: the package is taken as it is in the store. Recorded as
   a warning in the report, since anyone who can write to the store could
   have changed it.

`index.json` lists every artifact's SHA-256, so anchoring it anchors the
whole package: every artifact is checked against it before it is used, and
the disks while they stream.

**Record the index SHA-256 in advance.** Waldur shows it as the package's
**Index SHA-256** (DR tab, packages), and it is `package.indexSha256` in
every validation report (`report.json` in the store, and wherever Waldur
renders or exports the validation history). Keep the latest validated
revision and its index SHA-256 in your runbook or password safe after each
validation, so it is at hand in a disaster; or pin the validation key, so
the store's own signed reports serve.

## Gates offline

The package's recover gates still stop the recovery at their positions,
`before-level` ones included (shown as `before-level <n>`):

- **`interactive`** (default): each gate prints its title, kind, position
  and its runbook section, and asks for names. An approval gate needs that
  many **distinct** approvers, never the operator; a secret gate needs that
  many custodians per secret name, who supply the secret on the target
  themselves (only their names are typed, never a value); a manual step
  needs `DONE` typed and the name of who did it. Ctrl-C or end of input at a
  prompt aborts.
- **`file`**: decisions from a YAML file, checked against every gate before
  anything is made:

  ```yaml
  decisions:
    - {gate: <id>, action: approve, by: alice, at: "2026-11-25T04:00:00Z"}
    - {gate: <id>, action: approve, by: bob}
    - {gate: <id>, action: confirm, secret: vault-unseal, by: carol}
    - {gate: <id>, action: complete, by: dave}
  ```

  Only `gate`, `action`, `by`, `at`, `secret` (a name) and `comment` are
  accepted; a file with anything else, such as a `value`, is refused.
- **`skip`**: no gate stops the run; each is recorded as skipped.

Every offline recovery needs `--yes-waldur-is-unavailable`.

## What it leaves

Events go to the terminal (stage, component, disk, bytes and ETA) and as the
protocol's JSON Lines to `<log_dir>/drim-recovery-<run>.jsonl`. At the end,
whatever the outcome, the run writes into the package's prefix, and a copy
under `<log_dir>/drim-recovery-<run>/`:

- `recoveries/<run>/events.jsonl`: every event, as Waldur would have got it;
- `recoveries/<run>/report.json`: `kind: DRIMOfflineRecoveryReport`, run,
  infosystem, revision, `package.indexSha256`, target, the trust anchor
  used, operator, each gate's decision with who and when, outcome and
  reason, what was recovered, start, finish and duration, and warnings;
- `report.json.sig` and `report.json.pub`: its Ed25519 signature with
  `signing_key_path`, verifiable as a validation report is.

`offline reconcile` lists these, with their signatures checked, as the
summary Waldur would import once it is back.
