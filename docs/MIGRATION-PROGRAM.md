# Migration program: burn-down backfill and the canary entry gate

The migration program groups findings into dependency-ordered waves and tracks
them against CNSA 2.0, NIST IR 8547 or OMB M-26-15. This page covers two parts
of it:

- the **burn-down backfill**, which rebuilds history from before burn-down
  snapshots began;
- the **interop canary entry gate**, which can make the hybrid canary a hard
  requirement for starting a wave.

The waves, the timelines and the M-23-02 export are described in the README
and in `crates/qw-cbom/src/migration_program.rs`.

## Burn-down backfill

The gateway records a burn-down snapshot after every scan that changes the
remaining work. Scans from before the first snapshot were not counted. The
backfill rebuilds burn-down points for that earlier period from data the store
already holds.

```sh
qw migration backfill --data ./data --tenant default [--config quantawatch.yaml] [--dry-run] [--json]
```

```http
POST /api/migration/backfill            # needs migration:write (operator, admin)
POST /api/migration/backfill?dryRun=1   # report only, write nothing
```

The response holds `inserted`, `alreadyPresent`, `refused`, `noOlderData`, a
one-line `summary`, and the `plan`. The plan lists the derived `points`, the
`skipped` dates with a reason for each, the `cutoff` and the `method`.

### What it guarantees

- **Idempotent.** Derived points are keyed by tenant, timeline and timestamp.
  A second run with the same data writes nothing (`alreadyPresent`).
- **Never touches real snapshots.** Derived points are stored in their own
  table (`migration_snapshots_derived`). The backfill only writes points that
  are strictly earlier than the first live snapshot. It never reads a live
  snapshot row in order to change it, and it never replaces or deletes one. The
  live "unchanged since the last snapshot" check still compares against live
  snapshots only.
- **Marked.** Every point the backfill creates carries `"derived": true` and
  `"source": "backfill"`. `GET /api/migration/burndown` returns them among the
  `points`, with a `derivedPoints` count. The dashboard draws them as a
  lighter, dotted line with its own legend entry. They count toward velocity,
  because they are observed data.
- **Same rules as live snapshots.** Each point is computed by the same
  `build_program` classification, using the tenant's current settings,
  timeline and asset context. The result is then counted the same way as a live
  snapshot. A point is skipped when its remaining work is unchanged from the
  previous point, as live snapshots are.
- **No older data, no action.** If no scans completed before snapshots began,
  the backfill says `Nothing to backfill` (`noOlderData: true`) and writes
  nothing.

### Which dates the stored data supports

The store keeps two kinds of record:

- one record per scan: when it ran, the scanner, the target address and how
  many findings it reported;
- one row per finding (location + title). Each scan that sees the finding
  again overwrites the row, so the row holds the latest observation.

A live snapshot at time T counts the rows that existed at T, with their
contents at T. The backfill emits a point for time T only when the stored data
determines that state:

- A row last observed at or before T still has the contents it had at T.
- A row first observed after T did not exist at T.
- Sometimes a scan reported more findings than the rows that still point at
  it. Later scans overwrote the missing observations. In that case T is
  supported only if every finding that might have been lost there was observed
  again by T, so its state at T is still on record. A finding counts as
  possibly lost if the same scanner later reported it for the same target. If
  the lost findings cannot be traced at all, no point at or after that scan is
  emitted.

For each UTC date with older scans, the backfill emits one point, at the
latest scan that day whose state is fully on record. Every other date appears
in `skipped` with the reason.

What this means in practice:

- Recurring scans of the same targets overwrite one another. History before
  the latest scan of such a target is usually not recoverable, and the
  backfill reports that rather than guessing.
- Growth is recoverable: targets onboarded one after another, each scanned
  before snapshots began.
- A store that still holds append-only finding rows (never deduplicated) is
  fully recoverable.

Known approximations:

- Triage status (acknowledged / suppressed) and in-place re-verification
  (`POST /api/findings/{id}/verify`) are not timestamped in the store, so a
  row's current triage applies to its derived points.
- Asset context (owners, criticality, CMDB) is today's context.
- CBOM imports are not inputs to the live program, so the backfill does not
  use them either.

## Interop canary as a wave entry gate

The servers wave (`w4-servers`) lists "Interop canary passes for each target"
among its entry criteria. By default that criterion is **advisory**: the
program reports each target's canary but never blocks. A wave can instead be
given an entry rule that makes the canary a hard gate.

### Entry rules

Set entry rules per tenant through the API:

```http
PUT /api/migration/settings
{ "timeline": "cnsa2",
  "waveEntry": { "w4-servers": { "requireCanary": "path_tolerant", "maxCanaryAgeDays": 30 } } }
```

Or set them for the whole gateway in `quantawatch.yaml`:

```yaml
migration:
  waves:
    w4-servers:
      entry:
        require_canary: path_tolerant   # advisory (default) | path_tolerant | pass
        max_canary_age_days: 30         # default 30
        # canary_targets: ["shop.example.com:443"]   # default: the wave's host:port assets
```

| `require_canary` | A target passes when its latest canary verdict is |
|---|---|
| `advisory` (default) | (never blocks; reported as if `pass`) |
| `path_tolerant` | `ready_for_hybrid_required`, `already_hybrid_required` or `server_not_hybrid`: the path carries the large hybrid ClientHello |
| `pass` | `ready_for_hybrid_required` or `already_hybrid_required` (`safeToRequireHybrid`) |

`path_tolerant` is the gate for entering the servers wave. That wave's job is
to make servers support and prefer hybrid, so a server that does not yet pick
hybrid is expected at that point. `pass` is for a gate on requiring hybrid.

When both a tenant rule and a gateway rule apply, they combine to the stricter
of the two: the higher requirement, the shorter age limit, and the union of
targets. A tenant can therefore tighten a configured gate but not loosen it.
When a request changes the rule and starts the wave at the same time, the
stricter of the old and new rule applies. A gate cannot be dropped and
bypassed in one request.

### What a gate blocks

A wave with a non-advisory rule cannot move off `planned`, to `in_progress` or
to `done`, while any target's latest canary:

- is **failing** (its verdict does not meet the requirement), or
- is **stale** (older than `max_canary_age_days`), or
- has **never run**.

A gated wave with no `host:port` assets and no `canaryTargets` is also blocked,
because a gate with nothing to check fails closed. Moving a wave that has
already started (`in_progress` to `done`) is not re-gated.

The API answers `409 Conflict` and saves nothing:

```json
{ "error": "wave w4-servers cannot be marked in_progress: its entry gate requires a 'pass' interop canary, fresh within 14 days, for every target (shop.example.com:443: canary never run)",
  "blocked": [ { "waveId": "w4-servers", "requestedStatus": "in_progress", "message": "...", "gate": { ... } } ],
  "hint": "Run the interop canary for each target ..." }
```

`GET /api/migration/program` attaches an `entryGate` to every wave that has a
rule or network targets. It shows the requirement, `satisfied`, `blocking`,
the per-target state (`pass`, `failing`, `stale`, `never_run`, with verdict and
age), the reasons, and any active override. The dashboard marks a blocked
wave with an "Entry gated" badge.

To check gates from the CLI (offline, against the store):

```sh
qw migration gate --data ./data --tenant default [--config quantawatch.yaml] [--wave w4-servers] [--json]
```

It prints each wave's gate and exits with status 3 if a gated wave is blocked,
so it can serve as a CI or change-management check. `qw migration plan` shows
the gate under each wave. To refresh a canary, run `qw migration canary
host:port` or `POST /api/migration/canary`. Only results stored through the
gateway count toward a gate.

### Admin override

Overrides already exist elsewhere in the gateway (hardware device overrides).
For entry gates, an override is admin-only and audited:

```http
POST   /api/migration/waves/w4-servers/override   { "reason": "CAB-1234 approved", "expiresInDays": 3 }
DELETE /api/migration/waves/w4-servers/override
```

- Both routes need `config:write`, which only admins hold, so operators get
  `403`.
- A reason is required.
- An override lasts 7 days by default, and at most 30.
- The override records who granted it, the reason, when it expires, and why
  the gate was blocking at that moment.
- Each grant and revoke is written to the signed audit log as a
  `migration_gate_override` event, which appears in SIEM exports.
- A settings `PUT` cannot create, change or drop an override. The stored ones
  are kept.
- An expired override stops counting automatically.

### Defaults and compatibility

With no `migration:` section and no `waveEntry` in the tenant settings, every
wave is advisory and behaves as before. The new settings fields (`waveEntry`,
`gateOverrides`) and the new burn-down fields (`derived`, `source`,
`derivedPoints`) are additive. Existing stored settings and snapshots read
unchanged.
