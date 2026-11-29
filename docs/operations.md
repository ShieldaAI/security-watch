# Operations

- [Commands](#commands)
- [Delivery](#delivery)
- [Exit codes and failures](#exit-codes-and-failures)
- [Heartbeats, retention and backups](#heartbeats-retention-and-backups)
- [Pilot measurements](#pilot-measurements)

## Commands

Commands that operate on a configured monitor accept `--config PATH`; the default is `./security-watch.yaml`. For monitor commands, add `--credentials-file PATH` to load a private dotenv file, or export variables through your service manager. The offline `rehearse` command rejects credential files and uses simulated delivery. Existing environment values take precedence for monitor commands. Files are parsed as data, without shell evaluation; they are never loaded implicitly. `init` uses `--directory` instead. Unsupported flag/command combinations are rejected before activity.

`security-watch --help` lists the commands by group. The commands for evaluating Security Watch itself (`pilot-*` and `rehearse`) are hidden there; `security-watch --help --all` lists them too.

| Command                                                                                           | Behavior                                                                                                                             |
| ------------------------------------------------------------------------------------------------- | ------------------------------------------------------------------------------------------------------------------------------------ |
| `check [PROJECT] [--base REF \| --package ECO:NAME@VER \| --advisory ID \| --sbom FILE]`          | Check now, with no configuration: OSV and CISA KEV, nothing stored; exit 1 on a finding at or above `--fail-on` ([guide](agents.md)) |
| `mcp [PROJECT]`                                                                                   | MCP server on stdio with the same checks and SBOM writing, for AI coding agents ([guide](agents.md))                                 |
| `init`                                                                                            | Create a configuration, inventory and `.env.example` ([setup](setup.md))                                                             |
| `doctor`                                                                                          | Check configuration, inventory and environment variables and print a readable report; `--json` for scripts                           |
| `providers`                                                                                       | List supported provider profiles without configuration, credentials or network access                                                |
| `templates`                                                                                       | List common system IDs available to `init --systems`                                                                                 |
| `ecosystems`                                                                                      | List supported library ecosystems                                                                                                    |
| `sbom [--project PATH] [--output FILE]`                                                           | Read a project's lockfiles and manifests and write a CycloneDX SBOM; no network requests ([guide](sbom.md))                          |
| `upload --input FILE --url URL`                                                                   | Send an SBOM to a monitor's receiver (`intake`); `sbom --upload URL` makes and sends one in a step                                   |
| `import-sbom --input PATH`                                                                        | Show what Security Watch reads from a CycloneDX or SPDX SBOM; exits 2 when some packages cannot be watched                           |
| `normalize-libraries --input PATH`                                                                | Parse a library list without network requests; optional `--ecosystem` sets the group and `--output` saves a new JSON file            |
| `scan`                                                                                            | Run once, save evidence/findings and queue notifications; does not deliver by default                                                |
| `scan --dry-run`                                                                                  | Use in-memory state, disable model calls, send no notifications and print the alert text; `--json` for the full report               |
| `scan --notify`                                                                                   | Save a scan, attempt due delivery and report the remaining backlog; future or rate-limited jobs stay pending                         |
| `scan --fixture PATH`                                                                             | Use local evidence instead of network sources and AI                                                                                 |
| `scan --no-ai`                                                                                    | Keep structured matching and disable model calls for this invocation                                                                 |
| `start`                                                                                           | Run the scheduler and delivery worker in the foreground                                                                              |
| `findings`, `status`, `deliveries`, `budget`                                                      | Inspect saved assessments, monitoring state, delivery outcomes and budget reservations                                               |
| `health`                                                                                          | Check worker heartbeat, completed-scan freshness and actionable delivery problems; exits 2 when unhealthy                            |
| `health --scan-only`                                                                              | Check completed scans and delivery without requiring a foreground worker, for external cron schedules                                |
| `reviews [--all] [--limit N] [--after CURSOR]`                                                    | Inspect the durable local AI dismissal queue and its backlog                                                                         |
| `review FINDING_ID --revision N --disposition dismiss\|investigate --reviewer NAME --reason TEXT` | Adjudicate an exact current review locally without sending a notification                                                            |
| `explain FINDING_ID`                                                                              | Show a finding, its current policy decision and acknowledgement/suppression controls                                                 |
| `history FINDING_ID`                                                                              | Show saved finding revisions                                                                                                         |
| `acknowledge FINDING_ID`                                                                          | Acknowledge the current revision, or only revision N with `--revision N`                                                             |
| `suppress FINDING_ID --hours 24 --reason TEXT`                                                    | Suppress until an explicit expiry                                                                                                    |
| `retry DELIVERY_ID`                                                                               | Requeue a failed/uncertain delivery after checking receipt; does not send immediately                                                |
| `backup --output PATH`                                                                            | Create a consistent SQLite backup at a new destination and verify a temporary restored copy                                          |
| `verify-backup --input PATH`                                                                      | Verify a standalone backup without monitor configuration or replacing a live database                                                |
| `prune`                                                                                           | Show a read-only plan using configured retention periods                                                                             |
| `prune --apply`                                                                                   | Apply one bounded retention batch atomically                                                                                         |
| `unlock`                                                                                          | Remove stale lock metadata only when no worker owns the SQLite lock                                                                  |
| `test-notification --channel slack`                                                               | Send an explicit test message; `email` is also supported                                                                             |

[Temporary mitigations](mitigations.md) covers `shield-candidates`, `vex` and `shirudo-sboms`.

Only one scan/scheduler instance may write a given database. Inspection and acknowledgement use SQLite safely alongside the worker. Do not share a database between containers or hosts or put it on a network filesystem. Stop the worker before replacing a database with a backup; retain permissions and move aside stale SQLite sidecar files with the old database.

## Delivery

Digests use fixed UTC epoch-aligned time buckets, defaulting to midnight UTC, with at most five findings per delivery. Larger digests produce multiple messages. `scan --notify` does not wait for future digest times, retry timers or Slack rate limits; it prints the remaining backlog. Use `start` to keep draining the queue as jobs become due. Urgent deterministic results are attempted before optional AI work.

A notification marked `accepted` was accepted by the destination, not necessarily read. Interrupted or ambiguous delivery becomes `unknown`: inspect the destination before `retry`, because it may already have arrived. Automatic retries cover explicit transient rejections and DNS/connection failures known to occur before sending. Slack digests split to fit the message limit, and one malformed queued message does not block healthy messages. Delivery state remains available even when a destination fails.

## Exit codes and failures

`scan` exits with status 2 for degraded monitoring or failed/uncertain delivery (running without an AI model is a supported setup and is reported under `notices`, not as degraded), including an early urgent delivery attempt; setup/command failures use status 1. `health` is read-only, makes no network requests, and reports monitoring health rather than whether systems are secure. The Compose service includes this health check. Check `status`, service logs and delivery state rather than treating an empty findings list as an all-clear.

One failed source item, model response or notification does not stop unrelated work. Valid evidence and findings are saved, incomplete sources keep their previous checkpoints, and `start` continues scheduled scans and due deliveries. A one-shot `scan` finishes its work and reports degraded status; it does not stay running. Cancellation and failures that prevent reliable database writes still stop the worker.

SIGTERM/SIGINT cancels source/model requests and active delivery attempts, then stops further work. Interrupted or ambiguous receipt remains explicit. Before urgent sends, inventory exclusions, withdrawals and removals are reconciled. Every delivery rechecks current routing policy.

## Heartbeats, retention and backups

All three are opt-in. `init --heartbeat` adds an external success-ping route using the `HEARTBEAT_URL` environment variable. Configure the receiving service to alert when pings stop. The worker sends a bodyless request only while monitoring health is healthy; failed scans or delivery problems withhold success pings. This is separate from the local `health` command and sends no inventory or logs.

Configure `maintenance.retention`, inspect `security-watch prune --config PATH`, then use `--apply` for one cleanup batch. Once configured, `start` also applies retention on the maintenance schedule. Active or uncertain findings, unresolved deliveries, source checkpoints and budget records remain protected. Expiring an inactive finding requires a supported exclusion, withdrawal or confirmed general-news result; removing a system from inventory is not enough.

`maintenance.backup` schedules private snapshots, verifies them before rotation, and keeps the configured number. When both are enabled, a verified backup precedes pruning. `verify-backup` tests schema migration and structural restoration in a temporary copy; it does not prove that stored security claims are correct. See [maintenance configuration](configuration.md#retention-and-verified-backups) before enabling either policy.

## Pilot measurements

These commands measure how a monitor performed over a period. They are hidden from `--help` and listed by `--help --all`.

Use the packaged [offline rehearsal](offline-rehearsal.md) to exercise policy, outbox receipts and backup/restore in an isolated temporary database. `rehearse --config PATH --input SCENARIO.json --sink accepted --output NEW.json` uses simulated in-process delivery, disables sources/models and exports a sanitized report with per-run opaque references. It never opens the configured live database or loads credentials; `disabled` is the default sink.

For an opted-in pilot, `pilot-report --database PATH --from YYYY-MM-DD --until YYYY-MM-DD` reports observed policy workload, review response times and model reservations for complete UTC days. It also counts current queued and ambiguous deliveries using a single read-only database snapshot. Use `--backup PATH` for a standalone backup. [Pilot report guide](pilot-report.md)

For independent analyst review, `pilot-cases` builds a private lookup packet from a frozen backup. `pilot-score` compares paired, blinded labels with the retained policy decision for each revision and gives the reviewed denominators. [Review a pilot’s policy decisions](pilot-cases.md)

Use `pilot-recall` to measure timely findings, immediate routing decisions and Slack or SMTP acknowledgements against independently enumerated urgent incidents in a frozen backup. The report distinguishes immediate alerts from digest acknowledgements and includes incidents without a matching retained finding. [Measure recall on an incident reference](pilot-recall.md)

To measure when an analyst acknowledged or triaged those incidents, use `pilot-response-template` to prepare a private worksheet. A second reviewer fills it from incident records. Score it with `pilot-recall --responses` to see how many met the deadline and how many still lack evidence. [Analyst response workflow](pilot-recall.md#measure-human-acknowledgement-and-triage)

Model evaluation from a checkout is described under [AI providers](providers.md#model-evaluation-from-a-checkout).
