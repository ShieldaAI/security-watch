# Set up the monitor

This page covers the ways to set up a Security Watch monitor, from one project to systems described by hand. The [README](../README.md#run-the-monitor) has the shortest path. The [configuration reference](configuration.md) lists every setting.

- [Install](#install)
- [Get started](#get-started)
- [Describe systems by hand](#describe-systems-by-hand)
- [What gets sent](#what-gets-sent)
- [Install and preview](#install-and-preview)
- [Keep it current from CI](#keep-it-current-from-ci)
- [Try it offline](#try-it-offline)

## Install

You need a computer that stays on (a small server is enough) and [Node.js](https://nodejs.org/) version 24.10.0 or newer. Run it with `npx @shieldaai/security-watch@1.7.0`, or install it:

```sh
npm install --global @shieldaai/security-watch
```

To build and install from a source checkout:

```sh
npm ci
npm run check
npm pack
npm install --global ./shieldaai-security-watch-1.7.0.tgz
```

## Get started

1. **Point it at your code.** Give it the folder of a project you run. It reads the lockfiles and manifests already there (npm, Python, Go, Rust, PHP, Ruby, Java, .NET, Dart, Elixir, Swift and Haskell), writes them as an SBOM and creates a starter configuration. Nothing is installed, run or sent anywhere.

   ```sh
   security-watch init --directory ./watch --yes --project ./my-app
   ```

   ```text
   my-app: 412 packages (PyPI, npm) from 3 files: package-lock.json, services/billing/requirements.txt, services/billing/pyproject.toml.
   Wrote /home/dana/watch/sboms/my-app.cdx.json.
   ```

   Repeat `--project` for each project. Every SBOM in `watch/sboms` is one monitored system, and an alert names the file a package was found in. For a package inventory, `init` turns on OSV, CISA KEV and EPSS besides cve.now and The Hacker News. No code at hand? [Describe your systems by hand](#describe-systems-by-hand) instead.

2. **Choose where alerts go.** By default alerts go to `console`: they are printed in the terminal where `start` runs, and no credentials are needed. For Slack or email, add `--notifications slack`, `--notifications email --email-from alerts@example.com --email-to security@example.com`, or a combination such as `--notifications console,slack` to `init`. Then copy the secrets template, keep it private, and fill in `SLACK_WEBHOOK_URL` or `SMTP_URL` in `watch/.env`:

   ```sh
   cp ./watch/.env.example ./watch/.env
   chmod 600 ./watch/.env
   ```

3. **Check, then start.** The first command checks your files and prints a readable report (`--json` for scripts); missing Slack or email credentials are a warning, not a failure. The second shows the alerts a scan would send, without storing or sending anything (`--json` for the full report). The third keeps watching. You can skip the second command.

   ```sh
   security-watch doctor --config ./watch/security-watch.yaml --credentials-file ./watch/.env
   security-watch scan --config ./watch/security-watch.yaml --credentials-file ./watch/.env --dry-run
   security-watch start --config ./watch/security-watch.yaml --credentials-file ./watch/.env
   ```

   The first scan reads the last day of cve.now records that name your packages or products, plus OSV and KEV for your packages; for a small project it takes two or three minutes, and the scan says how long to expect. Later scans read only what changed since the previous one. With console alerts only, `--credentials-file` can be left out.

cve.now is read anonymously unless the `CVE_NOW_API_KEY` environment variable is set (the variable name is configured with `sources.cve_now_api_key_env`). The key is sent as a bearer token to cve.now only. Without it, Security Watch reads what changed in the last 7 days, which is all a monitor polling every 15 to 30 minutes needs. cve.now says keys are "coming soon".

Verify a destination with `security-watch test-notification --channel slack --config ./watch/security-watch.yaml --credentials-file ./watch/.env`; use `--channel email` for SMTP. Each invocation sends one explicit test, reports acceptance or a safe failure reason, and leaves the monitor database unchanged.

`start` activates configured routes and stays in the foreground. Run it under your service manager or [Docker](docker.md) for continuous operation. [Operations](operations.md) covers the commands for running it.

## Describe systems by hand

For products, databases and SaaS, or to add owners and notes yourself, write `watch/systems.yaml` (create the folder with `security-watch init --directory ./watch --yes`, which writes an example):

```yaml
sbom_directory: ./sboms # optional: SBOMs from init --project or your pipelines
systems:
  - id: web-shop
    name: Web shop
    owner: Dana, platform team
    note: runs on cluster eu-1, namespace shop
    updated_at: '2026-11-13T09:00:00Z' # when you last checked this list; older than 7 days counts as stale
    libraries:
      - 'npm:express@4.21.2   # checkout API, repository acme/checkout, file package.json'
      - 'python:requests==2.32.3   # billing worker, services/billing/requirements.txt'
    products:
      - name: PostgreSQL
        version: '16.4'
        note: managed database "shop-prod", owned by the data team
```

Everything after `#` on a library line is the note for that library. Keep the quotes around each library line: without them the note is ignored. Notes are optional, but they are what makes an alert easy to act on.

`init` turns on OSV, the advisory database that covers every ecosystem (it receives the library names and versions you list), together with CISA KEV and EPSS. In a configuration written by hand, set `osv: true`, `kev: true` and `epss: true` under `sources:`; left out, they are off.

[Library lists](library-inventories.md) covers lists of libraries written by hand, and the [configuration reference](configuration.md#system-inventory) covers every inventory field.

## What gets sent

With the starter settings you get an immediate message for a critical finding in a library, anything reported as actively exploited, a malicious package, and a possibly critical finding that still needs checking (a critical product or news finding is one of these until it is confirmed). High findings for a product or in the news usually arrive in the daily digest: a product match cannot be confirmed from version ranges, and news is sent at once only when a configured model confirms that it affects you, or when an article reports that something on your list is being exploited. News that no advisory has scored yet takes the CVSS score or vendor rating an article states for it ([news signals](configuration.md#news-signals)). Less urgent findings that need a look arrive together in one daily digest. Everything else is recorded and shown by `security-watch findings`. The `policy` section of the configuration file changes these thresholds.

## Install and preview

Choose one setup command below. To start from your own code, use `init --project` as in [Get started](#get-started). For a fictional example with AI disabled:

```sh
security-watch init --directory ./watch --yes
```

`init --yes` creates a private configuration, an example inventory and `.env.example`. It checks cve.now, OSV, CISA KEV, EPSS and The Hacker News every 30 minutes, with a 40-minute news window. AI starts disabled and alerts go to the console. Interactive `init` also asks for a provider, model, timing and notification channels. Existing files are never replaced.

Or start with Node.js, Python and OpenAI analysis:

```sh
security-watch templates
security-watch init --directory ./watch --yes --systems nodejs,python \
  --provider openai --model gpt-6-luna --poll-minutes 30 --lookback-minutes 40
```

After either setup command, create the private environment file:

```sh
cp ./watch/.env.example ./watch/.env
chmod 600 ./watch/.env
```

If you enabled OpenAI, edit `watch/.env` to set `OPENAI_API_KEY`. Use an exact model ID available to your account; `security-watch providers` lists the supported providers and their credential names. Omit `--provider` and `--model` to start without AI. Local services also need `--endpoint` and `--allow-private-endpoint`. See [AI providers](providers.md).

Replace the example inventory in `watch/systems.yaml`, then edit `watch/security-watch.yaml`. For system news analysis, enable `models`, set your exact analysis model ID and provide its credential through the named environment variable. Configure notification routes separately. Without AI, matching system names remain candidates requiring review; a mention alone does not prove impact. See the [configuration guide](configuration.md).

[Common systems](../examples/common-systems.yaml) provides a sample list of 24 runtimes, operating systems, databases and infrastructure products, including Node.js and Python. It leaves installed versions unspecified. Add your versions and deployment context before using it to assess impact; broad language names also match applications and incidental mentions.

To scan every 30 minutes and discover news from the last 40 minutes, set:

```yaml
poll_interval_minutes: 30
news_lookback_minutes: 40
```

Overlapping scans deduplicate findings. After downtime, the worker catches up from the last successful source checkpoint (for cve.now, up to about three months of records; a longer gap is reported); older tracked advisories and exact package matches remain in scope. See [scan schedules and news windows](configuration.md#scan-schedule-and-news-window).

`doctor` validates local configuration and required environment variables, and lists inventory entries that were left out or will not match as written. It exits with status 2 when it finds a problem; missing notification credentials are reported as a warning. It does not contact providers, validate a model by spending tokens, or send test messages. A dry run writes no application state, disables model calls and sends no notifications; public advisory and feed requests still occur.

To include official release and security news, add `--vendor-feeds nodejs,python,php` during setup or set `sources.vendor_feeds` in the configuration. These adapters extract bounded article text from fixed vendor hosts. A release announcement or database publication date alone does not establish a new vulnerability.

## Keep it current from CI

Dependencies change with every merge, and an SBOM older than a week is reported as stale. Let your pipeline send a fresh one. Turn on the receiver in `watch/security-watch.yaml`, put a token made with `openssl rand -hex 32` in `watch/.env` as `SECURITY_WATCH_INTAKE_TOKEN` and in your CI secrets, and restart:

```yaml
intake:
  listen: 0.0.0.0:8787
  tls_cert_file: ./tls/cert.pem # or allow_plain_http: true behind a TLS proxy
  tls_key_file: ./tls/key.pem
```

```yaml
# GitHub Actions: makes the SBOM and sends it; the job fails if the monitor refuses it
- uses: ShieldaAI/security-watch@v1.7.0
  with:
    system-id: my-app
    owner: Dana, platform team
    upload-url: https://watch.example.com:8787
    upload-token: ${{ secrets.SECURITY_WATCH_INTAKE_TOKEN }}
```

```sh
# Any other pipeline with Node.js 24 and SECURITY_WATCH_INTAKE_TOKEN set
npx --yes @shieldaai/security-watch@1.7.0 sbom --system-id my-app --upload https://watch.example.com:8787
```

[Watch a project from its dependency files](sbom.md) covers the files that are read, GitLab CI, the receiver (tokens limited to some systems, TLS, Docker), other ways to deliver SBOMs, and SBOMs from Trivy, Syft, cdxgen or GitHub's dependency graph, which are accepted as they are.

## Try it offline

To try it with no network access and fictional data, follow the [offline advisory preview](offline-advisory-preview.md). From a checkout, run:

```sh
npm run demo
```

The demo refreshes synthetic inventory timestamps and uses in-memory state, with no network, models or messages. The underlying files are [example configuration](../examples/security-watch.example.yaml), [example inventory](../examples/systems.example.yaml) and [synthetic evidence](../examples/advisories.json). You can also run:

```sh
security-watch scan --config examples/security-watch.example.yaml --fixture examples/advisories.json --dry-run
```

Fixture mode makes no source or AI requests and counts the fixture's records as read now; with `--dry-run` it also counts the inventory as current, since it previews matching, not freshness. Do not combine a fixture with `--notify` unless you intend to send its synthetic findings. To test model analysis, run `security-watch scan --config ./watch/security-watch.yaml --credentials-file ./watch/.env` without `--dry-run` or `--notify`. This saves findings and budget reservations and may incur provider charges; it does not deliver notifications. The checkout also includes an opt-in [synthetic provider check](../CONTRIBUTING.md#live-provider-checks).

To exercise policy, delivery receipts and backup/restore without a live database, use the [offline rehearsal](offline-rehearsal.md).
