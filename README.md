# dmarcstep

> **dmarcstep only asks a public DNS-over-HTTPS resolver about records.** It never connects to the domain you check, to its mail servers, or to any name found in a record. It reads public DNS and nothing else.
>
> **Authorization still applies.** It refuses to run outside an explicit scope policy. Only check domains you own or are authorized to assess.

`dmarcstep` checks a domain's email-authentication DNS (SPF, DKIM, DMARC, MTA-STS), lints it with plain-English fixes, and tells you when it **drifts** from a saved baseline: for example when marketing adds a new sender and quietly pushes SPF past its 10-lookup limit.

Single static binary. Go standard library only. No accounts, no API keys.

## Status

Early scaffold. Working today: DNS snapshot, lint, drift diff, and `dmarcstep advise`, which reads DMARC aggregate (`rua`) reports and says when it is safe to tighten your policy. See [docs/ADVISE.md](docs/ADVISE.md).

## Documentation

New here? Start with the **[User guide](docs/USER_GUIDE.md)**: a step-by-step first run for people new to the command line, then scope policies, drift tracking, exit codes, automation and troubleshooting. For deciding when to enforce DMARC, see [docs/ADVISE.md](docs/ADVISE.md).

## Install / build

```sh
go install github.com/wkitcheah/dmarcstep/cmd/dmarcstep@v0.1.0
```

Or build from a checkout:

```sh
go build ./cmd/dmarcstep
```

Requires Go 1.22+.

## Usage

```sh
cp scope.example.json scope.local.json     # edit: list the domains you own
./dmarcstep --scope scope.local.json --domain example.com
./dmarcstep --scope scope.local.json --domain example.com --json
```

Track drift:

```sh
./dmarcstep --scope scope.local.json --domain example.com --snapshot-out snapshots/example.json   # save a baseline
./dmarcstep --scope scope.local.json --domain example.com --baseline snapshots/example.json --fail-on-drift   # daily, from cron or CI
```

| Flag | Description |
|------|-------------|
| `--scope` | Scope policy JSON (required). |
| `--domain` | Domain to check (required). URLs, uppercase, ports and trailing dots are canonicalized. |
| `--json` | JSON report instead of a table. |
| `--selectors` | Extra DKIM selectors to probe, comma-separated. A built-in list of common selectors (Google, Microsoft 365, Mailchimp, SendGrid, Zoho, Proton, ...) is probed by default. |
| `--selectors-from` | File of extra DKIM selectors, one per line (`#` comments, max 200). |
| `--no-default-selectors` | Probe only the selectors you give. |
| `--baseline` | Snapshot to compare against; adds a drift section. |
| `--snapshot-out` | Write this run's snapshot. Refused if any lookup failed, so an outage cannot become your baseline. |
| `--fail-on` | Exit 3 if a finding at or above `info\|low\|medium\|high` exists. |
| `--fail-on-drift` | Exit 3 if drift against `--baseline` is found. |
| `--timeout` | Overall time limit (default `2m`, max `10m`). |

Exit codes: `0` clean run, `1` partial failure (some lookups failed; the rest is still printed), `2` usage, policy or scope error (nothing is queried), `3` findings or drift past your threshold (takes precedence over `1`).

## Advising on enforcement

DNS alone cannot show that it is safe to move from `p=none` to `p=quarantine` or `p=reject`; that takes the aggregate reports receivers send you. `advise` reads them offline and gives a verdict plus the exact next record:

```sh
./dmarcstep advise --scope scope.local.json --domain example.com reports/
```

It reads `.xml`, `.xml.gz` and `.zip` files (or directories of them), makes one DNS lookup for `_dmarc.<domain>`, and never changes DNS. See [docs/ADVISE.md](docs/ADVISE.md).

## What it checks

| ID | Checks |
|----|--------|
| `SPF001-007` | Missing or duplicate SPF, `+all` / `?all` / no terminal `all`, `ptr`, syntax errors, the 10-DNS-lookup limit (counted through the include chain). |
| `DMARC001-008` | Missing or duplicate record, `p=none`, no `rua=`, partial `pct=`, `sp=` weaker than `p=`, non-`mailto:` report addresses, syntax errors. |
| `DKIM001-005` | Weak RSA keys, revoked keys, test mode, malformed keys. Selectors cannot be listed from DNS, so "not found" is only `info`. |
| `MTASTS001` | No MTA-STS policy. |

A lookup that fails is **never** reported as a missing record or as drift. It shows up under ERRORS and the run exits `1`.

## Scope policy

```json
{ "allowlist": ["example.com"], "denylist": ["staging.example.com"] }
```

Exact domains or `*.domain.tld` (subdomains only, not the apex). The denylist always wins. A missing, empty or malformed policy is an error, as is any unknown field. Unicode names must be given as punycode.

## Development

```sh
gofmt -l . && go vet ./... && go test -race ./... && go build ./cmd/dmarcstep
```

Tests run fully offline. See [CONTRIBUTING.md](CONTRIBUTING.md) and [SECURITY.md](SECURITY.md).

## License

Apache License 2.0. See [LICENSE](LICENSE).
