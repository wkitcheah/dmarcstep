# dmarcstep user guide

## 1. Build

```sh
go build ./cmd/dmarcstep
```

## 2. Write a scope policy

dmarcstep will not run until you say which domains it may check.

```json
{ "allowlist": ["example.com"], "denylist": [] }
```

Save it as `scope.local.json` (git-ignored). Use `*.example.com` to allow subdomains (not the apex).

## 3. Run a check

```sh
./dmarcstep --scope scope.local.json --domain example.com
```

Read the output top to bottom:

- **Records**: what DNS currently publishes for SPF, DMARC, MX, MTA-STS and any DKIM selectors found. The SPF line shows how many of the 10 permitted DNS lookups the include chain uses.
- **FINDINGS**: sorted most severe first. Each has an ID, the record it is about, and (where one exists) a `fix:` you can copy.
- **ERRORS**: lookups that failed. Results are incomplete, and the run exits `1`.

## 4. Watch for drift

```sh
mkdir -p snapshots
./dmarcstep --scope scope.local.json --domain example.com --snapshot-out snapshots/example.json
```

Run this once when your records are in a state you trust. Then, on a schedule:

```sh
./dmarcstep --scope scope.local.json --domain example.com \
  --baseline snapshots/example.json --fail-on-drift --fail-on high
```

The DRIFT section shows `-` lines (old value) and `+` lines (new value) per record. After an intended change, re-run with `--snapshot-out` to accept the new state as the baseline.

Example cron entry (daily 07:00), alerting through whatever mails you cron output:

```
0 7 * * * cd /path/to/dmarcstep && ./dmarcstep --scope scope.local.json --domain example.com --baseline snapshots/example.json --fail-on-drift
```

## 5. DKIM selectors

DKIM keys live at `<selector>._domainkey.<domain>`, and DNS cannot list selectors. dmarcstep probes a built-in list of common ones. If your provider uses another, add it:

```sh
./dmarcstep --scope scope.local.json --domain example.com --selectors acme2024,mailer
```

Finding no selector is reported as `info` only: it may just mean your selector is not on the list.

## 6. Exit codes

| Code | Meaning |
|------|---------|
| 0 | Clean run. |
| 1 | Partial failure: some lookups failed; the rest was reported. |
| 2 | Usage, scope-policy or baseline error. Nothing was queried. |
| 3 | A finding at or above `--fail-on`, or drift with `--fail-on-drift`. Takes precedence over 1. |

## 7. Troubleshooting

- **`domain out of scope`**: the domain is not in the allowlist, or is denylisted. Wildcards do not match the apex.
- **`invalid domain`**: IP addresses and bare labels are rejected; give unicode names as punycode (`xn--...`).
- **Repeated `upstream status 429`**: the resolver is rate limiting you. Run less often.
- **`not writing --snapshot-out`**: some lookup failed this run. Re-run when the resolver is healthy.

## 8. Moving from `p=none` to enforcement

dmarcstep flags `p=none` and a missing `rua=`, but it cannot yet tell you that it is safe to enforce: that requires reading DMARC aggregate reports, which is on the roadmap. Until then, publish `rua=`, review the reports (a tool such as `parsedmarc` works), and only move to `p=quarantine; pct=10` once every legitimate sender passes.
