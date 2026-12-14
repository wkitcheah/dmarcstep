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

For a longer list, keep one selector per line in a file (blank lines and `#` comments are allowed, at most 500 selectors, 64 KiB) and combine it with `--selectors` if you like:

```sh
./dmarcstep --scope scope.local.json --domain example.com --selectors-from selectors.local.txt
```

Every selector is validated before the first DNS query, and each one costs one TXT lookup under `_domainkey.<your domain>`.

Finding no selector is reported as `info` only: it may just mean your selector is not on the list.

## 6. Decide when to tighten DMARC (`advise`)

The checks above flag `p=none` and a missing `rua=`, but DNS alone cannot tell you it is safe to enforce. That takes the aggregate reports that receiving mail servers send to your `rua=` address. `advise` reads them offline and gives a verdict plus the exact next record to publish:

```sh
./dmarcstep advise --scope scope.local.json --domain example.com reports/
```

Save the report attachments (`.xml`, `.xml.gz` or `.zip`) into a folder first, and let them build up for at least two weeks. Flags go before the folder or file paths.

The verdict is one of `READY`, `NOT READY`, `NEEDS REVIEW`, `INSUFFICIENT DATA`, `DONE` or `NO POLICY`. When it is `NOT READY`, it lists each sender that authenticates but does not align with your domain, where it is sending from, and what to change in that service. When it is `READY`, it prints the next record, for example:

```
v=DMARC1; p=quarantine; pct=10; rua=mailto:dmarc-reports@example.com
```

Publish it, wait a week for new reports, and run `advise` again. The full walkthrough, thresholds, the pct ramp and the limits of the analysis are in [ADVISE.md](ADVISE.md).

`advise` never changes DNS and makes one lookup, for `_dmarc.<domain>`.

## 7. Exit codes

For the main check:

| Code | Meaning |
|------|---------|
| 0 | Clean run. |
| 1 | Partial failure: some lookups failed; the rest was reported. |
| 2 | Usage, scope-policy or baseline error. Nothing was queried. |
| 3 | A finding at or above `--fail-on`, or drift with `--fail-on-drift`. Takes precedence over 1. |

`advise` uses `0` for a completed analysis, `1` when a report file could not be read or the live record could not be fetched, `2` for usage or scope errors, and `3` only with `--fail-unless-ready` when the verdict is not `ready` or `done`.

## 8. Troubleshooting

- **`domain out of scope`**: the domain is not in the allowlist, or is denylisted. Wildcards do not match the apex.
- **`invalid domain`**: IP addresses and bare labels are rejected; give unicode names as punycode (`xn--...`).
- **Repeated `upstream status 429`**: the resolver is rate limiting you. Run less often.
- **`not writing --snapshot-out`**: some lookup failed this run. Re-run when the resolver is healthy.
- **`advise` says `INSUFFICIENT DATA`**: there are too few days or messages, no reports for this exact domain, or the newest report is more than 14 days old. See the Evidence line for what was skipped, and [ADVISE.md](ADVISE.md#7-troubleshooting) for each message.
