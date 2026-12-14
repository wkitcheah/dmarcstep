# dmarcstep advise

`dmarcstep advise` answers one question: **is it safe to tighten my DMARC policy yet, and if so, what exactly do I publish?**

DNS alone cannot answer that. Moving from `p=none` to `p=quarantine` is only safe once every legitimate sender (your mail provider, your newsletter tool, your CRM) passes DMARC, and the only evidence of that is the aggregate reports that receiving mail servers send you. `advise` reads those reports offline, compares them with your live record, and either tells you what is blocking you or gives you the next record to publish.

It reads files you already have. It does not touch your mailbox, and the only network traffic is one DNS lookup for `_dmarc.<domain>` through the same public DNS-over-HTTPS resolver the rest of dmarcstep uses.

## 1. Get reports flowing

Your DMARC record needs a `rua=` address, which tells receivers where to send reports:

```
v=DMARC1; p=none; rua=mailto:dmarc-reports@example.com
```

Google, Microsoft, Yahoo and others then email you one XML report per day, usually as a `.xml.gz` or `.zip` attachment. Save those attachments into a folder, for example `reports/`. You do not need to unpack them. Let reports accumulate for at least two weeks before the first run.

`dmarcstep` (without `advise`) flags a missing `rua=` as `DMARC004`.

## 2. Run it

```sh
./dmarcstep advise --scope scope.local.json --domain example.com reports/
```

Report paths can be files or directories (directories are read non-recursively). Flags must come **before** the paths.

| Flag | Default | Meaning |
|------|---------|---------|
| `--scope` | required | Scope policy JSON, the same file the main command uses. |
| `--domain` | required | Domain to advise on. |
| `--json` | off | JSON output instead of text. |
| `--min-days` | `14` | Days of report coverage required before a verdict can be `ready`. |
| `--min-messages` | `200` | Messages required. |
| `--max-age-days` | `45` | Ignore reports that ended longer ago than this (`0` = no limit). |
| `--fail-unless-ready` | off | Exit 3 unless the verdict is `ready` or `done`. For scripts and CI. |
| `--timeout` | `1m` | Time limit for the DNS lookup (max `10m`). |

Exit codes: `0` analysis completed; `1` partial failure (a report file could not be read, or the live record could not be fetched); `2` usage, scope or policy error (nothing is queried); `3` only with `--fail-unless-ready`, when the verdict is not ready.

All local checks and file reading happen before the DNS lookup. A failed lookup exits `1` and is never reported as "no DMARC record".

## 3. Reading the output

```
dmarcstep advise for example.com

Current    v=DMARC1; p=none; rua=mailto:dmarc-reports@example.com
Evidence   16 reports from 1 reporter(s), 16.0 days covered, 400 messages, 80.0% pass DMARC

VERDICT: NOT READY
  1 sender(s) authenticate but fail DMARC alignment; enforcing would block legitimate mail.

BLOCKERS - authenticating senders that fail alignment
  mcsv.net (dkim)  80 failing messages, 20.0% of all mail
    DKIM passes for mcsv.net, but that is not your domain, so it does not align.
    seen from: 198.51.100.7
    fix: In the service that sends as mcsv.net, enable custom-domain DKIM so it signs as d=example.com, and publish the DNS records it gives you.
```

**Evidence** shows how much data the verdict rests on. "Days covered" is the union of the report windows, so a gap in reporting does not count as coverage.

### Verdicts

| Verdict | Meaning | What to do |
|---------|---------|------------|
| `READY` | Enough data, and every sender that authenticates also aligns with your domain. | Publish the **NEXT STEP** record. |
| `NOT READY` | At least one sender authenticates (SPF or DKIM passes) but not *for your domain*, so enforcing would block mail you want delivered. | Fix each blocker, wait for new reports, run again. |
| `NEEDS REVIEW` | More than 2% of mail fails every authentication check. That is usually spoofing or forwarding, but it can also be a legitimate sender with no SPF or DKIM set up at all. | Look at the listed source IPs. If they are yours, set that sender up. If not, you can proceed. |
| `INSUFFICIENT DATA` | Too few days, too few messages, no reports for this domain, or the newest report ended more than 14 days ago. | Wait, or check that your `rua=` mailbox is still receiving reports. |
| `DONE` | Already `p=reject` at 100%. | Nothing to advance. Warnings appear if legitimate senders are failing, because their mail is being rejected now. |
| `NO POLICY` | No DMARC record, more than one record, or an invalid record. | Fix the record first (run `dmarcstep` without `advise` for details). |

A `READY` verdict never appears without enough evidence, and no next record is shown for any other verdict.

### Blockers vs review

Senders are grouped by the identity that actually authenticated their mail: the DKIM signing domain if a DKIM check passed, else the SPF domain if SPF passed, else the source IP.

- **Blocker**: the group has a passing DKIM or SPF check for a domain that is not yours, so it is almost certainly a real service you use (a newsletter or CRM tool) that is not yet set up to authenticate as your domain. A group blocks when its failing mail is at least 0.5% of all mail.
- **Review**: the group passes no authentication at all. Spoofers look like this, and so does forwarded mail, and so does a legitimate sender with no setup. These are counted together, and only when they exceed 2% of all mail are the top five listed.

### Next step

```
NEXT STEP: Move from p=none to p=quarantine for 10% of mail.
  Publish TXT at _dmarc.example.com:
    v=DMARC1; p=quarantine; pct=10; rua=mailto:dmarc-reports@example.com
```

The record keeps your existing tags (`rua`, `ruf`, `adkim`, `aspf`, `sp`, and any others) and changes only `p` and `pct`. The ramp is:

| Current | Next |
|---------|------|
| `p=none` | `p=quarantine; pct=10` |
| `p=quarantine; pct=10` | `pct=50` |
| `p=quarantine; pct=50` | `p=quarantine` (100%) |
| `p=quarantine` (100%) | `p=reject; pct=10` |
| `p=reject; pct=10` | `pct=50` |
| `p=reject; pct=50` | `p=reject` (100%) |

With `pct` below 100, receivers apply the new policy to that share of mail and the previous level to the rest. Publish one step, wait at least a week for new reports, and run `advise` again.

Warnings you may see alongside a verdict:
- The newest report was produced under a different policy than the one live now, so the evidence may predate your last change.
- `sp=` is weaker than the new policy and leaves subdomains unprotected.

## 4. The usual loop

1. Publish `p=none` with a `rua=` mailbox.
2. Collect reports for two weeks or more into a folder.
3. `advise`. Fix blockers (usually: turn on custom-domain DKIM in each third-party sender), wait, repeat until `READY`.
4. Publish the next record. Wait a week. Go to 3.
5. Stop at `DONE`.

## 5. Safety limits on report files

Report files come from outside, so they are treated as untrusted. They are read in memory only and never extracted to disk, and archive member names are never used as paths.

| Limit | Value |
|-------|-------|
| File size on disk | 50 MiB |
| One decompressed XML document | 50 MiB |
| Total decompressed size of one zip | 200 MiB |
| Zip entries | 100 |
| Files read from directories per run | 5,000 |
| Claimed report window | 31 days |

Also rejected: reports with a DOCTYPE or entity declaration, a root element other than `<feedback>`, negative or absurd message counts, and zips inside zips. Symlinks and dotfiles in a directory are skipped. A report that fails any check is reported under ERRORS, the run exits `1`, and the other reports are still used.

A report counts only if its `policy_published` domain equals `--domain` exactly. Reports for other domains, reports older than `--max-age-days`, and repeats of the same (reporter, report id) are skipped and counted in the Evidence section.

## 6. Limits of the analysis

- **It only knows what receivers report.** Receivers that do not send aggregate reports are invisible, and small ones may send none.
- **Forwarding and mailing lists** can break SPF and DKIM for legitimate mail. That appears as failing mail from sources you do not recognise, which is why that category triggers `NEEDS REVIEW` for a person to judge, not an automatic block.
- **Alignment mode is not analysed.** `adkim`/`aspf` strict versus relaxed is taken from the receiver's result as reported.
- **A subdomain is a different domain** to `advise`. Run it separately for each one you send from, if each has its own record.
- **Thresholds are conservative defaults**, not guarantees. `--min-days` and `--min-messages` are adjustable. The 0.5% blocker share, the 2% review share and the 14-day staleness limit are built in.
- It advises; it never publishes or changes DNS.

## 7. Troubleshooting

- **"No usable aggregate reports"**: the paths held no readable reports for this domain. Check the Evidence line for skipped counts, and the ERRORS section for files that could not be parsed.
- **"16 other-domain" skipped**: the reports are for a different domain than `--domain`.
- **"newest report ended N days ago"**: reports have stopped arriving. Check the `rua=` mailbox and that the address in the record is correct.
- **"cannot read the live DMARC record"**: the DNS lookup failed. Re-run; nothing was concluded about your record.
- **Exit `1` with a good verdict**: one or more report files were unreadable. The verdict used the rest.
