# dmarcstep User Guide

`dmarcstep` checks the public DNS records that protect a domain's email from being forged: **SPF**, **DKIM**, **DMARC** and **MTA-STS** (each explained in [section 2](#2-terms-and-what-dmarcstep-reads)). It points out mistakes in plain English with a copy-paste fix where one exists, tells you when those records change from a saved baseline (**drift**), and, from the reports that mail receivers send you, tells you whether it is safe to move your DMARC policy from "monitor only" to "enforce".

**What it never does.** It is passive. The only server it ever contacts is one public DNS-over-HTTPS resolver (Cloudflare's, `https://cloudflare-dns.com/dns-query`, by default and not changeable from the command line). It never connects to the domain you check, to that domain's mail servers, or to any name it finds inside a record. It never changes DNS, never reads your mailbox, never sends mail, and needs no account or API key. It will not run at all until you give it a **scope policy** naming the domains it may check. The exact list of names it asks the resolver about is in [section 4](#what-dmarcstep-asks-the-resolver).

**Who it is for.** Anyone responsible for a domain's email: a small-business owner, an IT generalist, or a consultant. Use it only on domains you own or are explicitly authorized to assess. It reads public records, but a scope policy records *what you chose to check*, not *that you are allowed to*.

All examples use fictional names: `example.com`, `example.org` and the documentation address ranges `192.0.2.0/24`, `198.51.100.0/24` and `203.0.113.0/24`. Every sample output marked "illustrative values" was produced from made-up records, not from real domains.

- [Quick start: your first run, step by step](#quick-start-your-first-run-step-by-step)
- [1. Installation](#1-installation)
- [2. Terms and what dmarcstep reads](#2-terms-and-what-dmarcstep-reads)
- [3. Designing a scope policy](#3-designing-a-scope-policy)
- [4. Running a check and reading the output](#4-running-a-check-and-reading-the-output)
- [5. What the checks look for](#5-what-the-checks-look-for)
- [6. DKIM selectors](#6-dkim-selectors)
- [7. Watching for drift](#7-watching-for-drift)
- [8. Deciding when to tighten DMARC (`advise`)](#8-deciding-when-to-tighten-dmarc-advise)
- [9. Exit codes and partial failures](#9-exit-codes-and-partial-failures)
- [10. Automation](#10-automation)
- [11. Limits: what dmarcstep cannot tell you](#11-limits-what-dmarcstep-cannot-tell-you)
- [12. Troubleshooting](#12-troubleshooting)

## Quick start: your first run, step by step

This walkthrough is for people who have never used a command line tool. It takes about 15 minutes. You do not need to know how to program. It uses the fictional domain **`example.com`** (reserved for documentation, so no real organization owns it). When you check a real domain, replace it with one you own or are authorized to assess.

> **Before you start: permission.** `dmarcstep` only reads public DNS records and never contacts the domain you check, but you should still only check domains you own or have permission to assess. The scope file you create in step 5 records *what you chose to check*. It does not prove you are allowed to.

### Step 1. Open a terminal

A terminal is a window where you type commands.

- **macOS:** press `Cmd + Space`, type `Terminal`, press Enter.
- **Windows:** open the Start menu, type `PowerShell`, press Enter.
- **Linux:** open your distribution's Terminal application.

Everything in a grey box below is typed into this window, then Enter. Do not type a `$` or `>` that some tools show at the start of a line.

### Step 2. Install Go

`dmarcstep` is written in Go. You install Go once.

1. Go to <https://go.dev/dl/> and download the installer for your system.
2. Run the installer and accept the defaults.
3. **Close the terminal and open a new one** (this lets it find Go).
4. Check it worked:

```sh
go version
```

You should see something like `go version go1.23.4 darwin/arm64`. The number after `go` must be **1.22 or higher**. If you see "command not found" or "not recognized", close and reopen the terminal and try again; if it still fails, rerun the installer.

### Step 3. Install dmarcstep

```sh
go install github.com/wkitcheah/dmarcstep/cmd/dmarcstep@v0.1.0
```

The first run downloads the program and builds it, which can take a minute. Nothing is printed when it succeeds. (There is no ready-made download; Go builds the program for you from the public source code.)

### Step 4. Check that your computer can find it

```sh
dmarcstep --version
```

You should see `dmarcstep v0.1.0`. See [section 1](#1-installation) for what other version strings mean. If instead you see **"command not found"** (macOS/Linux) or **"not recognized"** (Windows), the program was installed but your terminal does not look in that folder yet. Fix it for the current window:

- **macOS / Linux:**

```sh
export PATH="$PATH:$(go env GOPATH)/bin"
```

- **Windows (PowerShell):**

```sh
$env:Path += ";$env:USERPROFILE\go\bin"
```

Then run `dmarcstep --version` again. To make this permanent, add the folder to your PATH: on macOS and Linux add the `export` line to `~/.zshrc` (or `~/.bashrc`); on Windows search for "Edit the system environment variables" and add `%USERPROFILE%\go\bin` to your user `Path`. You can also skip this by running the program by its full path, `$(go env GOPATH)/bin/dmarcstep` (macOS/Linux) or `$env:USERPROFILE\go\bin\dmarcstep` (Windows).

### Step 5. Create a folder and a scope file

The scope file is the safety fence. `dmarcstep` will only check domains this file allows.

1. Make a working folder and move into it:

```sh
mkdir dmarcstep-demo
cd dmarcstep-demo
```

2. Create a plain text file named `scope.demo.json` in that folder, with exactly this content. Use a plain text editor: **Notepad** on Windows, **TextEdit** on macOS (choose *Format > Make Plain Text* first), or any code editor. Make sure the file name does not end in `.txt`.

```json
{
  "allowlist": ["example.com"],
  "denylist": []
}
```

What it says, in plain words:

| Line | Meaning |
|------|---------|
| `"allowlist": ["example.com"]` | The list of domains `dmarcstep` may check. Here, only `example.com` itself. |
| `"denylist": []` | Domains that must never be checked, even if the allowlist would allow them. Empty means nothing is excluded. The denylist always wins. |
| the `{` `}` and commas | JSON punctuation. Keep them exactly as shown; a missing comma or bracket makes the file invalid, and `dmarcstep` refuses to run. |

`*.example.com` would allow subdomains such as `mail.example.com`, but **not** `example.com` itself, which is why the apex is listed separately when you want both. See [section 3](#3-designing-a-scope-policy).

### Step 6. Run your first check

```sh
dmarcstep --scope scope.demo.json --domain example.com
```

It takes a few seconds to a minute, because it deliberately waits between requests to be polite to the public resolver. When it finishes you get a report like this (**illustrative values**; your real output will differ):

```
dmarcstep report for example.com

SPF       v=spf1 include:_spf.example.org ~all
          1 of 10 DNS lookups used
DMARC     v=DMARC1; p=none; rua=mailto:dmarc-reports@example.com
MX        10 mail.example.com.
MTA-STS   (none)
DKIM      selector1: v=DKIM1; k=rsa; p=MIIBIjANBgkqhkiG9w0BAQEFAAOCAQ8AMIIBCgKCAQEAyf/bYX39P4LoCOvem9pxLPkoc9Ho...

FINDINGS (3)
[MEDIUM] DMARC003  dmarc        p=none does not stop spoofed mail. It is the right starting point, not a destination.
                                 fix: Review aggregate (rua) reports until every legitimate sender passes, then move to p=quarantine.
[INFO  ] MTASTS001 mta-sts      No MTA-STS policy published; inbound mail to this domain can be downgraded to plaintext in transit.
[INFO  ] SPF004    spf          "~all" (softfail) is acceptable while DMARC enforces; "-all" is stricter once your sender inventory is complete.
```

How to read it:

| Part | Meaning |
|------|---------|
| `SPF` | The record listing which servers may send mail as your domain. The second line counts how many of the **10 DNS lookups** SPF is allowed to use are already spent; going over 10 breaks SPF. |
| `DMARC` | Your policy for mail that fails authentication, and where reports go (`rua=`). `p=none` means "just watch". |
| `MX` | The servers that receive your mail, with a priority number. Shown for information; nothing is checked about them. |
| `MTA-STS` | Whether a policy asking senders to use encryption when delivering to you is announced. `(none)` means not published. |
| `DKIM` | One line per signing key found (here selector `selector1`). Long keys are cut at 90 characters with `...`. `(no probed selector found)` means none of the names tried exist; see [section 6](#6-dkim-selectors). |
| `FINDINGS` | Problems and observations, most severe first. Each line is `[severity] ID  record  message`, followed by a `fix:` you can act on where one exists. |

A finding is a lint result about public records. It does not mean mail is currently being forged or delivered badly; `dmarcstep` cannot see mail, only DNS.

If a `DRIFT` or `ERRORS` section appears, see [section 7](#7-watching-for-drift) and [section 9](#9-exit-codes-and-partial-failures).

### Step 7. Save the results

```sh
dmarcstep --scope scope.demo.json --domain example.com > report.txt
```

This writes the report to `report.txt`. For a file you can process with other tools, use JSON:

```sh
dmarcstep --scope scope.demo.json --domain example.com --json > report.json
```

The report itself goes to the file. Usage and scope errors, and the notice that a snapshot was not written, are printed to the screen instead (see [section 1](#where-output-and-errors-go)). Treat saved reports as sensitive: they describe which mail services a domain uses and how well it is protected.

### Step 8. See the safety fence work

Try a domain that is **not** in your scope file:

```sh
dmarcstep --scope scope.demo.json --domain example.org
```

You will see exactly this:

```
dmarcstep: domain out of scope: example.org is not in the allowlist
```

The program stopped before sending any DNS query, and the exit code is `2`. This is what protects you from checking the wrong domain by accident: if the domain is not in the file, `dmarcstep` stops.

### Step 9. Clean up

When you are done, delete the demo folder. For a real engagement, delete or archive the scope file and handle the reports as sensitive data.

```sh
cd ..
rm -r dmarcstep-demo
```

On Windows PowerShell use `Remove-Item -Recurse dmarcstep-demo` instead of `rm -r`.

Next: [section 3](#3-designing-a-scope-policy) explains how to write real scope files, [section 7](#7-watching-for-drift) shows how to be alerted when your records change, and [section 8](#8-deciding-when-to-tighten-dmarc-advise) shows how to decide when it is safe to enforce DMARC.

## 1. Installation

New to the command line? Follow the [step-by-step quick start](#quick-start-your-first-run-step-by-step) first. This section is the reference.

Requires **Go 1.22 or higher**. `dmarcstep` has **no third-party dependencies** (Go standard library only), and is a single program with no configuration file: everything is set by flags and the scope policy.

**Option 1: `go install`.**

```sh
go install github.com/wkitcheah/dmarcstep/cmd/dmarcstep@v0.1.0
```

Replace `v0.1.0` with a newer tag to upgrade, or with `latest` to take the newest tagged release. The program is placed in `$(go env GOPATH)/bin` (or in `$GOBIN` if you have set it).

**Option 2: build from a checkout.**

```sh
git clone https://github.com/wkitcheah/dmarcstep.git
cd dmarcstep
go build ./cmd/dmarcstep
```

This leaves a `dmarcstep` program in the current folder; run it as `./dmarcstep`. Examples in the rest of this guide write `dmarcstep` and assume it is on your PATH; use `./dmarcstep` if you built it in place.

**Versions.** The first tagged release is `v0.1.0`, and `dmarcstep --version` prints `dmarcstep v0.1.0` for it. The project is pre-1.0, so flags and output may change between releases. A build from a checkout that is not exactly at a tag prints a version like `v0.1.1-0.20261215000000-abcdef123456` (the build date and the commit it was built from), possibly ending in `+dirty` if you changed files. A build that carries no version information prints `dmarcstep dev`.

### Flags

Usage: `dmarcstep --scope policy.json --domain example.com [flags]`

| Flag | Default | Meaning |
|------|---------|---------|
| `--scope` | none, required | Scope policy JSON file ([section 3](#3-designing-a-scope-policy)). |
| `--domain` | none, required | Domain to check. Surrounding noise is removed before matching: whitespace, upper case, scheme (`https://`), path, port, credentials and one trailing dot. IP addresses and bare labels such as `localhost` are rejected. Unicode names must be written in punycode (`xn--...`). |
| `--json` | off | Print JSON instead of the table ([section 4](#json-output)). |
| `--selectors` | none | Extra DKIM selectors to try, comma-separated ([section 6](#6-dkim-selectors)). |
| `--selectors-from` | none | A file of extra DKIM selectors, one per line; `#` starts a comment; at most 200 selectors and 64 KiB. |
| `--no-default-selectors` | off | Try only the selectors you give with `--selectors` and `--selectors-from`. |
| `--baseline` | none | A saved snapshot to compare against; adds a DRIFT section ([section 7](#7-watching-for-drift)). |
| `--snapshot-out` | none | Write this run's records to a file. Refused if any lookup failed. |
| `--fail-on` | none | Exit `3` if a finding at or above this severity exists: `info`, `low`, `medium` or `high`. |
| `--fail-on-drift` | off | Exit `3` if drift against `--baseline` is found. Needs `--baseline`. |
| `--timeout` | `2m` | Time limit for the whole run, for example `90s` or `5m`. Maximum `10m`. |
| `--version` | | Print the version and exit. |

The advice command has its own flags, listed in [section 8](#flags-for-advise).

### Where output and errors go

- The report (table or JSON) goes to **standard output**. Lookup failures are listed *inside* the report, under `ERRORS`, so they appear in a saved report file too.
- Usage errors, scope and policy errors, the help text, and notices such as "not writing --snapshot-out" go to **standard error**, which stays on screen when you redirect output with `>`. Each begins with `dmarcstep:` (or `dmarcstep advise:`).
- `dmarcstep -h` prints the usage text to standard error and exits `0`.
- With `--json`, standard output is only the JSON document, so `--json > report.json` always gives a valid file.

## 2. Terms and what dmarcstep reads

A **DNS record** is a public entry in the Domain Name System, the internet's address book. The records below are all of type **TXT**, small text entries published under your domain name.

| Term | What it is | Where it lives |
|------|-----------|----------------|
| **SPF** (Sender Policy Framework) | A list of the servers allowed to send mail for your domain. Receivers compare the sending server against it. It may trigger at most 10 further DNS lookups when a receiver evaluates it. | A TXT record at the domain itself (the **apex**, e.g. `example.com`) starting `v=spf1`. |
| **DKIM** (DomainKeys Identified Mail) | A digital signature added to each message by the sending service. Receivers check it against a public key published in DNS. A **selector** is the name of the key (a provider may use several). | A TXT record at `<selector>._domainkey.example.com`. |
| **DMARC** (Domain-based Message Authentication, Reporting and Conformance) | Your **policy** for mail that fails both SPF and DKIM *in a way that matches your domain*, plus an address (`rua=`) to send daily summary reports to. The policy `p=` is `none` (just watch), `quarantine` (treat as suspicious, usually the spam folder) or `reject` (refuse). | A TXT record at `_dmarc.example.com` starting `v=DMARC1`. |
| **Alignment** | DMARC counts SPF or DKIM only when the domain they verified matches the domain in the visible "From" address. A newsletter service that signs as its own domain passes DKIM but is **not aligned** with yours. | n/a |
| **MTA-STS** | A policy that asks other mail servers to use encrypted delivery to you. It is announced by a small TXT record and described in a file on a web server. | A TXT record at `_mta-sts.example.com` starting `v=STSv1`. |
| **Aggregate report** | The XML summary a receiver (Google, Microsoft and others) emails to your `rua=` address, usually daily, counting messages and whether they passed. Used by [`advise`](#8-deciding-when-to-tighten-dmarc-advise). | Emailed as `.xml`, `.xml.gz` or `.zip` attachments. |
| **Scope policy** | The JSON file you give `dmarcstep` naming the domains it may check ([section 3](#3-designing-a-scope-policy)). | A local file. |
| **Snapshot** | A saved copy of the records `dmarcstep` found, used as a baseline. | A local JSON file. |
| **Drift** | Any difference between the records now and the baseline snapshot. | n/a |
| **DNS-over-HTTPS resolver** | A public server that answers DNS questions over an encrypted web connection. This is the one server `dmarcstep` talks to. | Cloudflare, by default. |

`dmarcstep` reads: the apex's TXT and MX records, `_dmarc.`, `_mta-sts.`, the DKIM selectors you probe, and the TXT records of names in your own SPF `include:`/`redirect=` chain.

## 3. Designing a scope policy

The scope policy is the guardrail: `dmarcstep` will not query a domain unless the policy allows it. A minimal policy (`scope.local.json`):

```json
{
  "allowlist": ["example.com"],
  "denylist": ["staging.example.com"]
}
```

The repository's `scope.example.json` is the same shape with an empty denylist.

### Rules

- **Fail closed.** A missing file, an empty file, malformed JSON, an empty or absent `allowlist`, text after the closing `}`, or any key other than `allowlist` and `denylist` is an error (exit `2`). `denylist` is optional.
- **Entries** (case-insensitive, whitespace trimmed) are domain names:
  - exact domain: `example.com` matches only that name;
  - wildcard: `*.example.com` matches `mail.example.com` and `a.b.example.com`, but **not the apex** `example.com`, and not `notexample.com`. List the apex separately if you want it.
- **The denylist always wins.** A name on both lists is out of scope. An exact denylist entry blocks only that name; to block a subtree, list both `internal.example.com` and `*.internal.example.com`.
- **`--domain` is canonicalized** before matching: trimmed, lower-cased, and scheme, credentials, path, query, port and one trailing dot removed. `HTTPS://Mail.Example.COM./login` becomes `mail.example.com`.
- Unicode names are rejected; write them in punycode (`xn--bcher-kva.example`).

### Rejected on purpose

| Entry | Why | Error (after `dmarcstep: invalid scope policy: `) |
|-------|-----|------|
| `*.com` | A wildcard on a bare top-level domain would put a whole namespace in scope. | `allowlist: "*.com": bare-TLD wildcards are not allowed` |
| `203.0.113.0/24`, an IP | `dmarcstep` checks domains, not addresses. | `allowlist: "203.0.113.0/24": IP and CIDR entries are not supported (dmarcstep checks domains)` |
| `https://example.com` | Entries are domain names, not URLs. | `allowlist: "https://example.com": entries are domain names, not URLs` |
| `{"allow_list": [...]}` | Unknown keys (typos) are errors, never ignored. | `json: unknown field "allow_list"` |
| `{}` | An allowlist is required. | `allowlist is empty` |

### Common patterns

| Goal | `allowlist` | `denylist` |
|------|-------------|------------|
| Apex only | `example.com` | |
| Apex and every subdomain | `example.com`, `*.example.com` | |
| Subdomains only, not the apex | `*.example.com` | |
| Everything except one host | `example.com`, `*.example.com` | `staging.example.com` |
| Two domains of one organization | `example.com`, `example.org` | |

### One policy file per engagement

Write one policy file per client or engagement, and allow only that client's domains in it. A shared file lets a later run check a domain you did not mean to.

- **Name files** after the engagement and end them in `.local.json`, for example `scope.acme-2026q4.local.json`. The repository's `.gitignore` ignores any `*.local.json`, which keeps them out of version control there.
- **Keep them out of git.** They name real domains.
- **Check the file before every run.** The policy decides what `dmarcstep` may query; it cannot tell whether you are authorized to assess those domains. Have that in writing from the domain's owner.

## 4. Running a check and reading the output

```sh
dmarcstep --scope scope.local.json --domain example.com
```

A run asks the resolver about roughly 25 names: the 4 fixed ones, the 20 default DKIM selectors, plus one lookup per SPF `include:` or `redirect=`. Requests are spaced at least 250 ms apart, so a run usually takes several seconds, and the whole run is capped by `--timeout` (default 2 minutes).

### The report

```
dmarcstep report for example.com

SPF       v=spf1 include:_spf.example.org ~all
          1 of 10 DNS lookups used
DMARC     v=DMARC1; p=none; rua=mailto:dmarc-reports@example.com
MX        10 mail.example.com.
MTA-STS   (none)
DKIM      selector1: v=DKIM1; k=rsa; p=MIIBIjANBgkqhkiG9w0BAQEFAAOCAQ8AMIIBCgKCAQEAyf/bYX39P4LoCOvem9pxLPkoc9Ho...

FINDINGS (3)
[MEDIUM] DMARC003  dmarc        p=none does not stop spoofed mail. It is the right starting point, not a destination.
                                 fix: Review aggregate (rua) reports until every legitimate sender passes, then move to p=quarantine.
[INFO  ] MTASTS001 mta-sts      No MTA-STS policy published; inbound mail to this domain can be downgraded to plaintext in transit.
[INFO  ] SPF004    spf          "~all" (softfail) is acceptable while DMARC enforces; "-all" is stricter once your sender inventory is complete.
```

(Illustrative values.) Sections appear in this order:

- **Records**: `SPF`, `DMARC`, `MX`, `MTA-STS`, then one `DKIM` line per selector found. `(none)` means the lookup worked and there is no such record. If the SPF chain was too long to count fully, the count is shown with a plus, for example `11+ of 10 DNS lookups used`.
- **FINDINGS (n)**: sorted by severity (`HIGH`, `MEDIUM`, `LOW`, `INFO`), then ID. Columns: severity, finding ID ([section 5](#5-what-the-checks-look-for)), the record it is about (`spf`, `dmarc`, `mta-sts`, `dkim:<selector>`), and the message. A `fix:` line is indented below where one exists.
- **DRIFT vs baseline (n changed)**: only with `--baseline` ([section 7](#7-watching-for-drift)).
- **ERRORS (n) - results above are incomplete**: only when a lookup failed ([section 9](#9-exit-codes-and-partial-failures)).

A lookup that **fails** is never reported as a record that is missing. If the resolver could not answer for `_dmarc.example.com`, you get an ERRORS entry and no `DMARC001` ("No DMARC record") finding.

### JSON output

```sh
dmarcstep --scope scope.local.json --domain example.com --json
```

| Field | Meaning |
|-------|---------|
| `domain` | The canonical domain checked. |
| `snapshot` | The records found: `version`, `domain`, `taken` (UTC time), and the lists `spf`, `dmarc`, `mx`, `mta_sts`, plus `dkim`, a map of selector to records, and `probed_selectors`, the selectors that were looked up. This is the same shape `--snapshot-out` writes. |
| `spf_lookups` | The SPF DNS-lookup count. |
| `spf_lookups_lower_bound` | Present and `true` only when the count stopped early because it passed 10; the real number is at least `spf_lookups`. |
| `findings` | A list of `id`, `severity` (`info`, `low`, `medium`, `high`), `record`, `message` and optional `fix`. |
| `drift` | A list of `record`, `added`, `removed`; empty without a baseline. |
| `errors` | Lookup error messages; empty when every lookup worked. |

Lists are never `null`; they are `[]` when empty.

### What dmarcstep asks the resolver

Every query goes to the DNS-over-HTTPS resolver and nowhere else. The complete list of names it can ask about, for `--domain example.com`:

| Query | Purpose |
|-------|---------|
| `TXT example.com` and `MX example.com` | SPF record and mail servers. |
| `TXT _dmarc.example.com` | DMARC record. |
| `TXT _mta-sts.example.com` | MTA-STS announcement. |
| `TXT <selector>._domainkey.example.com` | One per DKIM selector you probe ([section 6](#6-dkim-selectors)). |
| `TXT <name>` | For each name in *your own* SPF `include:` and `redirect=`, and theirs in turn, to count the 10-lookup limit. Depth is bounded at 10 levels, and counting stops once the limit is exceeded. |

`a:`, `mx:`, `ip4:`, `ip6:` and `exists:` entries inside SPF are counted but **never looked up**. No name is ever connected to.

What this means for privacy and reliability:

- The resolver operator sees the domain you check and the other names above. Do not use `dmarcstep` on a domain whose name is itself confidential.
- Every request sends a `User-Agent` of the form `dmarcstep/<version> (+https://github.com/wkitcheah/dmarcstep)`.
- A request has a 10-second limit and a response cap of 1 MiB. Redirects are never followed. A rate-limited (`429`) or server-error (`5xx`) answer is retried up to 3 times in all, waiting 0.5 s then 1 s, or the number of seconds in a `Retry-After` header (at most 30). Then the lookup counts as failed.
- "No such domain" (`NXDOMAIN`) is treated as "no record", not as a failure. Any other resolver error code is a failure.
- A recursive resolver may return a cached answer, so a record you changed minutes ago may not show immediately. The resolver's rate limits are not published to `dmarcstep` and are not documented here; if you hit them, run less often.

## 5. What the checks look for

| ID | Severity | What it flags |
|----|----------|---------------|
| `SPF001` | medium | No SPF record. |
| `SPF002` | high | More than one SPF record (receivers treat this as an error and SPF fails). |
| `SPF003` | high / medium | `+all` (high); `?all`, or no `all` and no `redirect=` (medium). |
| `SPF004` | info | `~all` (softfail). |
| `SPF005` | medium / high | 8 to 10 DNS lookups (medium); more than 10 (high; SPF fails). |
| `SPF006` | medium | The deprecated `ptr` mechanism. |
| `SPF007` | medium | Syntax problem: unknown mechanism, `include:` or `exists:` with no domain. |
| `DMARC001` | high | No DMARC record. |
| `DMARC002` | high | More than one DMARC record (receivers ignore DMARC). |
| `DMARC003` | medium | `p=none`: monitoring only, no protection. |
| `DMARC004` | high / medium | No `rua=` address: high with `p=none` (you collect nothing), medium when enforcing. |
| `DMARC005` | low | Enforcing with `pct` below 100. |
| `DMARC006` | medium | `sp=` weaker than `p=`. |
| `DMARC007` | medium | Syntax problem: missing or invalid `p=`, `sp=` or `pct=`, malformed tag. |
| `DMARC008` | low | A `rua=` entry that is not a `mailto:` address. |
| `DKIM001` | info | None of the probed selectors exist. This is not proof of absence. |
| `DKIM002` | high / medium | RSA key under 1024 bits (high); under 2048 bits (medium). |
| `DKIM003` | info | Key revoked (empty `p=`). |
| `DKIM004` | low | Key in test mode (`t=y`). |
| `DKIM005` | medium | Key problem: missing `p=`, bad base64, not a valid public key. |
| `MTASTS001` | info | No MTA-STS announcement. |

`dmarcstep` only judges the records. It does not read MX records for problems, does not fetch the MTA-STS policy file, and does not check TLS-RPT or BIMI.

## 6. DKIM selectors

DKIM keys live at `<selector>._domainkey.<domain>`, and DNS offers no way to list selectors. `dmarcstep` tries 20 common ones by default: `default`, `google`, `selector1`, `selector2`, `k1`, `k2`, `k3`, `s1`, `s2`, `mandrill`, `mxvault`, `dkim`, `mail`, `smtp`, `zoho`, `protonmail`, `protonmail2`, `protonmail3`, `mte1`, `pm`. If your provider uses another, add it:

```sh
dmarcstep --scope scope.local.json --domain example.com --selectors acme2024,mailer
```

For a longer list, keep one selector per line in a file. Blank lines and `#` comments are allowed; at most 200 selectors and 64 KiB:

```
# selectors.txt
acme2024
mailer   # the CRM tool
```

```sh
dmarcstep --scope scope.local.json --domain example.com --selectors-from selectors.txt
```

You can combine `--selectors` and `--selectors-from` with the defaults, or use `--no-default-selectors` to probe only your own. A selector is 1 to 63 characters from `a-z`, `0-9`, `.`, `_` and `-`, beginning and ending with a letter or digit; it is lower-cased, and duplicates are dropped. Every selector is validated **before the first DNS query**, and each one costs one TXT lookup.

Finding no selector is reported as `info` (`DKIM001`) only: it may just mean your selector is not on the list.

## 7. Watching for drift

A **snapshot** is a saved copy of the records. Compare a later run against it to see when something changes: a new sender added to SPF, a DMARC policy edited, a DKIM key removed.

Take a baseline once, when your records are in a state you trust:

```sh
mkdir snapshots
dmarcstep --scope scope.local.json --domain example.com --snapshot-out snapshots/example.json
```

`dmarcstep` does not create the folder (without it you get `dmarcstep: writing snapshot: open snapshots/example.json: no such file or directory` and exit `1`), and it overwrites an existing file without asking. Snapshots contain your real records, so keep them out of version control; the repository ignores `/snapshots/`.

A snapshot looks like this (illustrative values, key shortened):

```json
{
  "version": 1,
  "domain": "example.com",
  "taken": "2026-12-15T01:31:18Z",
  "spf": ["v=spf1 include:_spf.example.org ~all"],
  "dmarc": ["v=DMARC1; p=none; rua=mailto:dmarc-reports@example.com"],
  "mx": ["10 mail.example.com."],
  "mta_sts": [],
  "dkim": { "selector1": ["v=DKIM1; k=rsa; p=MIIBIjANBgkq..."] },
  "probed_selectors": ["default", "google", "selector1", "selector2"]
}
```

(The real `probed_selectors` list holds every selector probed, 20 by default, so it is longer than shown.)

Then compare:

```sh
dmarcstep --scope scope.local.json --domain example.com \
  --baseline snapshots/example.json --fail-on-drift --fail-on high
```

```
DRIFT vs baseline (1 changed)
  spf
    - v=spf1 include:_spf.example.org ~all
    + v=spf1 include:_spf.example.org include:bulkmail.example.org ~all
```

(Illustrative values.) `-` lines are the old value and `+` lines the new one, per record (`spf`, `dmarc`, `mx`, `mta-sts`, `dkim:<selector>`). The `taken` time is not compared. After an intended change, run again with `--snapshot-out` to accept the new state as the baseline.

Rules `dmarcstep` follows so that drift is trustworthy:

- A baseline for a different domain than `--domain` is a usage error: `dmarcstep: baseline is for example.org, not example.com`.
- A record whose lookup **failed** this run is skipped, never reported as removed. An outage cannot look like drift.
- `--snapshot-out` is **refused** when any lookup failed: `dmarcstep: not writing --snapshot-out: some lookups failed, and a partial snapshot would poison the next baseline`. Run it again when the resolver is healthy.

**Changing the selector list does not cause drift.** The snapshot records which DKIM selectors were probed (`probed_selectors`), and drift compares a selector only when both the baseline and this run probed it. If you took the baseline with `--selectors acme` and later leave that flag out, or add a new selector later, nothing is reported for it. A selector that *both* runs probed and whose key changed or disappeared is still reported.

A baseline written by an earlier version has no `probed_selectors` list. `dmarcstep` treats it as having probed everything: a selector in that baseline that this run did not probe is ignored, but a selector newly found this run is still reported as added. Take a fresh baseline to get the full behaviour.

## 8. Deciding when to tighten DMARC (`advise`)

Checking DNS alone cannot tell you it is safe to move DMARC from `p=none` to `p=quarantine` or `p=reject`: enforcing blocks any legitimate sender that is not set up properly, and the only evidence of that is the aggregate reports receivers send you. `dmarcstep advise` reads those reports **offline** (files you have saved), compares them with your live DMARC record, and gives a verdict plus the exact next record to publish. It never changes DNS and never reads your mailbox. Its only network traffic is one lookup of `_dmarc.<domain>` at the resolver. The full reference is [ADVISE.md](ADVISE.md); this section covers what you need to run it.

> Only run `advise` for domains you own or are authorized to assess, and treat report files as sensitive: they list the addresses of the servers that sent mail as your domain.

### Step 1: get reports flowing

Your DMARC record needs a `rua=` address, which tells receivers where to send reports:

```
v=DMARC1; p=none; rua=mailto:dmarc-reports@example.com
```

Receivers then email you roughly one XML report per day, usually as a `.xml.gz` or `.zip` attachment. Save those attachments into a folder such as `reports/`; you do not need to unpack them. The file type is detected from the file's contents, not its name. Let reports build up for **at least two weeks** before the first run. Without `rua=`, `dmarcstep` flags `DMARC004`.

### Step 2: run it

```sh
dmarcstep advise --scope scope.local.json --domain example.com reports/
```

Report paths can be files or directories (directories are read without descending into sub-folders; symlinks and files starting with `.` are skipped). **Flags must come before the paths.**

### Flags for advise

| Flag | Default | Meaning |
|------|---------|---------|
| `--scope` | none, required | The same scope policy file as the main command. |
| `--domain` | none, required | Domain to advise on. |
| `--json` | off | JSON output (`verdict`, `evidence`, `errors`). |
| `--min-days` | `14` | Days of report coverage required before a verdict can be `READY`. |
| `--min-messages` | `200` | Messages required. |
| `--max-age-days` | `45` | Ignore reports that ended longer ago than this (`0` = no limit). |
| `--fail-unless-ready` | off | Exit `3` unless the verdict is `READY` or `DONE`. |
| `--timeout` | `1m` | Time limit for the one DNS lookup (max `10m`). |

Negative values for `--min-days`, `--min-messages` or `--max-age-days` are a usage error. Scope checks and file reading happen before the DNS lookup.

### Reading the output

```
dmarcstep advise for example.com

Current    v=DMARC1; p=none; rua=mailto:dmarc-reports@example.com
Evidence   16 reports from 1 reporter(s), 16.0 days covered, 400 messages, 80.0% pass DMARC

VERDICT: NOT READY
  1 sender(s) authenticate but fail DMARC alignment; enforcing would block legitimate mail.

BLOCKERS - authenticating senders that fail alignment
  bulkmail.example.org (dkim)  80 failing messages, 20.0% of all mail
    DKIM passes for bulkmail.example.org, but that is not your domain, so it does not align.
    seen from: 198.51.100.7
    fix: In the service that sends as bulkmail.example.org, enable custom-domain DKIM so it signs as d=example.com, and publish the DNS records it gives you.
```

(Illustrative values.) **Evidence** shows what the verdict rests on. "Days covered" counts the union of the report windows, so a gap in reporting does not count. If any reports were left out, an extra line says how many were for another domain, too old, or duplicates.

| Verdict | Meaning | What to do |
|---------|---------|------------|
| `READY` | Enough data, and every sender that authenticates also aligns with your domain. | Publish the **NEXT STEP** record. |
| `NOT READY` | A sender authenticates (SPF or DKIM passes) but for a domain that is not yours, so enforcing would block mail you probably want delivered. | Fix each blocker, wait for new reports, run again. |
| `NEEDS REVIEW` | More than 2% of mail fails every authentication check. Usually spoofing or forwarding, but possibly a real sender with no setup at all. | Look at the listed source IPs. If they are yours, set that sender up. |
| `INSUFFICIENT DATA` | Too few days, too few messages, no reports for this exact domain, or the newest report ended more than 14 days ago. | Wait, or check your `rua=` mailbox is still receiving reports. |
| `DONE` | Already `p=reject` at 100%. | Nothing to advance. A warning appears if legitimate senders are failing, because they are being rejected now. |
| `NO POLICY` | No DMARC record, more than one, or an invalid one. | Fix the record first (run the main check for details). |

Senders are grouped by the identity that actually authenticated their mail: the DKIM signing domain if DKIM passed, else the SPF domain if SPF passed, else the source IP. A group with a passing check for a domain that is not yours is a **blocker** when its failing mail is at least 0.5% of all mail. Groups that pass nothing at all are **review** items and are listed (top five) only when together they exceed 2% of all mail. The 0.5%, 2% and 14-day staleness thresholds are built in; the 14 days and 200 messages minimums are adjustable.

### The next record

When the verdict is `READY`, you get the next step:

```
NEXT STEP: Move from p=none to p=quarantine for 10% of mail.
  Publish TXT at _dmarc.example.com:
    v=DMARC1; p=quarantine; pct=10; rua=mailto:dmarc-reports@example.com
  Then collect at least 7 days of new reports before running advise again.
```

The record keeps your existing tags and changes only `p` and `pct`. The ramp:

| Current record | Next |
|----------------|------|
| `p=none` | `p=quarantine; pct=10` |
| `p=quarantine; pct=10` | `pct=50` |
| `p=quarantine; pct=50` | `p=quarantine` (100%) |
| `p=quarantine` (100%) | `p=reject; pct=10` |
| `p=reject; pct=10` | `pct=50` |
| `p=reject; pct=50` | `p=reject` (100%) |

`pct` is the percentage of mail the new policy applies to; the rest is handled by the previous level. Publish one step, wait at least a week, collect new reports, and run `advise` again. A warning appears when the newest report was produced under a different policy than the live one (the evidence may predate your last change) or when `sp=` would be weaker than the new policy.

### Report files are untrusted input

Report files come from outside, so they are read in memory only, never unpacked to disk, and archive member names are never used as file paths. Limits: 50 MiB per file and per decompressed XML document, 200 MiB decompressed per zip, 100 entries per zip, 5,000 files per run, and a claimed report window of at most 31 days. Reports with a `DOCTYPE` or entity declaration, a root element other than `<feedback>`, absurd message counts, or a zip inside a zip are rejected. A file that fails is listed under `ERRORS`, the run exits `1`, and the other reports are still used.

### What advise cannot tell you

- It only knows what receivers report. Receivers that send no aggregate reports are invisible.
- Forwarded mail and mailing lists can break SPF and DKIM for legitimate mail. That shows up as failing mail from sources you do not recognise, which is why it asks a person to review.
- It reads each domain separately. A subdomain with its own sending needs its own run.
- The thresholds are conservative defaults, not guarantees. A `READY` verdict means the reports you gave it look clean, not that nothing will be blocked.

## 9. Exit codes and partial failures

For the main check:

| Code | Meaning |
|------|---------|
| `0` | Clean run, or `-h`/`--version`. |
| `1` | Partial failure: some lookups failed, or the snapshot could not be written. The rest is **still printed**; failures are listed under `ERRORS`. |
| `2` | Usage, scope-policy or baseline error. **Nothing was queried.** |
| `3` | A finding at or above `--fail-on`, or drift with `--fail-on-drift`. Takes precedence over `1`. |

`dmarcstep advise` uses `0` for a completed analysis, `1` when a report file could not be read (the verdict still uses the readable ones) or the live record could not be fetched (nothing is printed except the error on standard error), `2` for usage or scope errors, and `3` only with `--fail-unless-ready` when the verdict is not `READY` or `DONE`.

Because `3` beats `1`, a run that is both incomplete and over your threshold exits `3`. Check the `errors` array in the JSON when it matters.

On exit `1`, treat the result as **incomplete**: a missing record may only mean its lookup failed. Do not use it to declare records gone, and do not overwrite your baseline with it. A copy-pasteable wrapper:

```sh
#!/bin/sh
dmarcstep --scope scope.local.json --domain example.com \
  --baseline snapshots/example.json --fail-on-drift --fail-on high \
  --json > report.json 2> err.log
rc=$?

case $rc in
  0) echo "clean" ;;
  1) echo "partial results (some lookups failed):" >&2
     cat err.log >&2 ;;                    # report.json holds what succeeded
  3) echo "findings or drift past your threshold; see report.json" >&2
     # exit 3 can hide failed lookups: look at .errors in the JSON too
     ;;
  *) echo "aborting: dmarcstep exited $rc" >&2
     cat err.log >&2
     rm -f report.json
     exit "$rc" ;;
esac

exit "$rc"    # pass dmarcstep's exit code on to whatever called this script
```

## 10. Automation

These recipes use [`jq`](https://jqlang.github.io/jq/) for JSON. Keep the flags the same in every scheduled run, so each run is comparable with the last one.

**Daily drift check from cron** (07:00; use full paths because cron has a minimal environment):

```
0 7 * * * cd /path/to/workdir && /path/to/dmarcstep --scope scope.local.json --domain example.com --baseline snapshots/example.json --fail-on-drift > report.txt || cat report.txt
```

cron emails whatever a job prints. `dmarcstep` prints its report on every run, so this entry sends it to `report.txt` and only prints it (and so only emails it) when the exit code is not `0`. Messages on standard error, such as usage errors, are still emailed.

**List the high findings from a saved JSON report:**

```sh
jq -r '.findings[] | select(.severity == "high") | "\(.id) \(.message)"' report.json
```

**Count findings per severity:**

```sh
jq -r '.findings | group_by(.severity)[] | "\(.[0].severity) \(length)"' report.json
```

**Show the SPF lookup count and whether it is a lower bound:**

```sh
jq '{spf_lookups, lower_bound: (.spf_lookups_lower_bound // false)}' report.json
```

**List which records drifted, and any lookup errors:**

```sh
jq -r '.drift[].record' report.json
jq -r '.errors[]' report.json
```

**Accept a reviewed change as the new baseline.** Never refresh the baseline automatically in the same job that checks for drift, or the drift alert would disappear after one run. Review the DRIFT section, then, when you agree with the change, run once by hand:

```sh
dmarcstep --scope scope.local.json --domain example.com --snapshot-out snapshots/example.json
```

`--snapshot-out` refuses to write when any lookup failed, so an outage cannot become your baseline.

**Weekly "is it time to tighten?" check, for a folder of saved reports:**

```sh
dmarcstep advise --scope scope.local.json --domain example.com --fail-unless-ready reports/
echo "exit $?"
```

Exit `0` means `READY` or `DONE`, and `3` means anything else (not ready, needs review, or not enough data). `advise` does not collect the reports for you; saving the attachments into the folder is a manual or separate step.

## 11. Limits: what dmarcstep cannot tell you

- **It sees DNS, not mail.** It cannot tell whether a given message passes, lands in spam, or is forged. A clean report means the records follow the checks in [section 5](#5-what-the-checks-look-for), not that your domain is safe from spoofing.
- **Selectors cannot be enumerated.** A DKIM key under a selector you did not probe is invisible; `DKIM001` is information, not a failure.
- **Only the exact name is looked up.** For `--domain mail.example.com`, it asks about `_dmarc.mail.example.com` only. A subdomain without a record of its own is reported as `DMARC001` even though receivers may fall back to the parent domain's record. Check the parent and the sending subdomains each deliberately.
- **MTA-STS is shallow.** It checks that the `_mta-sts` TXT record exists. It never fetches the policy file from your web server, because that would connect to your domain, which `dmarcstep` does not do.
- **SPF counting is an approximation by design.** It counts `include`, `a`, `mx`, `ptr`, `exists` and `redirect` terms through your own include chain, to a depth of 10, and stops once the count passes 10. Names inside `a:`/`mx:`/`exists:` are never resolved, and an include that cannot be fetched is recorded as an error.
- **A recursive resolver may be briefly out of date**, and it may rate-limit you.
- **The resolver is trusted.** Answers come from Cloudflare's public resolver over HTTPS; `dmarcstep` does not validate DNSSEC itself.
- **Not covered:** TLS-RPT, BIMI, ARC, DANE, and the content of MX hosts.

## 12. Troubleshooting

Messages below are quoted from the program. `<...>` marks a value that varies.

**Exit `2`: nothing was queried.** Fix the input:

| Message | Cause and fix |
|---------|---------------|
| `usage: dmarcstep --scope policy.json --domain example.com [flags]` followed by the flag list | `--scope` or `--domain` is missing. Give both. |
| `flag provided but not defined: -nope` | A flag is misspelled. See the flag table in [section 1](#flags). |
| `dmarcstep: domain out of scope: example.org is not in the allowlist` | Add the domain to the allowlist if you are authorized to check it. `*.example.com` does not cover `example.com` itself. |
| `dmarcstep: domain out of scope: staging.example.com is denylisted` | A denylist entry matched. Remove it or choose another domain. |
| `dmarcstep: invalid domain: IP addresses are not supported` | `--domain` must be a domain name, not an IP. |
| `dmarcstep: invalid domain: need a registrable domain, not a bare label` | A single word such as `localhost`. Give a full domain. |
| `dmarcstep: invalid domain: invalid character ' '` | The domain contains a space or another character that is not a letter, digit, hyphen or dot. The character is named in the message. |
| `dmarcstep: invalid domain: invalid character 'ü' (use punycode for unicode names)` | A non-ASCII character. Write Unicode names in punycode (`xn--...`). |
| `dmarcstep: invalid scope policy: open <file>: no such file or directory` | The `--scope` path is wrong. |
| `dmarcstep: invalid scope policy: EOF` | The scope file is empty. |
| `dmarcstep: invalid scope policy: json: unknown field "allow_list"` | A key is misspelled; only `allowlist` and `denylist` exist. |
| `dmarcstep: invalid scope policy: allowlist is empty` | Add at least one domain to `allowlist`. |
| `dmarcstep: invalid scope policy: trailing data after policy object` | Extra text follows the closing `}`. |
| `dmarcstep: --timeout must be between 1ns and 10m0s` | Use a value up to `10m`. |
| `dmarcstep: --fail-on must be one of info, low, medium, high` | Misspelled severity. |
| `dmarcstep: --fail-on-drift needs --baseline` | Add `--baseline <snapshot>`. |
| `dmarcstep: invalid DKIM selector "a b"` | See the selector rules in [section 6](#6-dkim-selectors). |
| `dmarcstep: selectors file <file> line 2: invalid DKIM selector "bad one"` | Fix that line of the selectors file. |
| `dmarcstep: selectors file: open <file>: no such file or directory` | The `--selectors-from` path is wrong. |
| `dmarcstep: selectors file <file> exceeds 65536 bytes` or `... has more than 200 selectors` | Shorten the file. |
| `dmarcstep: open <file>: no such file or directory` | The `--baseline` path is wrong. |
| `dmarcstep: baseline is for example.org, not example.com` | The baseline belongs to another domain. |
| `dmarcstep: snapshot <file>: unsupported version 2` or `... invalid character ...` | The baseline is not a snapshot this version wrote. Take a new one. |
| `dmarcstep advise: --min-days, --min-messages and --max-age-days must not be negative` | Use zero or positive values. |

**Exit `1`: some lookups failed.** The `ERRORS` section lists them, for example:

```
ERRORS (1) - results above are incomplete
  dns: TXT _dmarc.example.com: upstream status 429
```

`upstream status 429` (or `5xx`) means the resolver is rate limiting or unwell. `dmarcstep` already retried 3 times with a short wait; wait a few minutes and run again rather than looping. Other messages you may see: `dns: TXT <name>: resolver returned rcode <n>` (the resolver reported an error, such as a server failure), `dns: TXT <name>: bad response: ...`, `dns: TXT <name>: response too large`, and `dns: TXT <name>: context deadline exceeded` (raise `--timeout`). `spf chain: dns: ...` means an SPF include could not be fetched, so the lookup count may be low. `run stopped before every lookup was made: context deadline exceeded` means the `--timeout` passed before the run finished; the lookups it never made are marked failed (so they are not reported as missing records or drift) and no snapshot is written. `spf chain: count stopped early: ...` is the same limit reached while following SPF includes, and the count is then shown with a plus, like `3+ of 10`. In both cases raise `--timeout`. These network messages come from the code; they were not reproduced against the live service for this guide.

**`dmarcstep: not writing --snapshot-out: some lookups failed, and a partial snapshot would poison the next baseline`.** Some lookup failed this run, so no baseline was written. Re-run when the resolver is healthy.

**`dmarcstep: writing snapshot: open snapshots/example.json: no such file or directory`.** Create the folder first (`mkdir snapshots`).

**Drift reported on a `dkim:<selector>` you did not change.** If your baseline was written by an earlier version (its snapshot file has no `probed_selectors` line), a selector found now that the baseline did not contain is reported as added. Take a fresh baseline with `--snapshot-out` ([section 7](#7-watching-for-drift)).

**`dmarcstep advise: cannot read the live DMARC record: ...`** (exit `1`). The one lookup failed. Nothing was concluded about your record; run again.

**`advise` says `INSUFFICIENT DATA`.** Read the lines under the verdict: too few days (`Reports cover 3.0 days; at least 14 are needed ...`), too few messages (`Only 60 messages seen; at least 200 are needed.`), no reports for this exact domain (`No usable aggregate reports for this domain were found.`), or `The newest report ended N days ago; check that your rua= mailbox is still receiving reports.` The Evidence line shows how many reports were skipped as another domain, too old, or duplicates; `--max-age-days 0` includes old reports.

**`advise` lists report files under `ERRORS`** (exit `1`; the verdict still uses the readable ones):

| Message ends with | Cause |
|-------------------|-------|
| `DOCTYPE/entity declarations are not allowed in reports` | The file has a `DOCTYPE`; real reporters do not send one. Do not trust the file. |
| `no <feedback> element` | The file is not a DMARC aggregate report. |
| `root element is <x>, want <feedback>` | An XML file of another kind. |
| `invalid XML: ...` | A damaged or truncated file. |
| `missing policy_published/domain`, `missing or invalid date_range`, `date_range longer than 31 days` | The report is incomplete or claims an implausible period. |
| `exceeds the 50 MiB limit`, `zip has N entries, limit is 100`, `more than 5000 files; the rest were not read` | A safety limit ([section 8](#report-files-are-untrusted-input)). |
| `stat <path>: no such file or directory` | A path you gave does not exist. Remember flags go before paths. |

**Output looks fine but something seems missing.** `dmarcstep` reports only what public DNS shows, through one resolver, for the exact domain you named. See [section 11](#11-limits-what-dmarcstep-cannot-tell-you).
