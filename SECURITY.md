# Security policy

## Scope of the tool
dmarcstep reads public DNS records through a DNS-over-HTTPS resolver. It sends no traffic to the domain it checks. Snapshots and reports can still be sensitive: they list a domain's mail providers and its anti-spoofing posture. Treat them accordingly and keep `*.local.json` and `snapshots/` out of version control.

## Reporting a vulnerability
Please report privately rather than in a public issue. Use GitHub's private vulnerability reporting on this repository (Security tab, "Report a vulnerability"). Include what you ran, what you expected, and what happened.

Things we especially want to hear about:
- a way to make dmarcstep query a name outside the target or its SPF chain, or contact any host other than the configured DoH endpoint;
- a scope-policy bypass (a domain the policy denies or does not allow getting checked);
- a way a failed lookup can be reported as a missing record or as drift;
- a parser input (SPF, DMARC, DKIM, snapshot, policy) that crashes the program or makes it use unbounded time or memory.

## Supported versions
Only the latest release is supported while the project is pre-1.0.
