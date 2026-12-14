# Contributing to dmarcstep

The rules below protect the project's passive, scope-guarded design.

## Will be rejected
A pull request will be rejected if it:
- adds **active network behaviour**: `net.Dial`, `net.Listen`, `net.Lookup*`, `net.Resolver`, raw sockets, or any connection to the target domain, its mail servers, or a name found in a record. The only upstream is the DoH endpoint;
- **bypasses `scope.ValidatedDomain`**, or weakens canonicalization, fail-closed policy loading or denylist-over-allowlist precedence;
- skips the shared safeguards: timeout of at most 10s, explicit `User-Agent`, rate limiting, backoff, bounded reads, no redirect following;
- treats a **failed lookup as a missing record** or as drift;
- **adds an external dependency** without strong written justification (the project is standard-library only);
- makes tests depend on the live network.

## Tests
Table-driven, offline (`httptest` TLS servers or `internal/dnstest`). Before opening a PR:

```sh
gofmt -l .
go vet ./...
go test -race ./...
go build ./cmd/dmarcstep
```

## Security issues
Do not file scope bypasses or boundary violations as public issues; see [`SECURITY.md`](SECURITY.md).

## License
By contributing you agree your work is licensed under the [Apache License 2.0](LICENSE).
