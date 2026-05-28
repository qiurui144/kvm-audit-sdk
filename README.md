# kvm-audit-sdk

Hash-chain audit log core extracted from the [KVM Agent governance subsystem](https://github.com/qiurui144/KVM). Standalone Go module, no KVM main-repo dependencies.

## Why a separate SDK

The KVM main repo couples audit storage to its internal `store.AuditStore` (GORM/SQLite) and `crypto.SM3HashString`. This SDK provides:

- Pluggable `RecordSink` — bring your own SQLite / Postgres / S3 / file-tail
- Pluggable `Hasher` — SHA-256 default, SM3 / Blake3 / Keccak via interface
- Zero external dependencies (stdlib only)
- Identical hash-chain layout to KVM main → records produced by either side verify against each other

## Quick start

```go
import "github.com/qiurui144/kvm-audit-sdk"

sink := myStorage{} // implements audit.RecordSink
logger, _ := audit.NewLogger(sink, audit.SHA256)

rec, err := logger.LogEvent(audit.Event{
    EventType: "video.start",
    Severity:  "info",
    Username:  "alice",
    Resource:  "/dev/video40",
    Action:    "write",
    Result:    "success",
})

// Later, audit verification — fetches records from sink, walks chain:
records := myStorage.AllRecords()
if idx, err := audit.VerifyChain(records, audit.SHA256); err != nil {
    log.Fatalf("chain broken at record %d: %v", idx, err)
}
```

## Hash backends

| Backend | Status | Use case |
|---|---|---|
| `audit.SHA256` | default, stdlib | Most deployments |
| `audit.SM3` | v0.2 — adds `crypto.SM3` dep | 国密合规 / 等保三级 |
| Custom | implement `Hasher` interface | Blake3 / Keccak / HMAC variants |

## Hash chain semantics

```
hash[i] = H( hash[i-1] || timestamp[i] || event_type[i] || result[i] )
hash[0] = H( "genesis" || ... )
```

Tampering with any earlier record makes that record's recomputed hash diverge from its stored Hash — `VerifyChain` returns the divergent index.

The default chain hash does **not** cover Username / ClientIP / Detail — these are PII-bearing fields persisted for audit but excluded so privacy redaction (per [kvm-privacy](https://github.com/qiurui144/kvm-privacy)) can rewrite them without breaking the chain.

## Status

- v0.1.0 — chain core + SHA-256 + RecordSink interface + Verify (this release)
- v0.2.0 — SM3 backend + JSON event-bundle export
- v0.3.0 — Merkle anchor for batch verification (`AnchorAt(t time.Time)`)

## License

Apache-2.0
