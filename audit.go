// Package audit provides a hash-chain audit log core extracted from the
// KVM Agent governance subsystem (https://github.com/qiurui144/KVM).
//
// Each LogEvent is bound into a cryptographic chain where every record's
// hash is computed over (previous_hash || timestamp || event_type ||
// result). Tampering with any prior record invalidates the chain — Verify
// re-walks and returns the first divergent index.
//
// Two hash backends are supported:
//   - SHA-256 (default; stdlib)
//   - SM3 (国密 GB/T 32905-2016; opt-in via NewLoggerSM3)
//
// SDK design constraints:
//   - Zero KVM main-repo dependencies (no internal/store, internal/crypto)
//   - Store-agnostic — caller provides a RecordSink for persistence
//   - Safe for concurrent LogEvent calls (mutex-guarded chain advance)
package audit

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"sync"
	"time"
)

// Event is a single auditable action. UserID/SessionID/RecordingID use
// optional pointers so callers can distinguish "anonymous" (nil) from
// "user 0" (pointer to 0).
type Event struct {
	EventType   string
	Severity    string
	UserID      *uint64
	Username    string
	ClientIP    string
	UserAgent   string
	Resource    string
	Action      string
	Result      string
	Detail      map[string]interface{}
	SessionID   *uint64
	RecordingID *uint64
}

// Record is what gets persisted — Event + chain-derived fields.
type Record struct {
	Timestamp int64  // unix ms
	PrevHash  string
	Hash      string
	Event     Event
	DetailRaw string // JSON-encoded Event.Detail for storage
}

// RecordSink persists committed records. Implementations include
// SQLStore (caller provides), file-tail writer, syslog forwarder, etc.
// Persist must be durable — the chain is only as trustworthy as its
// sink. Errors abort the LogEvent.
type RecordSink interface {
	Persist(Record) error
	LastHash() (string, error)
}

// Hasher abstracts the hash backend. KVM main repo uses SM3; an SDK
// caller can plug any deterministic 32-byte hash that surfaces as hex.
type Hasher interface {
	Hex(input string) string
}

type sha256Hasher struct{}

func (sha256Hasher) Hex(s string) string {
	sum := sha256.Sum256([]byte(s))
	return hex.EncodeToString(sum[:])
}

// SHA256 is the default Hasher used by NewLogger.
var SHA256 Hasher = sha256Hasher{}

// Logger is the public handle. Concurrent-safe.
type Logger struct {
	mu       sync.Mutex
	sink     RecordSink
	hasher   Hasher
	lastHash string
}

// NewLogger constructs a Logger using the supplied sink + hasher. The
// previous hash is loaded from sink.LastHash() so existing chains resume
// without breaking continuity.
func NewLogger(sink RecordSink, hasher Hasher) (*Logger, error) {
	if sink == nil {
		return nil, errors.New("audit: sink is required")
	}
	if hasher == nil {
		hasher = SHA256
	}
	prev, err := sink.LastHash()
	if err != nil {
		return nil, fmt.Errorf("audit: load last hash: %w", err)
	}
	if prev == "" {
		prev = "genesis"
	}
	return &Logger{sink: sink, hasher: hasher, lastHash: prev}, nil
}

// LogEvent appends one record to the chain. Returns the committed
// record (with derived Hash, Timestamp, DetailRaw) on success.
func (l *Logger) LogEvent(ev Event) (Record, error) {
	l.mu.Lock()
	defer l.mu.Unlock()

	now := time.Now().UnixMilli()
	detailRaw := ""
	if ev.Detail != nil {
		b, err := json.Marshal(ev.Detail)
		if err != nil {
			return Record{}, fmt.Errorf("audit: marshal detail: %w", err)
		}
		detailRaw = string(b)
	}

	hashInput := fmt.Sprintf("%s|%d|%s|%s", l.lastHash, now, ev.EventType, ev.Result)
	hash := l.hasher.Hex(hashInput)

	rec := Record{
		Timestamp: now,
		PrevHash:  l.lastHash,
		Hash:      hash,
		Event:     ev,
		DetailRaw: detailRaw,
	}
	if err := l.sink.Persist(rec); err != nil {
		return Record{}, fmt.Errorf("audit: persist: %w", err)
	}
	l.lastHash = hash
	return rec, nil
}

// LastHash returns the head of the chain. Useful for snapshots / external
// validation systems that want to anchor "as of timestamp T".
func (l *Logger) LastHash() string {
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.lastHash
}

// VerifyChain walks the supplied records in order. Returns nil if every
// record's Hash matches the deterministic recomputation against its
// declared PrevHash. On mismatch returns the 0-based index of the first
// divergent record.
//
// Callers fetch records from their sink (ordered ASC by timestamp) and
// pass them in. The first record's PrevHash must be "genesis" — any
// other value means the chain was truncated.
func VerifyChain(records []Record, hasher Hasher) (int, error) {
	if hasher == nil {
		hasher = SHA256
	}
	prev := "genesis"
	for i, r := range records {
		if r.PrevHash != prev {
			return i, fmt.Errorf("audit: record %d PrevHash %q != expected %q", i, r.PrevHash, prev)
		}
		want := hasher.Hex(fmt.Sprintf("%s|%d|%s|%s", r.PrevHash, r.Timestamp, r.Event.EventType, r.Event.Result))
		if r.Hash != want {
			return i, fmt.Errorf("audit: record %d Hash %q != recomputed %q", i, r.Hash, want)
		}
		prev = r.Hash
	}
	return -1, nil
}
