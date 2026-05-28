package audit

import (
	"errors"
	"testing"
)

// memSink is a Persist-to-memory implementation for unit tests.
type memSink struct {
	records []Record
	last    string
}

func (m *memSink) Persist(r Record) error {
	m.records = append(m.records, r)
	m.last = r.Hash
	return nil
}

func (m *memSink) LastHash() (string, error) { return m.last, nil }

func TestChainIntegrity(t *testing.T) {
	sink := &memSink{}
	l, err := NewLogger(sink, nil)
	if err != nil {
		t.Fatal(err)
	}

	for _, action := range []string{"login", "video_start", "hid_write", "logout"} {
		if _, err := l.LogEvent(Event{EventType: action, Result: "success"}); err != nil {
			t.Fatalf("LogEvent %q: %v", action, err)
		}
	}

	if got, want := len(sink.records), 4; got != want {
		t.Fatalf("records = %d, want %d", got, want)
	}
	if idx, err := VerifyChain(sink.records, nil); err != nil {
		t.Fatalf("VerifyChain failed at idx=%d: %v", idx, err)
	}
}

func TestTamperDetected(t *testing.T) {
	sink := &memSink{}
	l, _ := NewLogger(sink, nil)
	for i := 0; i < 5; i++ {
		_, _ = l.LogEvent(Event{EventType: "op", Result: "success"})
	}
	// Tamper with record 2's Result — chain should detect at idx 2.
	sink.records[2].Event.Result = "tampered"
	idx, err := VerifyChain(sink.records, nil)
	if err == nil {
		t.Fatal("expected verification failure on tampered chain")
	}
	if idx != 2 {
		t.Fatalf("tamper detected at idx %d, expected 2", idx)
	}
}

type errSink struct{}

func (errSink) Persist(Record) error          { return errors.New("disk full") }
func (errSink) LastHash() (string, error)     { return "", nil }

func TestSinkErrorAborts(t *testing.T) {
	l, _ := NewLogger(errSink{}, nil)
	_, err := l.LogEvent(Event{EventType: "x"})
	if err == nil {
		t.Fatal("expected error when sink fails")
	}
}

func TestResumeFromLastHash(t *testing.T) {
	sink := &memSink{}
	l1, _ := NewLogger(sink, nil)
	for i := 0; i < 3; i++ {
		_, _ = l1.LogEvent(Event{EventType: "op", Result: "success"})
	}
	tail := sink.last

	// Simulate process restart with same sink.
	l2, err := NewLogger(sink, nil)
	if err != nil {
		t.Fatal(err)
	}
	if l2.LastHash() != tail {
		t.Fatalf("LastHash after resume = %q, want %q", l2.LastHash(), tail)
	}
	_, _ = l2.LogEvent(Event{EventType: "after-restart", Result: "success"})
	if idx, err := VerifyChain(sink.records, nil); err != nil {
		t.Fatalf("chain broke after resume at idx %d: %v", idx, err)
	}
}
