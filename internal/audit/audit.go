package audit

import (
	"encoding/json"
	"io"
	"os"
	"sync"
	"sync/atomic"
	"time"
)

// Event is a single per-connection or per-request audit record written as one JSON line.
// Secrets and header values are never included in Event.
type Event struct {
	Action      string    `json:"action,omitempty"`
	Generation  uint64    `json:"generation,omitempty"`
	Timestamp   time.Time `json:"timestamp"`
	Cell        string    `json:"cell"`
	Route       string    `json:"route"`
	Source      string    `json:"source"`
	Proxy       string    `json:"proxy,omitempty"`
	Upstream    string    `json:"upstream"`
	BytesIn     int64     `json:"bytesIn"`
	BytesOut    int64     `json:"bytesOut"`
	DurationMs  int64     `json:"durationMs"`
	CloseReason string    `json:"closeReason"`
	Identity    string    `json:"identity,omitempty"`
	Method      string    `json:"method,omitempty"`
	Path        string    `json:"path,omitempty"`
	Status      int       `json:"status,omitempty"`
	TraceID     string    `json:"traceId,omitempty"`
	SpanID      string    `json:"spanId,omitempty"`
}

const recentEventCapacity = 100

// Logger emits newline-delimited JSON audit events to an io.Writer (default os.Stdout)
// and keeps a bounded ring buffer of recent secret-free events for the optional Admin UI.
type Logger struct {
	mu       sync.Mutex
	output   sync.Mutex
	failures atomic.Uint64
	enc      *json.Encoder
	recent   []Event
}

// NewLogger constructs an audit Logger writing to w (defaults to os.Stdout).
func NewLogger(w io.Writer) *Logger {
	if w == nil {
		w = os.Stdout
	}
	return &Logger{enc: json.NewEncoder(w)}
}

// Log writes a single audit event as a JSON line.
func (l *Logger) Log(ev Event) {
	if l == nil {
		return
	}
	if ev.Timestamp.IsZero() {
		ev.Timestamp = time.Now().UTC()
	}
	l.output.Lock()
	if err := l.enc.Encode(ev); err != nil {
		l.failures.Add(1)
	}
	l.output.Unlock()
	l.mu.Lock()
	defer l.mu.Unlock()
	if len(l.recent) >= recentEventCapacity {
		copy(l.recent, l.recent[1:])
		l.recent[len(l.recent)-1] = ev
	} else {
		l.recent = append(l.recent, ev)
	}
}

// Failures counts output failures, including records retained only in recent history.
func (l *Logger) Failures() uint64 {
	if l == nil {
		return 0
	}
	return l.failures.Load()
}

// Recent returns a copy of the most recent audit events (up to 100).
func (l *Logger) Recent() []Event {
	if l == nil {
		return nil
	}
	l.mu.Lock()
	defer l.mu.Unlock()
	out := make([]Event, len(l.recent))
	copy(out, l.recent)
	return out
}
