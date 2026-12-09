package audit

import (
	"encoding/json"
	"io"
	"os"
	"sync"
	"time"
)

// Event is a single per-connection or per-request audit record written as one JSON line.
// Secrets and header values are never included in Event.
type Event struct {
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

// Logger emits newline-delimited JSON audit events to an io.Writer (default os.Stdout).
type Logger struct {
	mu  sync.Mutex
	enc *json.Encoder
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
	l.mu.Lock()
	defer l.mu.Unlock()
	_ = l.enc.Encode(ev)
}
