package testutils

import (
	"fmt"
	"sync"
)

// HandlerRecorder records mismatches found in an HTTP handler goroutine so the
// test goroutine can assert on them. Test assertions must not run in the
// handler: FailNow there calls runtime.Goexit on the server goroutine.
type HandlerRecorder struct {
	mu       sync.Mutex
	failures []string
}

// Recordf records a handler mismatch.
func (r *HandlerRecorder) Recordf(format string, args ...any) {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.failures = append(r.failures, fmt.Sprintf(format, args...))
}

// Failures returns a copy of the recorded mismatches.
func (r *HandlerRecorder) Failures() []string {
	r.mu.Lock()
	defer r.mu.Unlock()
	return append([]string(nil), r.failures...)
}
