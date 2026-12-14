package security

import (
	"sync"
	"time"
)

type rateEntry struct {
	timestamps []time.Time
}

// SlidingWindowLimiter enforces a simple in-memory sliding-window rate limit.
type SlidingWindowLimiter struct {
	mu      sync.Mutex
	limit   int
	window  time.Duration
	entries map[string]*rateEntry
}

func NewSlidingWindowLimiter(limit int, window time.Duration) *SlidingWindowLimiter {
	return &SlidingWindowLimiter{
		limit:   limit,
		window:  window,
		entries: make(map[string]*rateEntry),
	}
}

// Allow checks whether key is currently under the limit without consuming a slot.
func (l *SlidingWindowLimiter) Allow(key string) bool {
	l.mu.Lock()
	defer l.mu.Unlock()

	now := time.Now()
	cutoff := now.Add(-l.window)
	e, ok := l.entries[key]
	if !ok {
		return true
	}
	e.timestamps = pruneOld(e.timestamps, cutoff)
	if len(e.timestamps) == 0 {
		delete(l.entries, key)
		return true
	}
	return len(e.timestamps) < l.limit
}

// RecordFailure records a failed attempt against key.
func (l *SlidingWindowLimiter) RecordFailure(key string) {
	l.mu.Lock()
	defer l.mu.Unlock()

	now := time.Now()
	cutoff := now.Add(-l.window)
	e, ok := l.entries[key]
	if !ok {
		e = &rateEntry{}
		l.entries[key] = e
	}
	e.timestamps = append(pruneOld(e.timestamps, cutoff), now)
}

// Reset clears recorded attempts for key (e.g., on successful login).
func (l *SlidingWindowLimiter) Reset(key string) {
	l.mu.Lock()
	defer l.mu.Unlock()
	delete(l.entries, key)
}

// Cleanup removes expired entries to keep memory bounded.
func (l *SlidingWindowLimiter) Cleanup() {
	l.mu.Lock()
	defer l.mu.Unlock()

	cutoff := time.Now().Add(-l.window)
	for k, e := range l.entries {
		e.timestamps = pruneOld(e.timestamps, cutoff)
		if len(e.timestamps) == 0 {
			delete(l.entries, k)
		}
	}
}

func pruneOld(ts []time.Time, cutoff time.Time) []time.Time {
	idx := 0
	for idx < len(ts) && ts[idx].Before(cutoff) {
		idx++
	}
	if idx == 0 {
		return ts
	}
	return append([]time.Time(nil), ts[idx:]...)
}
