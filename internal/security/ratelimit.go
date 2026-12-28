package security

import (
	"sync"
	"time"
)

// OTPRateLimiter controls abuse of passwordless OTP endpoints by IP and Email.
type OTPRateLimiter interface {
	AllowOTPRequest(ip, email string) (allowed bool, retryAfter time.Duration)
}

type windowEntry struct {
	timestamps []time.Time
}

// MemoryOTPRateLimiter is an in-process sliding window limiter suitable for MVP / single-instance Cloud Run.
// Swap with a Redis implementation when scaling to multi-instance production.
type MemoryOTPRateLimiter struct {
	mu           sync.Mutex
	ipWindow     time.Duration
	ipMax        int
	emailCool    time.Duration
	emailWindow  time.Duration
	emailMax     int
	ipHits       map[string]*windowEntry
	emailHits    map[string]*windowEntry
	lastCleanup  time.Time
	nowFn        func() time.Time
}

func NewMemoryOTPRateLimiter() *MemoryOTPRateLimiter {
	return &MemoryOTPRateLimiter{
		ipWindow:    time.Hour,
		ipMax:       20,
		emailCool:   60 * time.Second,
		emailWindow: time.Hour,
		emailMax:    5,
		ipHits:      make(map[string]*windowEntry),
		emailHits:   make(map[string]*windowEntry),
		lastCleanup: time.Now(),
		nowFn:       time.Now,
	}
}

func (l *MemoryOTPRateLimiter) AllowOTPRequest(ip, email string) (bool, time.Duration) {
	l.mu.Lock()
	defer l.mu.Unlock()

	now := l.nowFn()
	if now.Sub(l.lastCleanup) > 10*time.Minute {
		l.cleanup(now)
		l.lastCleanup = now
	}

	if ip != "" {
		entry := l.prune(l.ipHits, ip, now.Add(-l.ipWindow))
		if len(entry.timestamps) >= l.ipMax {
			retry := entry.timestamps[0].Add(l.ipWindow).Sub(now)
			if retry < time.Second {
				retry = time.Second
			}
			return false, retry
		}
	}

	if email != "" {
		entry := l.prune(l.emailHits, email, now.Add(-l.emailWindow))
		if len(entry.timestamps) > 0 {
			last := entry.timestamps[len(entry.timestamps)-1]
			if since := now.Sub(last); since < l.emailCool {
				return false, l.emailCool - since
			}
		}
		if len(entry.timestamps) >= l.emailMax {
			retry := entry.timestamps[0].Add(l.emailWindow).Sub(now)
			if retry < time.Second {
				retry = time.Second
			}
			return false, retry
		}
	}

	if ip != "" {
		entry := l.getOrCreate(l.ipHits, ip)
		entry.timestamps = append(entry.timestamps, now)
	}
	if email != "" {
		entry := l.getOrCreate(l.emailHits, email)
		entry.timestamps = append(entry.timestamps, now)
	}

	return true, 0
}

func (l *MemoryOTPRateLimiter) getOrCreate(m map[string]*windowEntry, key string) *windowEntry {
	e, ok := m[key]
	if !ok {
		e = &windowEntry{}
		m[key] = e
	}
	return e
}

func (l *MemoryOTPRateLimiter) prune(m map[string]*windowEntry, key string, cutoff time.Time) *windowEntry {
	e, ok := m[key]
	if !ok {
		return &windowEntry{}
	}
	kept := e.timestamps[:0]
	for _, ts := range e.timestamps {
		if ts.After(cutoff) {
			kept = append(kept, ts)
		}
	}
	e.timestamps = kept
	return e
}

func (l *MemoryOTPRateLimiter) cleanup(now time.Time) {
	ipCutoff := now.Add(-l.ipWindow)
	for k := range l.ipHits {
		if len(l.prune(l.ipHits, k, ipCutoff).timestamps) == 0 {
			delete(l.ipHits, k)
		}
	}
	emailCutoff := now.Add(-l.emailWindow)
	for k := range l.emailHits {
		if len(l.prune(l.emailHits, k, emailCutoff).timestamps) == 0 {
			delete(l.emailHits, k)
		}
	}
}
