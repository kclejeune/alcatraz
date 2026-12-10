package proxy

import (
	"net"
	"sync"
	"time"

	"golang.org/x/time/rate"

	"github.com/kclejeune/alcatraz/api/v1alpha1"
)

const (
	maxTrackedRateLimitIPs = 4096
	rateLimitIdleTTL       = 5 * time.Minute
)

type ipLimiterEntry struct {
	limiter  *rate.Limiter
	lastSeen time.Time
}

// ipRateLimiter enforces bounded per-source-IP token-bucket rate limiting.
type ipRateLimiter struct {
	rps   rate.Limit
	burst int

	mu      sync.Mutex
	entries map[string]*ipLimiterEntry
}

func newIPRateLimiter(cfg *v1alpha1.RateLimitSpec) *ipRateLimiter {
	if cfg == nil || cfg.RequestsPerSecond <= 0 || cfg.Burst < 1 {
		return nil
	}
	return &ipRateLimiter{
		rps:     rate.Limit(cfg.RequestsPerSecond),
		burst:   cfg.Burst,
		entries: make(map[string]*ipLimiterEntry),
	}
}

func (l *ipRateLimiter) Allow(remoteAddr string) bool {
	if l == nil {
		return true
	}
	ip := remoteAddr
	if host, _, err := net.SplitHostPort(remoteAddr); err == nil {
		ip = host
	}
	now := time.Now()

	l.mu.Lock()
	entry, ok := l.entries[ip]
	if !ok {
		if len(l.entries) >= maxTrackedRateLimitIPs {
			l.evictLocked(now)
		}
		entry = &ipLimiterEntry{
			limiter:  rate.NewLimiter(l.rps, l.burst),
			lastSeen: now,
		}
		l.entries[ip] = entry
	} else {
		entry.lastSeen = now
	}
	lim := entry.limiter
	l.mu.Unlock()
	return lim.Allow()
}

func (l *ipRateLimiter) evictLocked(now time.Time) {
	cutoff := now.Add(-rateLimitIdleTTL)
	for k, e := range l.entries {
		if e.lastSeen.Before(cutoff) {
			delete(l.entries, k)
		}
	}
	// If still at capacity, drop the oldest entry to keep memory strictly bounded.
	if len(l.entries) >= maxTrackedRateLimitIPs {
		var oldestKey string
		var oldestTime time.Time
		for k, e := range l.entries {
			if oldestKey == "" || e.lastSeen.Before(oldestTime) {
				oldestKey = k
				oldestTime = e.lastSeen
			}
		}
		if oldestKey != "" {
			delete(l.entries, oldestKey)
		}
	}
}
