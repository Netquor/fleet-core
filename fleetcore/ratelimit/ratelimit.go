// Package ratelimit slows down guessing at the endpoints that need no login. It counts failures, not requests: a fleet of devices behind one office address enrolls as fast as it likes,
// while one address that keeps getting the enrollment code wrong is turned away for a while.
package ratelimit

import (
	"net"
	"net/http"
	"strings"
	"sync"
	"time"
)

// Failures counts failed attempts per key (a client address) in a fixed window. A key with Max failures in the window is blocked until the window ends. The zero value is not usable; use New.
type Failures struct {
	max     int
	window  time.Duration
	maxKeys int
	// Now is the clock (tests set it).
	Now func() time.Time

	mu sync.Mutex
	m  map[string]*entry
}

type entry struct {
	count int
	until time.Time // the window's end
}

// New returns a limiter that blocks a key after max failures within window. It tracks at most 10000 keys at once; past that, keys it does not already track are not limited (the table must
// not grow without bound under an address-spraying attack).
func New(max int, window time.Duration) *Failures {
	return &Failures{max: max, window: window, maxKeys: 10000, m: map[string]*entry{}}
}

func (f *Failures) now() time.Time {
	if f.Now != nil {
		return f.Now()
	}
	return time.Now()
}

// Blocked reports whether key is over the limit, and how long until it may try again.
func (f *Failures) Blocked(key string) (time.Duration, bool) {
	if f == nil {
		return 0, false
	}
	f.mu.Lock()
	defer f.mu.Unlock()
	e := f.m[key]
	if e == nil {
		return 0, false
	}
	now := f.now()
	if !now.Before(e.until) {
		delete(f.m, key)
		return 0, false
	}
	if e.count >= f.max {
		return e.until.Sub(now), true
	}
	return 0, false
}

// Fail records a failed attempt by key.
func (f *Failures) Fail(key string) {
	if f == nil {
		return
	}
	f.mu.Lock()
	defer f.mu.Unlock()
	now := f.now()
	e := f.m[key]
	if e != nil && !now.Before(e.until) {
		delete(f.m, key)
		e = nil
	}
	if e == nil {
		if len(f.m) >= f.maxKeys {
			for k, v := range f.m { // make room by dropping windows that ended
				if !now.Before(v.until) {
					delete(f.m, k)
				}
			}
			if len(f.m) >= f.maxKeys {
				return
			}
		}
		e = &entry{until: now.Add(f.window)}
		f.m[key] = e
	}
	e.count++
}

// ClientKey is the address to count a request against. It is the connection's peer address, or, when the server sits behind a reverse proxy that the operator trusts
// (trustForwarded), the last address in X-Forwarded-For, which is the one that proxy appended itself (earlier entries are whatever the client claimed).
func ClientKey(r *http.Request, trustForwarded bool) string {
	if trustForwarded {
		if xff := r.Header.Get("X-Forwarded-For"); xff != "" {
			parts := strings.Split(xff, ",")
			if ip := strings.TrimSpace(parts[len(parts)-1]); ip != "" {
				return ip
			}
		}
	}
	host, _, err := net.SplitHostPort(r.RemoteAddr)
	if err != nil {
		return r.RemoteAddr
	}
	return host
}
