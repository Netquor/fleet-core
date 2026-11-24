package ratelimit

import (
	"net/http/httptest"
	"testing"
	"time"
)

func TestBlocksAfterMaxFailuresAndRecovers(t *testing.T) {
	now := time.Unix(1000, 0)
	f := New(3, time.Minute)
	f.Now = func() time.Time { return now }
	for i := 0; i < 2; i++ {
		f.Fail("a")
		if _, blocked := f.Blocked("a"); blocked {
			t.Fatalf("blocked after %d failures", i+1)
		}
	}
	f.Fail("a")
	wait, blocked := f.Blocked("a")
	if !blocked || wait != time.Minute {
		t.Fatalf("want blocked for a minute, got %v %v", blocked, wait)
	}
	if _, blocked := f.Blocked("b"); blocked {
		t.Fatal("another key is blocked")
	}
	now = now.Add(61 * time.Second)
	if _, blocked := f.Blocked("a"); blocked {
		t.Fatal("still blocked after the window")
	}
}

func TestTableIsBounded(t *testing.T) {
	f := New(1, time.Hour)
	f.maxKeys = 5
	for i := 0; i < 50; i++ {
		f.Fail(string(rune('a' + i)))
	}
	if len(f.m) > 5 {
		t.Fatalf("table grew to %d", len(f.m))
	}
}

func TestNilLimiterNeverBlocks(t *testing.T) {
	var f *Failures
	f.Fail("x")
	if _, blocked := f.Blocked("x"); blocked {
		t.Fatal("nil limiter blocked")
	}
}

func TestClientKey(t *testing.T) {
	r := httptest.NewRequest("GET", "/", nil)
	r.RemoteAddr = "10.0.0.9:5555"
	r.Header.Set("X-Forwarded-For", "6.6.6.6, 203.0.113.7")
	if got := ClientKey(r, false); got != "10.0.0.9" {
		t.Errorf("untrusted: %s", got)
	}
	if got := ClientKey(r, true); got != "203.0.113.7" {
		t.Errorf("trusted: %s", got)
	}
}
