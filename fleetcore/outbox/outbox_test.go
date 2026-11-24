package outbox

import (
	"context"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/netquor/fleetcore/service/webhook"
	"go.mongodb.org/mongo-driver/v2/mongo"
	"go.mongodb.org/mongo-driver/v2/mongo/options"
)

func TestBackoff(t *testing.T) {
	max := 2 * time.Minute
	want := []time.Duration{time.Second, 2 * time.Second, 4 * time.Second, 8 * time.Second}
	for i, w := range want {
		if got := Backoff(i+1, max); got != w {
			t.Errorf("attempt %d: %v, want %v", i+1, got, w)
		}
	}
	if got := Backoff(50, max); got != max {
		t.Errorf("a long outage waits %v, want %v", got, max)
	}
}

// Events are delivered oldest first, one at a time; a failure holds the later ones behind it and is retried after its wait; nothing is lost and a second process cannot deliver at once.
func TestOrderedRetryingDelivery(t *testing.T) {
	uri := os.Getenv("MONGO_TEST_URI")
	if uri == "" {
		t.Skip("MONGO_TEST_URI not set")
	}
	ctx := context.Background()
	mc, err := mongo.Connect(options.Client().ApplyURI(uri))
	if err != nil {
		t.Fatal(err)
	}
	defer mc.Disconnect(ctx)
	db := mc.Database("fleetcore_outbox_test")
	db.Drop(ctx)
	defer db.Drop(ctx)

	for _, tenant := range []string{"", "acme"} {
		db.Drop(ctx)
		now := time.Now()
		s, err := New(ctx, db, tenant, nil)
		if err != nil {
			t.Fatal(err)
		}
		s.Now = func() time.Time { return now }
		for _, e := range []string{`{"n":1}`, `{"n":2}`, `{"n":3}`} {
			if err := s.Enqueue(ctx, []byte(e)); err != nil {
				t.Fatal(err)
			}
		}
		var mu sync.Mutex
		var got []string
		failures := 2
		sig := ""
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			b, _ := io.ReadAll(r.Body)
			mu.Lock()
			defer mu.Unlock()
			if failures > 0 {
				failures--
				w.WriteHeader(500)
				return
			}
			sig = r.Header.Get("X-Hmac-Signature")
			got = append(got, string(b))
		}))
		defer srv.Close()
		d := &Dispatcher{Store: s, URL: srv.URL, Doer: webhook.NewHMACDoer(http.DefaultClient, []byte("k")), MaxBackoff: time.Minute}

		if n := d.Drain(ctx); n != 0 {
			t.Fatalf("delivered %d through a failing receiver", n)
		}
		st, _ := s.Status(ctx)
		if st.Pending != 3 || st.HeadAttempts != 1 || st.LastError == "" {
			t.Errorf("status after a failure: %+v", st)
		}
		if n := d.Drain(ctx); n != 0 { // still inside the wait
			t.Fatalf("retried before the wait was over: %d", n)
		}
		now = now.Add(2 * time.Second)
		if n := d.Drain(ctx); n != 0 { // the second failure
			t.Fatalf("second failure: %d", n)
		}
		now = now.Add(5 * time.Second)
		if n := d.Drain(ctx); n != 3 {
			t.Fatalf("delivered %d after the receiver recovered, want 3", n)
		}
		if strings.Join(got, "") != `{"n":1}{"n":2}{"n":3}` {
			t.Errorf("order: %v", got)
		}
		if sig == "" {
			t.Error("not signed")
		}
		st, _ = s.Status(ctx)
		if st.Pending != 0 || st.LastDeliveredAt == nil || st.LastError != "" {
			t.Errorf("status after delivery: %+v", st)
		}

		// another process holds the lease: it delivers nothing
		other := &Dispatcher{Store: s, URL: srv.URL}
		s.Enqueue(ctx, []byte(`{"n":4}`))
		if n := d.Drain(ctx); n != 1 { // takes the lease and delivers
			t.Errorf("event 4: %d delivered", n)
		}
		s.Enqueue(ctx, []byte(`{"n":5}`))
		if n := other.Drain(ctx); n != 0 {
			t.Errorf("a second process delivered %d while the first held the lease", n)
		}
	}
}

// An event the receiver keeps refusing with a client error is set aside after MaxRefusals, so the events behind it flow; a server error never sets one aside; the dead letters can be listed
// and requeued, and the status counts them.
func TestRefusedEventIsSetAside(t *testing.T) {
	uri := os.Getenv("MONGO_TEST_URI")
	if uri == "" {
		t.Skip("MONGO_TEST_URI not set")
	}
	ctx := context.Background()
	mc, err := mongo.Connect(options.Client().ApplyURI(uri))
	if err != nil {
		t.Fatal(err)
	}
	defer mc.Disconnect(ctx)
	db := mc.Database("fleetcore_outbox_dead_test")
	db.Drop(ctx)
	defer db.Drop(ctx)
	for _, tenant := range []string{"", "acme"} {
		db.Drop(ctx)
		now := time.Now()
		s, err := New(ctx, db, tenant, nil)
		if err != nil {
			t.Fatal(err)
		}
		s.Now = func() time.Time { return now }
		for _, e := range []string{`{"n":1}`, `{"n":2}`, `{"n":3}`} {
			if err := s.Enqueue(ctx, []byte(e)); err != nil {
				t.Fatal(err)
			}
		}
		var mu sync.Mutex
		var got []string
		mode := "poison" // the receiver rejects event 1 with a 400
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			b, _ := io.ReadAll(r.Body)
			mu.Lock()
			defer mu.Unlock()
			switch {
			case mode == "down":
				w.WriteHeader(503)
			case mode == "poison" && string(b) == `{"n":1}`:
				w.WriteHeader(400)
			default:
				got = append(got, string(b))
			}
		}))
		d := &Dispatcher{Store: s, URL: srv.URL, MaxRefusals: 3, MaxBackoff: time.Second}
		step := func() int { now = now.Add(5 * time.Second); return d.Drain(ctx) }

		step()
		step() // two refusals: still at the head
		if st, _ := s.Status(ctx); st.Pending != 3 || st.Dead != 0 {
			t.Fatalf("after two refusals: %+v", st)
		}
		if n := step(); n != 2 { // the third sets it aside and delivers the other two in the same pass
			t.Fatalf("delivered %d after the poison event was set aside, want 2", n)
		}
		if strings.Join(got, "") != `{"n":2}{"n":3}` {
			t.Errorf("delivered: %v", got)
		}
		st, _ := s.Status(ctx)
		if st.Pending != 0 || st.Dead != 1 || st.OldestDeadAt == nil {
			t.Errorf("status: %+v", st)
		}
		dead, err := s.Dead(ctx, 0)
		if err != nil || len(dead) != 1 || dead[0].Seq != 1 || dead[0].Attempts != 3 || !strings.Contains(dead[0].Error, "400") {
			t.Errorf("dead letters: %+v %v", dead, err)
		}

		// the receiver is fixed: the dead letter goes back and is delivered
		mode = "ok"
		if n, err := s.RequeueDead(ctx); err != nil || n != 1 {
			t.Fatalf("requeue: %d %v", n, err)
		}
		if n := step(); n != 1 || got[len(got)-1] != `{"n":1}` {
			t.Errorf("the requeued event: %d %v", n, got)
		}
		if st, _ := s.Status(ctx); st.Dead != 0 || st.Pending != 0 {
			t.Errorf("status after requeue: %+v", st)
		}

		// a receiver that is down never costs an event, however long it lasts
		mode = "down"
		s.Enqueue(ctx, []byte(`{"n":9}`))
		for i := 0; i < 8; i++ {
			step()
		}
		if st, _ := s.Status(ctx); st.Pending != 1 || st.Dead != 0 || st.HeadAttempts != 8 {
			t.Errorf("after a long outage: %+v", st)
		}
		srv.Close()
	}
}

func TestDescribeHidesTheReceiverPathAndQuery(t *testing.T) {
	_, err := http.Post("http://127.0.0.1:1/hook?token=SECRET", "text/plain", strings.NewReader("x"))
	if err == nil {
		t.Skip("something answered on port 1")
	}
	if got := Describe(err); strings.Contains(got, "SECRET") || strings.Contains(got, "/hook") {
		t.Errorf("Describe leaks the receiver's path or query: %s", got)
	}
}
