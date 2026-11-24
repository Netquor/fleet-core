// Package outbox is the durable queue behind the webhook: every event is stored before the request that caused it is answered, and a dispatcher posts them to the receiver in order,
// retrying with a growing delay until the receiver answers 200. An endpoint that is down for hours loses nothing; events older than Retention are dropped.
// Delivery is at least once: a receiver that answered after the dispatcher gave up on the answer sees the event twice, so it should skip event IDs it has handled.
// Events hold raw device plists (they can carry secrets), so they are sealed at rest with the tenant's key.
package outbox

import (
	"context"
	"errors"
	"fmt"
	"net/url"
	"os"
	"sync"
	"time"

	"github.com/netquor/fleetcore/fleetcore/seal"
	"github.com/netquor/fleetcore/service/webhook"
	"go.mongodb.org/mongo-driver/v2/bson"
	"go.mongodb.org/mongo-driver/v2/mongo"
	"go.mongodb.org/mongo-driver/v2/mongo/options"
)

const (
	cEvents = "webhook_outbox"
	cState  = "webhook_state"
	cDead   = "webhook_dead"
	// Retention is how long an undelivered event is kept.
	Retention = 7 * 24 * time.Hour
	// DeadRetention is how long an event the receiver refused for good is kept for inspection and requeueing.
	DeadRetention = 30 * 24 * time.Hour
	// DefaultMaxRefusals is how many times in a row a receiver may refuse the head event with a client error (4xx other than 408, 425 and 429) before that event is set aside.
	DefaultMaxRefusals = 20
	purpose            = "webhook.event"
)

// Store keeps the events in MongoDB, scoped to a tenant like the other collections.
type Store struct {
	db     *mongo.Database
	tid    string
	sealer seal.Interface
	// Now is the clock (tests set it).
	Now func() time.Time
}

// New returns the store and makes its indexes. tenant may be empty (the database belongs to one tenant). sealer may be nil (development).
func New(ctx context.Context, db *mongo.Database, tenant string, sealer seal.Interface) (*Store, error) {
	s := &Store{db: db, tid: tenant, sealer: sealer}
	lead := func(k bson.D) bson.D {
		if tenant == "" {
			return k
		}
		return append(bson.D{{Key: "t", Value: 1}}, k...)
	}
	if _, err := db.Collection(cEvents).Indexes().CreateMany(ctx, []mongo.IndexModel{
		{Keys: lead(bson.D{{Key: "seq", Value: 1}}), Options: options.Index().SetUnique(true)},
		{Keys: bson.D{{Key: "created_at", Value: 1}}, Options: options.Index().SetExpireAfterSeconds(int32(Retention / time.Second))},
	}); err != nil {
		return nil, err
	}
	if _, err := db.Collection(cDead).Indexes().CreateMany(ctx, []mongo.IndexModel{
		{Keys: lead(bson.D{{Key: "seq", Value: 1}}), Options: options.Index().SetUnique(true)},
		{Keys: bson.D{{Key: "dead_at", Value: 1}}, Options: options.Index().SetExpireAfterSeconds(int32(DeadRetention / time.Second))},
	}); err != nil {
		return nil, err
	}
	return s, nil
}

func (s *Store) now() time.Time {
	if s.Now != nil {
		return s.Now()
	}
	return time.Now().UTC()
}

func (s *Store) key(parts ...string) string {
	k := ""
	for i, p := range parts {
		if i > 0 {
			k += "\x1f"
		}
		k += p
	}
	if s.tid == "" {
		return k
	}
	return s.tid + "\x1f" + k
}

func (s *Store) scope(f bson.D) bson.D {
	if s.tid == "" {
		return f
	}
	return append(bson.D{{Key: "t", Value: s.tid}}, f...)
}

func (s *Store) stamp(d bson.D) bson.D {
	if s.tid == "" {
		return d
	}
	return append(bson.D{{Key: "t", Value: s.tid}}, d...)
}

// Enqueue stores an encoded event after the ones already stored. It implements webhook.Spool.
func (s *Store) Enqueue(ctx context.Context, body []byte) error {
	sealed, err := seal.Put(s.sealer, purpose, body)
	if err != nil {
		return err
	}
	return s.enqueueSealed(ctx, sealed)
}

func (s *Store) enqueueSealed(ctx context.Context, sealed string) error {
	var c struct {
		N int64 `bson:"n"`
	}
	upd := bson.D{{Key: "$inc", Value: bson.D{{Key: "n", Value: int64(1)}}}}
	if s.tid != "" {
		upd = append(upd, bson.E{Key: "$setOnInsert", Value: bson.D{{Key: "t", Value: s.tid}}})
	}
	if err := s.db.Collection(cState).FindOneAndUpdate(ctx, bson.D{{Key: "_id", Value: s.key("seq")}}, upd,
		options.FindOneAndUpdate().SetUpsert(true).SetReturnDocument(options.After)).Decode(&c); err != nil {
		return err
	}
	now := s.now()
	_, err := s.db.Collection(cEvents).InsertOne(ctx, s.stamp(bson.D{{Key: "_id", Value: s.key(fmt.Sprintf("%020d", c.N))}, {Key: "seq", Value: c.N}, {Key: "body", Value: sealed},
		{Key: "created_at", Value: now}, {Key: "attempts", Value: 0}, {Key: "next_at", Value: now}}))
	return err
}

var _ webhook.Spool = (*Store)(nil)

// Event is the oldest stored event.
type Event struct {
	Seq      int64
	Body     []byte
	Attempts int
	// Refusals is how many attempts in a row the receiver refused with a client error (see Dispatcher.MaxRefusals).
	Refusals int
	NextAt   time.Time
}

// Head returns the oldest event; nil when the queue is empty.
func (s *Store) Head(ctx context.Context) (*Event, error) {
	var d struct {
		Seq      int64     `bson:"seq"`
		Body     string    `bson:"body"`
		Attempts int       `bson:"attempts"`
		Refusals int       `bson:"refusals"`
		NextAt   time.Time `bson:"next_at"`
	}
	err := s.db.Collection(cEvents).FindOne(ctx, s.scope(bson.D{}), options.FindOne().SetSort(bson.D{{Key: "seq", Value: 1}})).Decode(&d)
	if errors.Is(err, mongo.ErrNoDocuments) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	body, err := seal.Get(s.sealer, purpose, d.Body)
	if err != nil {
		return nil, err
	}
	return &Event{Seq: d.Seq, Body: body, Attempts: d.Attempts, Refusals: d.Refusals, NextAt: d.NextAt}, nil
}

// Done removes a delivered event and records the delivery.
func (s *Store) Done(ctx context.Context, seq int64) error {
	if _, err := s.db.Collection(cEvents).DeleteOne(ctx, bson.D{{Key: "_id", Value: s.key(fmt.Sprintf("%020d", seq))}}); err != nil {
		return err
	}
	_, err := s.db.Collection(cState).UpdateOne(ctx, bson.D{{Key: "_id", Value: s.key("status")}},
		bson.D{{Key: "$set", Value: s.stamp(bson.D{{Key: "last_delivered_at", Value: s.now()}, {Key: "last_error", Value: ""}})}}, options.UpdateOne().SetUpsert(true))
	return err
}

// Failed records a failed attempt and when to try again.
func (s *Store) Failed(ctx context.Context, seq int64, next time.Time, cause error) error {
	inc := bson.D{{Key: "attempts", Value: 1}}
	set := bson.D{{Key: "next_at", Value: next}}
	var refused *webhook.StatusError
	if errors.As(cause, &refused) && refused.Permanent() {
		inc = append(inc, bson.E{Key: "refusals", Value: 1})
	} else {
		set = append(set, bson.E{Key: "refusals", Value: 0}) // the run of refusals is broken: the receiver is down or timing out, not rejecting this event
	}
	if _, err := s.db.Collection(cEvents).UpdateOne(ctx, bson.D{{Key: "_id", Value: s.key(fmt.Sprintf("%020d", seq))}},
		bson.D{{Key: "$inc", Value: inc}, {Key: "$set", Value: set}}); err != nil {
		return err
	}
	_, err := s.db.Collection(cState).UpdateOne(ctx, bson.D{{Key: "_id", Value: s.key("status")}},
		bson.D{{Key: "$set", Value: s.stamp(bson.D{{Key: "last_error", Value: Describe(cause)}, {Key: "last_error_at", Value: s.now()}})}}, options.UpdateOne().SetUpsert(true))
	return err
}

// Bury sets the event with this sequence number aside (the receiver refused it for good): it leaves the queue, so the events behind it flow again, and is kept in the dead letters.
func (s *Store) Bury(ctx context.Context, seq int64, attempts int, cause error) error {
	id := s.key(fmt.Sprintf("%020d", seq))
	var d struct {
		Body      string    `bson:"body"`
		CreatedAt time.Time `bson:"created_at"`
	}
	if err := s.db.Collection(cEvents).FindOne(ctx, bson.D{{Key: "_id", Value: id}}).Decode(&d); err != nil {
		if errors.Is(err, mongo.ErrNoDocuments) {
			return nil
		}
		return err
	}
	_, err := s.db.Collection(cDead).ReplaceOne(ctx, bson.D{{Key: "_id", Value: id}}, s.stamp(bson.D{{Key: "_id", Value: id}, {Key: "seq", Value: seq}, {Key: "body", Value: d.Body}, {Key: "created_at", Value: d.CreatedAt},
		{Key: "dead_at", Value: s.now()}, {Key: "attempts", Value: attempts}, {Key: "error", Value: Describe(cause)}}), options.Replace().SetUpsert(true))
	if err != nil {
		return err
	}
	_, err = s.db.Collection(cEvents).DeleteOne(ctx, bson.D{{Key: "_id", Value: id}})
	return err
}

// DeadEvent describes an event that was set aside. The body is not part of it (it holds device data).
type DeadEvent struct {
	Seq       int64     `json:"seq" bson:"seq"`
	CreatedAt time.Time `json:"created_at" bson:"created_at"`
	DeadAt    time.Time `json:"dead_at" bson:"dead_at"`
	Attempts  int       `json:"attempts" bson:"attempts"`
	Error     string    `json:"error" bson:"error"`
}

// Dead lists the events that were set aside, oldest first, at most limit (1 to 1000, default 100).
func (s *Store) Dead(ctx context.Context, limit int) ([]DeadEvent, error) {
	if limit <= 0 || limit > 1000 {
		limit = 100
	}
	cur, err := s.db.Collection(cDead).Find(ctx, s.scope(bson.D{}), options.Find().SetSort(bson.D{{Key: "seq", Value: 1}}).SetLimit(int64(limit)).SetProjection(bson.D{{Key: "body", Value: 0}}))
	if err != nil {
		return nil, err
	}
	out := []DeadEvent{}
	return out, cur.All(ctx, &out)
}

// RequeueDead puts the events that were set aside back in the queue, after those already there, and reports how many. Use it once the receiver can take them (or has been fixed).
func (s *Store) RequeueDead(ctx context.Context) (int, error) {
	n := 0
	for {
		var d struct {
			ID   string `bson:"_id"`
			Seq  int64  `bson:"seq"`
			Body string `bson:"body"`
		}
		err := s.db.Collection(cDead).FindOne(ctx, s.scope(bson.D{}), options.FindOne().SetSort(bson.D{{Key: "seq", Value: 1}})).Decode(&d)
		if errors.Is(err, mongo.ErrNoDocuments) {
			return n, nil
		}
		if err != nil {
			return n, err
		}
		// the stored body is already sealed: it goes back as it is
		if err := s.enqueueSealed(ctx, d.Body); err != nil {
			return n, err
		}
		if _, err := s.db.Collection(cDead).DeleteOne(ctx, bson.D{{Key: "_id", Value: d.ID}}); err != nil {
			return n, err
		}
		n++
	}
}

// Describe is an error as it may be stored, logged and shown in the status: without the receiver's address. A failed request's error carries the whole URL, and a webhook URL often holds
// a token in its path or query.
func Describe(err error) string {
	var ue *url.Error
	if errors.As(err, &ue) {
		return ue.Op + ": " + ue.Err.Error()
	}
	return err.Error()
}

// Status is what an operator needs to see whether events are flowing.
type Status struct {
	Pending         int64      `json:"pending"`
	OldestAt        *time.Time `json:"oldest_at,omitempty"`
	HeadAttempts    int        `json:"head_attempts"`
	LastDeliveredAt *time.Time `json:"last_delivered_at,omitempty"`
	LastError       string     `json:"last_error,omitempty"`
	LastErrorAt     *time.Time `json:"last_error_at,omitempty"`
	// Dead is how many events the receiver refused for good and the server set aside (see Dispatcher.MaxRefusals); GET /v1/webhook/dead lists them and POST /v1/webhook/dead/requeue
	// puts them back in the queue.
	Dead         int64      `json:"dead"`
	OldestDeadAt *time.Time `json:"oldest_dead_at,omitempty"`
}

// Status reports the queue.
func (s *Store) Status(ctx context.Context) (*Status, error) {
	out := &Status{}
	var err error
	if out.Pending, err = s.db.Collection(cEvents).CountDocuments(ctx, s.scope(bson.D{})); err != nil {
		return nil, err
	}
	var h struct {
		CreatedAt time.Time `bson:"created_at"`
		Attempts  int       `bson:"attempts"`
	}
	switch err := s.db.Collection(cEvents).FindOne(ctx, s.scope(bson.D{}), options.FindOne().SetSort(bson.D{{Key: "seq", Value: 1}})).Decode(&h); {
	case err == nil:
		out.OldestAt, out.HeadAttempts = &h.CreatedAt, h.Attempts
	case !errors.Is(err, mongo.ErrNoDocuments):
		return nil, err
	}
	if out.Dead, err = s.db.Collection(cDead).CountDocuments(ctx, s.scope(bson.D{})); err != nil {
		return nil, err
	}
	if out.Dead > 0 {
		var dd struct {
			DeadAt time.Time `bson:"dead_at"`
		}
		if err := s.db.Collection(cDead).FindOne(ctx, s.scope(bson.D{}), options.FindOne().SetSort(bson.D{{Key: "seq", Value: 1}})).Decode(&dd); err == nil {
			out.OldestDeadAt = &dd.DeadAt
		}
	}
	var st struct {
		LastDeliveredAt time.Time `bson:"last_delivered_at"`
		LastError       string    `bson:"last_error"`
		LastErrorAt     time.Time `bson:"last_error_at"`
	}
	switch err := s.db.Collection(cState).FindOne(ctx, bson.D{{Key: "_id", Value: s.key("status")}}).Decode(&st); {
	case err == nil:
		if !st.LastDeliveredAt.IsZero() {
			out.LastDeliveredAt = &st.LastDeliveredAt
		}
		out.LastError = st.LastError
		if !st.LastErrorAt.IsZero() && st.LastError != "" {
			out.LastErrorAt = &st.LastErrorAt
		}
	case !errors.Is(err, mongo.ErrNoDocuments):
		return nil, err
	}
	return out, nil
}

// lease lets one process of a tenant deliver at a time.
func (s *Store) lease(ctx context.Context, owner string, ttl time.Duration) bool {
	now := s.now()
	_, err := s.db.Collection(cState).UpdateOne(ctx,
		bson.D{{Key: "_id", Value: s.key("lease")}, {Key: "$or", Value: bson.A{bson.D{{Key: "until", Value: bson.D{{Key: "$lt", Value: now}}}}, bson.D{{Key: "owner", Value: owner}}}}},
		bson.D{{Key: "$set", Value: s.stamp(bson.D{{Key: "owner", Value: owner}, {Key: "until", Value: now.Add(ttl)}})}}, options.UpdateOne().SetUpsert(true))
	return err == nil // a held lease makes the upsert collide on _id
}

// Dispatcher posts the stored events to URL, oldest first, one at a time, so the receiver sees them in the order the devices sent them.
type Dispatcher struct {
	Store *Store
	URL   string
	// Doer posts the requests; give it the HMAC signing (webhook.NewHMACDoer). Default: a client with a 15 second timeout.
	Doer webhook.Doer
	// Interval is how often an empty queue is looked at (default 500 ms).
	Interval time.Duration
	// MaxBackoff is the longest wait after a failure (default 2 minutes); the wait starts at one second and doubles.
	MaxBackoff time.Duration
	// MaxRefusals is how many times in a row the head event may be refused with a client error (4xx other than 408, 425 and 429, which are about timing) before it is set aside in the dead
	// letters so the events behind it flow again (default DefaultMaxRefusals; -1 never sets one aside). An event that fails for any other reason (the receiver is down, a server error,
	// no answer) is retried until it is delivered or older than Retention: an outage must not lose events.
	MaxRefusals int
	// Logf, if set, is told about failures.
	Logf func(format string, args ...any)

	once  sync.Once
	owner string
}

func (d *Dispatcher) init() {
	d.once.Do(func() {
		if d.Doer == nil {
			d.Doer = &httpDoer{}
		}
		if d.Interval == 0 {
			d.Interval = 500 * time.Millisecond
		}
		if d.MaxBackoff == 0 {
			d.MaxBackoff = 2 * time.Minute
		}
		if d.MaxRefusals == 0 {
			d.MaxRefusals = DefaultMaxRefusals
		}
		h, _ := os.Hostname()
		d.owner = fmt.Sprintf("%s/%d/%d", h, os.Getpid(), time.Now().UnixNano())
	})
}

// Backoff is the wait after the given number of failed attempts (1 is the first failure).
func Backoff(attempts int, max time.Duration) time.Duration {
	d := time.Second
	for i := 1; i < attempts && d < max; i++ {
		d *= 2
	}
	if d > max {
		d = max
	}
	return d
}

// Run delivers until the context ends.
func (d *Dispatcher) Run(ctx context.Context) {
	d.init()
	t := time.NewTicker(d.Interval)
	defer t.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-t.C:
		}
		d.Drain(ctx)
	}
}

// Drain delivers what is due, oldest first, and stops at the first failure (later events wait behind it, which keeps the order) or when the queue is empty. It reports how many it delivered.
func (d *Dispatcher) Drain(ctx context.Context) int {
	d.init()
	if !d.Store.lease(ctx, d.owner, 30*time.Second) {
		return 0
	}
	n := 0
	for ctx.Err() == nil {
		ev, err := d.Store.Head(ctx)
		if err != nil {
			d.logf("webhook outbox: %v", err)
			return n
		}
		if ev == nil || ev.NextAt.After(d.Store.now()) {
			return n
		}
		if err := webhook.Post(ctx, d.Doer, d.URL, ev.Body); err != nil {
			d.logf("webhook delivery failed (attempt %d): %s", ev.Attempts+1, Describe(err))
			var refused *webhook.StatusError
			if errors.As(err, &refused) && refused.Permanent() && d.MaxRefusals > 0 && ev.Refusals+1 >= d.MaxRefusals {
				d.logf("webhook: event %d refused %d times in a row, last with %s: set aside (see GET /v1/webhook/dead)", ev.Seq, ev.Refusals+1, refused.Status)
				if berr := d.Store.Bury(ctx, ev.Seq, ev.Attempts+1, err); berr != nil {
					d.logf("webhook outbox: %v", berr)
					return n
				}
				continue
			}
			_ = d.Store.Failed(ctx, ev.Seq, d.Store.now().Add(Backoff(ev.Attempts+1, d.MaxBackoff)), err)
			return n
		}
		if err := d.Store.Done(ctx, ev.Seq); err != nil {
			d.logf("webhook outbox: %v", err)
			return n
		}
		n++
		if n%20 == 0 {
			d.Store.lease(ctx, d.owner, 30*time.Second)
		}
	}
	return n
}

func (d *Dispatcher) logf(f string, a ...any) {
	if d.Logf != nil {
		d.Logf(f, a...)
	}
}
