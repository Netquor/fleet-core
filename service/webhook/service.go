// Package webhook is an MDM service for sending HTTP webhook events.
package webhook

import (
	"bytes"
	"context"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"hash"
	"net/http"
	"time"

	"github.com/netquor/fleetcore/http/hashbody"
	"github.com/netquor/fleetcore/mdm"
	"github.com/netquor/fleetcore/storage"
)

type Doer interface {
	// Do sends an HTTP request and returns an HTTP response.
	Do(*http.Request) (*http.Response, error)
}

const (
	// ContentType used for all requests.
	ContentType = "application/json; charset=utf-8"

	// HTTP header name used when including HMAC signatures.
	HMACHeader = "X-Hmac-Signature"
)

// stringPtr converts s to a pointer to T.
// If s is empty a nil pointer is returned.
func stringPtr[T ~string](s string) *T {
	if s == "" {
		return nil
	}
	tmp := T(s)
	return &tmp
}

// b64 merely encodes src to [RawPayload] as base64.
// It's a helper since our JSON schema generator does not turn our
// field into a byte slice for us (and instead a typed string).
func b64(src []byte) RawPayload {
	return RawPayload(base64.StdEncoding.EncodeToString(src))
}

// ids is a helper to convert from request to schema types.
func ids(eid *mdm.EnrollID) *IDs {
	return &IDs{
		Id:       eid.ID,
		ParentId: stringPtr[string](eid.ParentID),
		Type:     IDsType(eid.Type.String()),
	}
}

// Spool takes an encoded event to deliver later, with retries, so that an endpoint that is down loses nothing. Enqueue must not return before the event is stored.
type Spool interface {
	Enqueue(ctx context.Context, body []byte) error
}

// Webhook is an MDM service for sending HTTP webhook events.
type Webhook struct {
	url       string
	spool     Spool
	doer      Doer
	store     storage.TokenUpdateTallyStore
	nowFn     func() time.Time
	eventIDFn func(context.Context) string
}

// Options configure webhook services.
type Option func(*Webhook)

// WithTokenUpdateTalley specifies a storage backend to retrieve the "token talley" from.
// This permits sending the token talley in the event to the webhook.
func WithTokenUpdateTalley(store storage.TokenUpdateTallyStore) Option {
	return func(w *Webhook) {
		w.store = store
	}
}

// WithSpool stores each event in spool instead of posting it from the request that caused it. The spool's dispatcher posts it with [Post].
func WithSpool(spool Spool) Option {
	return func(w *Webhook) {
		w.spool = spool
	}
}

// WithClient configures an HTTP client to use when sending webhooks.
func WithClient(doer Doer) Option {
	return func(w *Webhook) {
		w.doer = doer
	}
}

// WithEventID uses fn to get the event ID for each webhook event.
// Commonly a trace ID or other identifier is used from the context.
func WithEventID(fn func(context.Context) string) Option {
	return func(w *Webhook) {
		w.eventIDFn = fn
	}
}

// WithHMACSecret will add a SHA-256 HMAC of the webhook HTTP body using key.
// The HMAC is provided in the [HMACHeader] header and is Base-64 encoded.
func WithHMACSecret(key []byte) Option {
	return func(w *Webhook) {
		w.doer = NewHMACDoer(w.doer, key)
	}
}

// NewHMACDoer signs the body of every request doer sends with a SHA-256 HMAC of key, Base-64 encoded, in the [HMACHeader] header.
func NewHMACDoer(doer Doer, key []byte) Doer {
	return hashbody.NewSetBodyHashClient(
		doer,
		HMACHeader,
		func() hash.Hash {
			return hmac.New(sha256.New, key)
		},
		base64.StdEncoding.EncodeToString,
	)
}

// Post sends an encoded event to url with doer. Any 2xx answer means the receiver took the event (200 for the MicroMDM-compatible receivers, 204 for one that has nothing to say); anything else is an error.
func Post(ctx context.Context, doer Doer, url string, body []byte) error {
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, url, bytes.NewReader(body))
	if err != nil {
		return err
	}
	req.Header.Set("Content-Type", ContentType)
	resp, err := doer.Do(req)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	if resp.StatusCode < 200 || resp.StatusCode > 299 {
		return &StatusError{Code: resp.StatusCode, Status: resp.Status}
	}
	return nil
}

// StatusError is a receiver's answer that is not a 2xx.
type StatusError struct {
	Code   int
	Status string
}

func (e *StatusError) Error() string { return "unexpected HTTP status: " + e.Status }

// Permanent reports whether the same event would be refused again: the receiver answered with a client error that is not about timing (408 request timeout, 425 too early, 429 too many).
// A server error or no answer at all is not permanent: the receiver may be down.
func (e *StatusError) Permanent() bool {
	return e.Code >= 400 && e.Code < 500 && e.Code != http.StatusRequestTimeout && e.Code != http.StatusTooEarly && e.Code != http.StatusTooManyRequests
}

// New initializes a new [Webhook] sending events to url.
func New(url string, opts ...Option) *Webhook {
	w := &Webhook{
		url:   url,
		doer:  http.DefaultClient,
		nowFn: func() time.Time { return time.Now() },
	}
	for _, opt := range opts {
		opt(w)
	}
	return w
}

// send stores the event in the spool, or posts it when there is none.
func (w *Webhook) send(ctx context.Context, event *EventJson) error {
	jsonBytes, err := json.Marshal(event)
	if err != nil {
		return err
	}
	if w.spool != nil {
		return w.spool.Enqueue(ctx, jsonBytes)
	}
	return Post(ctx, w.doer, w.url, jsonBytes)
}

// Authenticate sends a webhook event of the fleetcore Authenticate check-in message.
func (w *Webhook) Authenticate(r *mdm.Request, m *mdm.Authenticate) error {
	ev := &EventJson{
		Topic:     EventJsonTopicMdmAuthenticate,
		CreatedAt: w.nowFn(),
		CheckinEvent: &CheckinEvent{
			Ids:          ids(r.EnrollID),
			EnrollmentId: stringPtr[EnrollmentID](m.EnrollmentID),
			Udid:         stringPtr[UDID](m.UDID),
			RawPayload:   b64(m.Raw),
			UrlParams:    r.Params,
		},
	}
	if w.eventIDFn != nil {
		ev.EventId = stringPtr[string](w.eventIDFn(r.Context()))
	}
	return w.send(r.Context(), ev)
}

// TokenUpdate sends a webhook event of the fleetcore TokenUpdate check-in message.
func (w *Webhook) TokenUpdate(r *mdm.Request, m *mdm.TokenUpdate) error {
	ev := &EventJson{
		Topic:     EventJsonTopicMdmTokenUpdate,
		CreatedAt: w.nowFn(),
		CheckinEvent: &CheckinEvent{
			Ids:          ids(r.EnrollID),
			EnrollmentId: stringPtr[EnrollmentID](m.EnrollmentID),
			Udid:         stringPtr[UDID](m.UDID),
			RawPayload:   b64(m.Raw),
			UrlParams:    r.Params,
		},
	}
	if w.eventIDFn != nil {
		ev.EventId = stringPtr[string](w.eventIDFn(r.Context()))
	}
	if w.store != nil {
		tally, err := w.store.RetrieveTokenUpdateTally(r.Context(), r.ID)
		if err != nil {
			return err
		}
		ev.CheckinEvent.TokenUpdateTally = &tally
	}
	return w.send(r.Context(), ev)
}

// CheckOut sends a webhook event of the fleetcore CheckOut check-in message.
func (w *Webhook) CheckOut(r *mdm.Request, m *mdm.CheckOut) error {
	ev := &EventJson{
		Topic:     EventJsonTopicMdmCheckOut,
		CreatedAt: w.nowFn(),
		CheckinEvent: &CheckinEvent{
			Ids:          ids(r.EnrollID),
			EnrollmentId: stringPtr[EnrollmentID](m.EnrollmentID),
			Udid:         stringPtr[UDID](m.UDID),
			RawPayload:   b64(m.Raw),
			UrlParams:    r.Params,
		},
	}
	if w.eventIDFn != nil {
		ev.EventId = stringPtr[string](w.eventIDFn(r.Context()))
	}
	return w.send(r.Context(), ev)
}

// UserAuthenticate sends a webhook event of the fleetcore UserAuthenticate check-in message.
func (w *Webhook) UserAuthenticate(r *mdm.Request, m *mdm.UserAuthenticate) ([]byte, error) {
	ev := &EventJson{
		Topic:     EventJsonTopicMdmUserAuthenticate,
		CreatedAt: w.nowFn(),
		CheckinEvent: &CheckinEvent{
			Ids:          ids(r.EnrollID),
			EnrollmentId: stringPtr[EnrollmentID](m.EnrollmentID),
			Udid:         stringPtr[UDID](m.UDID),
			RawPayload:   b64(m.Raw),
			UrlParams:    r.Params,
		},
	}
	if w.eventIDFn != nil {
		ev.EventId = stringPtr[string](w.eventIDFn(r.Context()))
	}
	return nil, w.send(r.Context(), ev)
}

// SetBootstrapToken sends a webhook event of the fleetcore SetBootstrapToken check-in message.
func (w *Webhook) SetBootstrapToken(r *mdm.Request, m *mdm.SetBootstrapToken) error {
	ev := &EventJson{
		Topic:     EventJsonTopicMdmSetBootstrapToken,
		CreatedAt: w.nowFn(),
		CheckinEvent: &CheckinEvent{
			Ids:          ids(r.EnrollID),
			EnrollmentId: stringPtr[EnrollmentID](m.EnrollmentID),
			Udid:         stringPtr[UDID](m.UDID),
			RawPayload:   b64(m.Raw),
			UrlParams:    r.Params,
		},
	}
	if w.eventIDFn != nil {
		ev.EventId = stringPtr[string](w.eventIDFn(r.Context()))
	}
	return w.send(r.Context(), ev)
}

// GetBootstrapToken sends a webhook event of the fleetcore GetBootstrapToken check-in message.
func (w *Webhook) GetBootstrapToken(r *mdm.Request, m *mdm.GetBootstrapToken) (*mdm.BootstrapToken, error) {
	ev := &EventJson{
		Topic:     EventJsonTopicMdmGetBootstrapToken,
		CreatedAt: w.nowFn(),
		CheckinEvent: &CheckinEvent{
			Ids:          ids(r.EnrollID),
			EnrollmentId: stringPtr[EnrollmentID](m.EnrollmentID),
			Udid:         stringPtr[UDID](m.UDID),
			RawPayload:   b64(m.Raw),
			UrlParams:    r.Params,
		},
	}
	if w.eventIDFn != nil {
		ev.EventId = stringPtr[string](w.eventIDFn(r.Context()))
	}
	return nil, w.send(r.Context(), ev)
}

// CommandAndReportResults sends a webhook event of the fleetcore command results.
func (w *Webhook) CommandAndReportResults(r *mdm.Request, results *mdm.CommandResults) (*mdm.Command, error) {
	ev := &EventJson{
		Topic:     EventJsonTopicMdmConnect,
		CreatedAt: w.nowFn(),
		AcknowledgeEvent: &AcknowledgeEvent{
			Ids:          ids(r.EnrollID),
			EnrollmentId: stringPtr[EnrollmentID](results.EnrollmentID),
			Udid:         stringPtr[UDID](results.UDID),
			Status:       results.Status,
			CommandUuid:  stringPtr[string](results.CommandUUID),
			RawPayload:   b64(results.Raw),
			UrlParams:    r.Params,
		},
	}
	if w.eventIDFn != nil {
		ev.EventId = stringPtr[string](w.eventIDFn(r.Context()))
	}
	return nil, w.send(r.Context(), ev)
}

// DeclarativeManagement sends a webhook event of the fleetcore DeclarativeManagement check-in message.
func (w *Webhook) DeclarativeManagement(r *mdm.Request, m *mdm.DeclarativeManagement) ([]byte, error) {
	ev := &EventJson{
		Topic:     EventJsonTopicMdmDeclarativeManagement,
		CreatedAt: w.nowFn(),
		CheckinEvent: &CheckinEvent{
			Ids:          ids(r.EnrollID),
			EnrollmentId: stringPtr[EnrollmentID](m.EnrollmentID),
			Udid:         stringPtr[UDID](m.UDID),
			RawPayload:   b64(m.Raw),
			UrlParams:    r.Params,
		},
	}
	if w.eventIDFn != nil {
		ev.EventId = stringPtr[string](w.eventIDFn(r.Context()))
	}
	return nil, w.send(r.Context(), ev)
}

// GetToken sends a webhook event of the fleetcore GetToken check-in message.
func (w *Webhook) GetToken(r *mdm.Request, m *mdm.GetToken) (*mdm.GetTokenResponse, error) {
	ev := &EventJson{
		Topic:     EventJsonTopicMdmGetToken,
		CreatedAt: w.nowFn(),
		CheckinEvent: &CheckinEvent{
			Ids:          ids(r.EnrollID),
			EnrollmentId: stringPtr[EnrollmentID](m.EnrollmentID),
			Udid:         stringPtr[UDID](m.UDID),
			RawPayload:   b64(m.Raw),
			UrlParams:    r.Params,
		},
	}
	if w.eventIDFn != nil {
		ev.EventId = stringPtr[string](w.eventIDFn(r.Context()))
	}
	return nil, w.send(r.Context(), ev)
}
