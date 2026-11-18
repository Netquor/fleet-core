package webhook

import (
	"bytes"
	"context"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"io"
	"net/http"
	"os"
	"testing"
	"time"

	"github.com/netquor/fleetcore/mdm"
)

type mockDoer struct {
	lastRequest *http.Request
}

func (m *mockDoer) Do(r *http.Request) (*http.Response, error) {
	m.lastRequest = r
	resp := &http.Response{
		StatusCode: http.StatusOK,
		Body:       io.NopCloser(bytes.NewBuffer([]byte{})),
	}
	return resp, nil
}

func validMAC(message, messageMAC, key []byte) bool {
	mac := hmac.New(sha256.New, key)
	mac.Write(message)
	expectedMAC := mac.Sum(nil)
	return hmac.Equal(messageMAC, expectedMAC)
}

func TestWebhook(t *testing.T) {
	c := &mockDoer{}

	var hmacKey = []byte("12345")

	// url isn't used when using c so can be blank
	w := New("", WithClient(c), WithHMACSecret(hmacKey), WithEventID(func(ctx context.Context) string { return "test_event_id" }))

	// override timestamp generation for repeatable output
	w.nowFn = func() time.Time { return time.Time{} }

	// first test an Authenticate check-in message

	eventBytes, err := os.ReadFile("testdata/Authenticate.2.json")
	if err != nil {
		t.Fatal(err)
	}

	event := new(EventJson)
	err = json.Unmarshal(eventBytes, event)
	if err != nil {
		t.Fatal(err)
	}

	msgBytes, err := base64.StdEncoding.DecodeString(string(event.CheckinEvent.RawPayload))
	if err != nil {
		t.Fatal(err)
	}

	msg, err := mdm.DecodeCheckin(msgBytes)
	if err != nil {
		t.Fatal(err)
	}

	a := msg.(*mdm.Authenticate)

	ctx := context.Background()

	r := mdm.NewRequestWithContext(ctx, nil)
	// normally "resolved" but we're hardcoding here
	r.EnrollID = &mdm.EnrollID{
		ID:   a.UDID,
		Type: mdm.Device,
	}

	err = w.Authenticate(r, a)
	if err != nil {
		t.Error(err)
	}

	if c.lastRequest == nil {
		t.Fatal("no HTTP request made")
	}

	if want, have := http.MethodPost, c.lastRequest.Method; want != have {
		t.Errorf("want: %v, have: %v", want, have)
	}

	if want, have := "application/json; charset=utf-8", c.lastRequest.Header.Get("Content-Type"); want != have {
		t.Errorf("want: %v, have: %v", want, have)
	}

	reqBody, err := io.ReadAll(c.lastRequest.Body)
	if err != nil {
		t.Error(err)
	}

	hmacHeader := c.lastRequest.Header.Get("X-Hmac-Signature")

	hmacMessage, err := base64.StdEncoding.DecodeString(hmacHeader)
	if err != nil {
		t.Error(err)
	}

	if !validMAC(reqBody, hmacMessage, hmacKey) {
		t.Errorf("HMAC invalid: header: %s", hmacHeader)
	}

	if !bytes.Equal(bytes.TrimSpace(eventBytes), bytes.TrimSpace(reqBody)) {
		t.Error("submitted event is not equal to testdata")

		// uncomment for inspection of JSON (i.e. to debug tests)
		// os.WriteFile("testdata/output.Authenticate.2.json", reqBody, 0644)
	}

	// now test the command response event

	eventBytes, err = os.ReadFile("testdata/DeviceInformation.1.json")
	if err != nil {
		t.Fatal(err)
	}

	event = new(EventJson)
	err = json.Unmarshal(eventBytes, event)
	if err != nil {
		t.Fatal(err)
	}

	rawBytes, err := base64.StdEncoding.DecodeString(string(event.AcknowledgeEvent.RawPayload))
	if err != nil {
		t.Fatal(err)
	}

	cr, err := mdm.DecodeCommandResults(rawBytes)
	if err != nil {
		t.Fatal(err)
	}

	r = mdm.NewRequestWithContext(ctx, nil)
	// normally "resolved" but we're hardcoding here
	r.EnrollID = &mdm.EnrollID{
		ID:   cr.UDID,
		Type: mdm.Device,
	}

	_, err = w.CommandAndReportResults(r, cr)
	if err != nil {
		t.Error(err)
	}

	if c.lastRequest == nil {
		t.Fatal("no HTTP request made")
	}

	if want, have := http.MethodPost, c.lastRequest.Method; want != have {
		t.Errorf("want: %v, have: %v", want, have)
	}

	if want, have := "application/json; charset=utf-8", c.lastRequest.Header.Get("Content-Type"); want != have {
		t.Errorf("want: %v, have: %v", want, have)
	}

	reqBody, err = io.ReadAll(c.lastRequest.Body)
	if err != nil {
		t.Error(err)
	}

	hmacHeader = c.lastRequest.Header.Get("X-Hmac-Signature")

	hmacMessage, err = base64.StdEncoding.DecodeString(hmacHeader)
	if err != nil {
		t.Error(err)
	}

	if !validMAC(reqBody, hmacMessage, hmacKey) {
		t.Errorf("HMAC invalid: header: %s", hmacHeader)
	}

	if !bytes.Equal(bytes.TrimSpace(eventBytes), bytes.TrimSpace(reqBody)) {
		t.Error("submitted event is not equal to testdata")

		// uncomment for inspection of JSON (i.e. to debug tests)
		// os.WriteFile("testdata/output.DeviceInformation.1.json", reqBody, 0644)
	}
}

type memSpool struct{ bodies [][]byte }

func (m *memSpool) Enqueue(_ context.Context, b []byte) error {
	m.bodies = append(m.bodies, b)
	return nil
}

// A command report from a user channel names the channel (UDID:GUID), its parent device and its type, carries the device's own plist, and goes to the spool, not to the network.
func TestUserChannelEventGoesToSpool(t *testing.T) {
	sp := &memSpool{}
	w := New("http://unused.invalid", WithSpool(sp), WithEventID(func(context.Context) string { return "ev-1" }))
	w.nowFn = func() time.Time { return time.Time{} }
	raw := []byte(`<?xml version="1.0"?><plist version="1.0"><dict><key>CommandUUID</key><string>CMD-U</string><key>Status</key><string>Acknowledged</string><key>UDID</key><string>DEV</string><key>EnrollmentID</key><string>ENR-9</string></dict></plist>`)
	cr, err := mdm.DecodeCommandResults(raw)
	if err != nil {
		t.Fatal(err)
	}
	r := mdm.NewRequestWithContext(context.Background(), nil)
	r.EnrollID = &mdm.EnrollID{ID: "DEV:GUID-1", ParentID: "DEV", Type: mdm.User}
	r.Params = map[string]string{"invite": "tok"}
	if _, err := w.CommandAndReportResults(r, cr); err != nil {
		t.Fatal(err)
	}
	if len(sp.bodies) != 1 {
		t.Fatalf("%d events spooled", len(sp.bodies))
	}
	var ev EventJson
	if err := json.Unmarshal(sp.bodies[0], &ev); err != nil {
		t.Fatal(err)
	}
	a := ev.AcknowledgeEvent
	if ev.Topic != EventJsonTopicMdmConnect || a == nil || a.Ids.Id != "DEV:GUID-1" || *a.Ids.ParentId != "DEV" || a.Ids.Type != IDsTypeUser || *a.Udid != "DEV" || *a.EnrollmentId != "ENR-9" ||
		*a.CommandUuid != "CMD-U" || a.Status != "Acknowledged" || a.UrlParams["invite"] != "tok" || *ev.EventId != "ev-1" {
		t.Errorf("event: %s", sp.bodies[0])
	}
	if got, _ := base64.StdEncoding.DecodeString(string(a.RawPayload)); !bytes.Equal(got, raw) {
		t.Error("the raw payload is not the device's plist")
	}
}

type statusDoer int

func (s statusDoer) Do(*http.Request) (*http.Response, error) {
	return &http.Response{StatusCode: int(s), Status: http.StatusText(int(s)), Body: io.NopCloser(bytes.NewReader(nil))}, nil
}

// A receiver that answers 204 (no content) has taken the event: Fleet's webhook does, and the outbox must not resend and stall behind it.
func TestPostAcceptsAny2xx(t *testing.T) {
	for _, code := range []int{200, 201, 202, 204} {
		if err := Post(context.Background(), statusDoer(code), "http://x", []byte("{}")); err != nil {
			t.Errorf("%d is a success: %v", code, err)
		}
	}
	for _, code := range []int{199, 301, 400, 401, 500, 503} {
		if err := Post(context.Background(), statusDoer(code), "http://x", []byte("{}")); err == nil {
			t.Errorf("%d is a failure", code)
		}
	}
}
