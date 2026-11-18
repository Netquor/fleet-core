package server

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/micromdm/plist"
	"github.com/netquor/fleetcore/storage/mongodb"
	"go.mongodb.org/mongo-driver/v2/mongo"
	"go.mongodb.org/mongo-driver/v2/mongo/options"
)

type lifecycle struct {
	t   *testing.T
	ctx context.Context
	ts  *httptest.Server
	srv *Server
	cfg Config
	db  *mongo.Database
}

// newLifecycle starts a server on a scratch database with enrollment closed (a link is the only way in). Call restart to start another server on the same database.
func newLifecycle(t *testing.T, dbName string) *lifecycle {
	uri := os.Getenv("MONGO_TEST_URI")
	if uri == "" {
		t.Skip("MONGO_TEST_URI not set")
	}
	ctx := context.Background()
	mc, err := mongo.Connect(options.Client().ApplyURI(uri))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { mc.Disconnect(ctx) })
	db := mc.Database(dbName)
	if err := db.Drop(ctx); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { db.Drop(ctx) })
	store, err := mongodb.New(ctx, mongodb.WithClient(mc), mongodb.WithDatabase(dbName))
	if err != nil {
		t.Fatal(err)
	}
	l := &lifecycle{t: t, ctx: ctx, db: db}
	l.cfg = Config{BaseURL: "https://mdm.test", Organization: "Test", ProfileIdentifier: "test.mdm", Storage: store, PKIDB: db, CAPass: "p", CertSource: CertFromSignature, APIKey: "apikey", Version: "test", NoFeeds: true,
		EnrollAuthorize: func(*http.Request) error { return errors.New("enrollment is closed") }}
	l.restart()
	return l
}

func (l *lifecycle) restart() {
	if l.ts != nil {
		l.ts.Close()
	}
	srv, err := New(l.ctx, l.cfg)
	if err != nil {
		l.t.Fatal(err)
	}
	l.srv = srv
	l.ts = httptest.NewServer(srv.Handler)
	l.t.Cleanup(l.ts.Close)
}

func (l *lifecycle) do(method, path, body string, auth bool) (int, string, http.Header) {
	req, _ := http.NewRequest(method, l.ts.URL+path, strings.NewReader(body))
	if auth {
		req.SetBasicAuth("fleetcore", "apikey")
	}
	r, err := http.DefaultClient.Do(req)
	if err != nil {
		l.t.Fatal(err)
	}
	defer r.Body.Close()
	b, _ := io.ReadAll(r.Body)
	return r.StatusCode, string(b), r.Header
}

// profile downloads an enrollment profile and returns its MDM payload and the SCEP challenge.
func (l *lifecycle) profile(path string) (code int, mdm map[string]any, challenge string) {
	code, b, _ := l.do("GET", path, "", false)
	if code != 200 {
		return code, nil, b
	}
	var p struct{ PayloadContent []map[string]any }
	if err := plist.Unmarshal([]byte(b), &p); err != nil {
		l.t.Fatal(err)
	}
	for _, c := range p.PayloadContent {
		switch c["PayloadType"] {
		case "com.apple.mdm":
			mdm = c
		case "com.apple.security.scep":
			challenge, _ = c["PayloadContent"].(map[string]any)["Challenge"].(string)
		}
	}
	return code, mdm, challenge
}

// The push certificate is the source of the APNs topic: uploading it makes the enrollment endpoints work at once, replacing it changes the topic, deleting it takes the topic away, and the
// topic is still there after a restart. The key is never readable.
func TestPushCertificateLifecycle(t *testing.T) {
	l := newLifecycle(t, "fleetcore_pushcert_test")
	l.cfg.EnrollAuthorize = nil // open: this test is about the topic
	l.restart()
	if code, _, _ := l.do("GET", "/v1/pushcert", "", true); code != 404 {
		t.Errorf("GET with no certificate: %d", code)
	}
	if code, _, _ := l.do("GET", "/v1/pushcert", "", false); code != 401 {
		t.Errorf("GET without the key: %d", code)
	}
	if code, _, _ := l.profile("/enroll"); code != http.StatusServiceUnavailable {
		t.Errorf("profile with no push certificate: %d", code)
	}

	const topicA, topicB = "com.apple.mgmt.External.aaaa", "com.apple.mgmt.External.bbbb"
	certA := string(newPushCert(t, topicA, time.Now().Add(48*time.Hour)))
	code, b, _ := l.do("PUT", "/v1/pushcert", certA, true)
	var up struct {
		Topic    string    `json:"topic"`
		NotAfter time.Time `json:"not_after"`
		Subject  string    `json:"subject"`
	}
	_ = json.Unmarshal([]byte(b), &up)
	if code != 200 || up.Topic != topicA || up.NotAfter.IsZero() || !strings.Contains(up.Subject, "APSP:test") {
		t.Fatalf("PUT: %d %s", code, b)
	}
	if strings.Contains(b, "PRIVATE") {
		t.Errorf("the key came back: %s", b)
	}
	code, b, _ = l.do("GET", "/v1/pushcert", "", true)
	if code != 200 || strings.Contains(b, "PRIVATE") || strings.Contains(b, "key") && strings.Contains(b, "BEGIN") {
		t.Errorf("GET: %d %s", code, b)
	}
	var got struct {
		Topic, Subject string
		NotAfter       time.Time `json:"not_after"`
	}
	_ = json.Unmarshal([]byte(b), &got)
	if got.Topic != topicA || got.Subject != up.Subject || !got.NotAfter.Equal(up.NotAfter) {
		t.Errorf("GET returned %s", b)
	}
	// no restart: the profile carries the topic now
	if code, mdm, _ := l.profile("/enroll"); code != 200 || mdm["Topic"] != topicA {
		t.Errorf("profile after upload: %d %v", code, mdm)
	}
	// a certificate for another topic becomes the active one; the first stays until it is deleted
	l.do("PUT", "/v1/pushcert", string(newPushCert(t, topicB, time.Now().Add(72*time.Hour))), true)
	if _, mdm, _ := l.profile("/enroll"); mdm["Topic"] != topicB {
		t.Errorf("profile after replacing: %v", mdm)
	}
	if code, b, _ := l.do("GET", "/v1/pushcert?topic="+topicA, "", true); code != 200 || !strings.Contains(b, topicA) {
		t.Errorf("the first certificate: %d %s", code, b)
	}
	// the same topic again replaces the certificate
	l.do("PUT", "/v1/pushcert", string(newPushCert(t, topicB, time.Now().Add(96*time.Hour))), true)
	_, b, _ = l.do("GET", "/v1/pushcert", "", true)
	_ = json.Unmarshal([]byte(b), &got)
	if !got.NotAfter.After(time.Now().Add(90 * time.Hour)) {
		t.Errorf("the certificate was not replaced: %s", b)
	}
	// the topic is read from storage: a new server on the same database has it with no configuration
	l.restart()
	if _, mdm, _ := l.profile("/enroll"); mdm["Topic"] != topicB {
		t.Errorf("topic after a restart: %v", mdm)
	}
	// bad uploads are refused and change nothing
	for name, body := range map[string]string{"empty": "", "no key": strings.SplitN(certA, "-----BEGIN PRIVATE", 2)[0], "garbage": "not pem"} {
		if code, _, _ := l.do("PUT", "/v1/pushcert", body, true); code != 400 {
			t.Errorf("%s upload: %d", name, code)
		}
	}
	// delete: the active one, then the other; repeating is harmless
	for i := 0; i < 2; i++ {
		if code, _, _ := l.do("DELETE", "/v1/pushcert", "", true); code != 204 {
			t.Errorf("DELETE %d: %d", i, code)
		}
		if i == 0 {
			if _, mdm, _ := l.profile("/enroll"); mdm["Topic"] != topicA {
				t.Errorf("after deleting the active certificate the other is active: %v", mdm)
			}
		}
	}
	if code, _, _ := l.do("DELETE", "/v1/pushcert", "", true); code != 204 {
		t.Errorf("DELETE with none: %d", code)
	}
	if code, _, _ := l.do("GET", "/v1/pushcert", "", true); code != 404 {
		t.Errorf("GET after deleting everything: %d", code)
	}
	if code, _, _ := l.profile("/enroll"); code != http.StatusServiceUnavailable {
		t.Errorf("profile after deleting everything: %d", code)
	}
	if code, _, _ := l.do("POST", "/v1/pushcert", "", true); code != 405 {
		t.Errorf("POST: %d", code)
	}
}

// An enrollment link opens a closed endpoint, puts its parameters in the profile's URLs, can be single-use or revoked, and every profile has its own one-use SCEP challenge.
func TestEnrollmentLinks(t *testing.T) {
	l := newLifecycle(t, "fleetcore_links_test")
	l.do("PUT", "/v1/pushcert", string(newPushCert(t, "com.apple.mgmt.External.links", time.Now().Add(time.Hour))), true)
	if code, _, _ := l.profile("/enroll"); code != 403 {
		t.Fatalf("closed enrollment: %d", code)
	}
	if code, _, _ := l.profile("/enroll?code=guess"); code != 403 {
		t.Errorf("a made-up code: %d", code)
	}
	if code, _, _ := l.do("POST", "/v1/enrollment-links", `{}`, false); code != 401 {
		t.Errorf("minting without the key: %d", code)
	}
	if code, _, _ := l.do("POST", "/v1/enrollment-links", `{"ttl_seconds":99999999}`, true); code != 422 {
		t.Errorf("a ttl that is too long: %d", code)
	}
	type link struct {
		ID        string            `json:"id"`
		Code      string            `json:"code"`
		URL       string            `json:"url"`
		User      string            `json:"user"`
		URLParams map[string]string `json:"url_params"`
		SingleUse bool              `json:"single_use"`
		Uses      int               `json:"uses"`
		ExpiresAt time.Time         `json:"expires_at"`
	}
	mint := func(body string) link {
		code, b, _ := l.do("POST", "/v1/enrollment-links", body, true)
		var k link
		if code != 201 || json.Unmarshal([]byte(b), &k) != nil || k.Code == "" || k.ID == "" {
			t.Fatalf("mint: %d %s", code, b)
		}
		if k.URL != "https://mdm.test/enroll?code="+k.Code {
			t.Errorf("the link's URL is %q", k.URL)
		}
		return k
	}
	k := mint(`{"user":"kim@example.com","url_params":{"invite":"INV-1","who":"kim"},"ttl_seconds":3600}`)
	if d := time.Until(k.ExpiresAt); d < 50*time.Minute || d > 61*time.Minute {
		t.Errorf("expires in %v", d)
	}
	path := "/enroll?code=" + url.QueryEscape(k.Code)
	code, mdm, ch1 := l.profile(path)
	if code != 200 || mdm == nil {
		t.Fatalf("download with the link: %d", code)
	}
	u, err := url.Parse(mdm["ServerURL"].(string))
	if err != nil || u.Path != "/mdm" || u.Query().Get("invite") != "INV-1" || u.Query().Get("who") != "kim" {
		t.Errorf("ServerURL %v does not carry the parameters", mdm["ServerURL"])
	}
	if mdm["Topic"] != "com.apple.mgmt.External.links" {
		t.Errorf("topic %v", mdm["Topic"])
	}
	// reusable until it expires; each profile has a challenge of its own, and a challenge works once
	_, _, ch2 := l.profile(path)
	if ch1 == "" || ch1 == ch2 {
		t.Errorf("challenges %q %q", ch1, ch2)
	}
	chs := l.srv.Depot.Challenges(0)
	if ok, _ := chs.HasChallenge(ch1); !ok {
		t.Error("a fresh challenge was refused")
	}
	if ok, _ := chs.HasChallenge(ch1); ok {
		t.Error("a challenge worked twice")
	}
	if ok, _ := chs.HasChallenge("made-up"); ok {
		t.Error("a made-up challenge worked")
	}
	// the record counts uses and never shows the code
	code, b, _ := l.do("GET", "/v1/enrollment-links/"+k.ID, "", true)
	var rec link
	_ = json.Unmarshal([]byte(b), &rec)
	if code != 200 || rec.Uses != 2 || rec.User != "kim@example.com" || rec.Code != "" || strings.Contains(b, k.Code) {
		t.Errorf("link record: %d %s", code, b)
	}
	// without parameters nothing is added; a single-use link works once
	one := mint(`{"single_use":true}`)
	if code, mdm, _ := l.profile("/enroll?code=" + one.Code); code != 200 || strings.Contains(mdm["ServerURL"].(string), "?") {
		t.Errorf("single-use first download: %d %v", code, mdm["ServerURL"])
	}
	if code, _, _ := l.profile("/enroll?code=" + one.Code); code != 403 {
		t.Errorf("single-use second download: %d", code)
	}
	// revoked
	if code, _, _ := l.do("DELETE", "/v1/enrollment-links/"+k.ID, "", true); code != 204 {
		t.Errorf("revoke: %d", code)
	}
	if code, _, _ := l.do("DELETE", "/v1/enrollment-links/"+k.ID, "", true); code != 204 {
		t.Errorf("revoke again: %d", code)
	}
	if code, _, _ := l.profile(path); code != 403 {
		t.Errorf("a revoked link: %d", code)
	}
	if code, _, _ := l.do("GET", "/v1/enrollment-links/"+k.ID, "", true); code != 404 {
		t.Errorf("a revoked link's record: %d", code)
	}
	// only a hash of the code is stored
	n, _ := l.db.Collection("enroll_links").CountDocuments(l.ctx, map[string]any{"_id": k.Code})
	if n != 0 {
		t.Error("the code is stored in the clear")
	}
	// an expired link
	exp := mint(`{"ttl_seconds":1}`)
	time.Sleep(1200 * time.Millisecond)
	if code, _, _ := l.profile("/enroll?code=" + exp.Code); code != 403 {
		t.Errorf("an expired link: %d", code)
	}
}
