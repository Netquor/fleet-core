package server

import (
	"context"
	"crypto/rand"
	"crypto/rsa"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/base64"
	"encoding/json"
	"io"
	"math/big"
	"net/http"
	"regexp"
	"strconv"
	"strings"
	"testing"
	"time"

	kitlog "github.com/go-kit/kit/log"
	scepclient "github.com/micromdm/scep/v2/client"
	"github.com/micromdm/scep/v2/cryptoutil/x509util"
	"github.com/netquor/fleetcore/fleetcore/metrics"
	"github.com/smallstep/pkcs7"
	"github.com/smallstep/scep"
)

// fakeDevice is what a Mac holds: its identity, and the topic and tokens it enrolls with.
type fakeDevice struct {
	udid, serial, topic string
	cert                *x509.Certificate
	key                 *rsa.PrivateKey
}

// identify does what a Mac does with an enrollment profile: it downloads a fresh one (with its own SCEP challenge) and asks the SCEP service for an identity with it.
func (l *lifecycle) identify(d *fakeDevice) {
	l.t.Helper()
	code, mdm, challenge := l.profile("/enroll")
	if code != 200 || challenge == "" {
		l.t.Fatalf("profile: %d", code)
	}
	d.topic, _ = mdm["Topic"].(string)
	key, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		l.t.Fatal(err)
	}
	csrDER, err := x509util.CreateCertificateRequest(rand.Reader, &x509util.CertificateRequest{
		CertificateRequest: x509.CertificateRequest{Subject: pkix.Name{CommonName: d.udid, Organization: []string{"fakemac"}}, SignatureAlgorithm: x509.SHA256WithRSA},
		ChallengePassword:  challenge,
	}, key)
	if err != nil {
		l.t.Fatal(err)
	}
	csr, _ := x509.ParseCertificateRequest(csrDER)
	self := &x509.Certificate{SerialNumber: big.NewInt(1), Subject: csr.Subject, NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(time.Hour), KeyUsage: x509.KeyUsageDigitalSignature}
	selfDER, err := x509.CreateCertificate(rand.Reader, self, self, key.Public(), key)
	if err != nil {
		l.t.Fatal(err)
	}
	selfCert, _ := x509.ParseCertificate(selfDER)
	c, err := scepclient.New(l.ts.URL+"/scep", kitlog.NewNopLogger())
	if err != nil {
		l.t.Fatal(err)
	}
	caResp, n, err := c.GetCACert(context.Background(), "")
	if err != nil {
		l.t.Fatal(err)
	}
	var caCerts []*x509.Certificate
	if n > 1 {
		caCerts, err = scep.CACerts(caResp)
	} else {
		caCerts, err = x509.ParseCertificates(caResp)
	}
	if err != nil {
		l.t.Fatal(err)
	}
	msg, err := scep.NewCSRRequest(csr, &scep.PKIMessage{MessageType: scep.PKCSReq, Recipients: caCerts, SignerKey: key, SignerCert: selfCert, CSRReqMessage: &scep.CSRReqMessage{ChallengePassword: challenge}})
	if err != nil {
		l.t.Fatal(err)
	}
	raw, err := c.PKIOperation(context.Background(), msg.Raw)
	if err != nil {
		l.t.Fatal(err)
	}
	rm, err := scep.ParsePKIMessage(raw, scep.WithCACerts(caCerts))
	if err != nil {
		l.t.Fatal(err)
	}
	if rm.PKIStatus != scep.SUCCESS {
		l.t.Fatalf("SCEP failed: %s", rm.FailInfo.String())
	}
	if err := rm.DecryptPKIEnvelope(selfCert, key); err != nil {
		l.t.Fatal(err)
	}
	d.cert, d.key = rm.CertRepMessage.Certificate, key
}

// checkin sends a check-in signed with the device's identity.
func (l *lifecycle) checkin(d *fakeDevice, body string) (int, string) {
	l.t.Helper()
	sd, err := pkcs7.NewSignedData([]byte(body))
	if err != nil {
		l.t.Fatal(err)
	}
	if err := sd.AddSigner(d.cert, d.key, pkcs7.SignerInfoConfig{}); err != nil {
		l.t.Fatal(err)
	}
	sd.Detach()
	sig, _ := sd.Finish()
	req, _ := http.NewRequest("PUT", l.ts.URL+"/mdm", strings.NewReader(body))
	req.Header.Set("Content-Type", "application/x-apple-aspen-mdm-checkin")
	req.Header.Set("Mdm-Signature", base64.StdEncoding.EncodeToString(sig))
	r, err := http.DefaultClient.Do(req)
	if err != nil {
		l.t.Fatal(err)
	}
	defer r.Body.Close()
	b, _ := io.ReadAll(r.Body)
	return r.StatusCode, string(b)
}

func checkinPlist(inner string) string {
	return `<?xml version="1.0"?><plist version="1.0"><dict>` + inner + `</dict></plist>`
}

func (d *fakeDevice) authenticate() string {
	return checkinPlist(`<key>BuildVersion</key><string>24A335</string><key>MessageType</key><string>Authenticate</string><key>OSVersion</key><string>15.0</string><key>ProductName</key><string>Mac15,6</string><key>SerialNumber</key><string>` + d.serial + `</string><key>Topic</key><string>` + d.topic + `</string><key>UDID</key><string>` + d.udid + `</string>`)
}

func (d *fakeDevice) tokenUpdate() string {
	return checkinPlist(`<key>MessageType</key><string>TokenUpdate</string><key>PushMagic</key><string>magic-` + d.udid + `</string><key>Token</key><data>AAECAwQFBgcICQoLDA0ODxAREhMUFRYXGBkaGxwdHh8=</data><key>Topic</key><string>` + d.topic + `</string><key>UDID</key><string>` + d.udid + `</string>`)
}

// enrollWithIdentity sends what a Mac sends first: Authenticate, then TokenUpdate.
func (l *lifecycle) enrollWithIdentity(d *fakeDevice) {
	l.t.Helper()
	for _, step := range []struct{ name, msg string }{{"Authenticate", d.authenticate()}, {"TokenUpdate", d.tokenUpdate()}} {
		if code, b := l.checkin(d, step.msg); code != 200 {
			l.t.Fatalf("%s: %d %s", step.name, code, b)
		}
	}
}

var gauge = regexp.MustCompile(`(?m)^fleetcore_certificate_expires_in_seconds\{[^}]*kind="device_identity"[^}]*\} (\S+)$`)

// soonestSeconds reads the soonest device identity expiry from /metrics (ok is false when the gauge is absent).
func (l *lifecycle) soonestSeconds() (float64, bool) {
	l.t.Helper()
	req, _ := http.NewRequest("GET", l.ts.URL+"/metrics", nil)
	req.Header.Set("Authorization", "Bearer scrape-token-1234")
	r, err := http.DefaultClient.Do(req)
	if err != nil {
		l.t.Fatal(err)
	}
	defer r.Body.Close()
	b, _ := io.ReadAll(r.Body)
	if r.StatusCode != 200 {
		l.t.Fatalf("/metrics: %d", r.StatusCode)
	}
	m := gauge.FindSubmatch(b)
	if m == nil {
		return 0, false
	}
	v, err := strconv.ParseFloat(string(m[1]), 64)
	if err != nil {
		l.t.Fatal(err)
	}
	return v, true
}

type expiringAnswer struct {
	Within       string `json:"within"`
	Total        int    `json:"total"`
	Certificates []struct {
		EnrollmentID     string    `json:"enrollment_id"`
		CommonName       string    `json:"common_name"`
		NotAfter         time.Time `json:"not_after"`
		ExpiresInSeconds int64     `json:"expires_in_seconds"`
		Expired          bool      `json:"expired"`
		Device           *struct {
			ID     string `json:"id"`
			Serial string `json:"serial"`
		} `json:"device"`
	} `json:"certificates"`
}

func (l *lifecycle) expiring(query string) (int, expiringAnswer) {
	l.t.Helper()
	code, b, _ := l.do("GET", "/v1/certificates/expiring"+query, "", true)
	var a expiringAnswer
	if code == 200 {
		if err := json.Unmarshal([]byte(b), &a); err != nil {
			l.t.Fatalf("%v: %s", err, b)
		}
		if !strings.Contains(b, `"certificates":[`) {
			l.t.Errorf("certificates is not a list: %s", b)
		}
	}
	return code, a
}

func (l *lifecycle) deviceCert(id string) (notAfter time.Time, present bool) {
	l.t.Helper()
	code, b, _ := l.do("GET", "/v1/devices/"+id, "", true)
	if code != 200 {
		l.t.Fatalf("device %s: %d %s", id, code, b)
	}
	var d struct {
		Device struct {
			ID                  string `json:"id"`
			IdentityCertificate *struct {
				NotAfter         time.Time `json:"not_after"`
				ExpiresInSeconds int64     `json:"expires_in_seconds"`
				Expired          bool      `json:"expired"`
				Serial           string    `json:"serial"`
			} `json:"identity_certificate"`
		} `json:"device"`
	}
	if err := json.Unmarshal([]byte(b), &d); err != nil {
		l.t.Fatal(err)
	}
	if d.Device.ID != id {
		l.t.Fatalf("device %s: %s", id, b)
	}
	if c := d.Device.IdentityCertificate; c != nil {
		if c.Expired || c.Serial == "" || c.ExpiresInSeconds <= 0 || !c.NotAfter.After(time.Now()) {
			l.t.Errorf("device %s certificate: %+v", id, c)
		}
		return c.NotAfter, true
	}
	return time.Time{}, false
}

func near(t *testing.T, what string, got time.Time, days int, slack time.Duration) {
	t.Helper()
	if d := got.Sub(time.Now().AddDate(0, 0, days)); d < -slack || d > slack {
		t.Errorf("%s expires %s, want about %d days from now", what, got.Format(time.RFC3339), days)
	}
}

// The identity certificate lifetime defaults to five years and is validated; each device's record says when its certificate expires; GET /v1/certificates/expiring lists the devices whose
// certificate is close to it, by the current certificate (a device that was given a new one is not listed for the old one, a certificate no device used is not listed); the soonest expiry
// is a metric; and a device that enrolls again with a fresh identity is accepted, which is the server's side of the renewal procedure in docs/operations.md.
func TestIdentityCertificateExpiry(t *testing.T) {
	l := newLifecycle(t, "fleetcore_idexpiry_test")
	l.cfg.EnrollAuthorize = nil
	l.cfg.PushURL = "https://127.0.0.1:9"
	l.cfg.MetricsToken = "scrape-token-1234"
	l.cfg.Metrics = metrics.New("test")
	l.restart()
	if code, b, _ := l.do("PUT", "/v1/pushcert", string(newPushCert(t, "com.apple.mgmt.External.idexpiry", time.Now().Add(24*time.Hour))), true); code != 200 {
		t.Fatalf("push certificate: %d %s", code, b)
	}

	// the lifetime: unset means five years, and a value that makes no sense stops the server
	if l.srv.cfg.SCEPValidityDays != DefaultSCEPValidityDays || DefaultSCEPValidityDays != 1825 {
		t.Errorf("default validity %d", l.srv.cfg.SCEPValidityDays)
	}
	for _, bad := range []int{-1, MaxSCEPValidityDays + 1} {
		cfg := l.cfg
		cfg.SCEPValidityDays = bad
		if _, err := New(l.ctx, cfg); err == nil || !strings.Contains(err.Error(), "identity certificate lifetime") {
			t.Errorf("validity %d: %v", bad, err)
		}
		if ValidateSCEPValidityDays(bad) == nil {
			t.Errorf("ValidateSCEPValidityDays(%d) accepted it", bad)
		}
	}
	for _, ok := range []int{0, 1, 365, 1825, MaxSCEPValidityDays} {
		if err := ValidateSCEPValidityDays(ok); err != nil {
			t.Errorf("ValidateSCEPValidityDays(%d): %v", ok, err)
		}
	}

	// a Mac enrolls with the default lifetime
	a := &fakeDevice{udid: "AAAAAAAA-0000-4000-8000-000000000001", serial: "C02AAA"}
	l.identify(a)
	near(t, "the default certificate", a.cert.NotAfter, 1825, 2*24*time.Hour)
	l.enrollWithIdentity(a)
	notAfter, ok := l.deviceCert(a.udid)
	if !ok || !notAfter.Equal(a.cert.NotAfter.UTC().Truncate(time.Second)) && notAfter.Sub(a.cert.NotAfter).Abs() > time.Second {
		t.Errorf("the device record says %v (present %v), the certificate says %v", notAfter, ok, a.cert.NotAfter)
	}
	if code, ans := l.expiring(""); code != 200 || ans.Total != 0 || len(ans.Certificates) != 0 || ans.Within != "720h0m0s" {
		t.Errorf("expiring (default 720h): %d %+v", code, ans)
	}
	if v, ok := l.soonestSeconds(); !ok || v < 1800*86400 || v > 1830*86400 {
		t.Errorf("soonest metric %v %v", v, ok)
	}
	if code, ans := l.expiring("?within=45000h"); code != 200 || ans.Total != 1 || ans.Certificates[0].EnrollmentID != a.udid || ans.Certificates[0].Device == nil || ans.Certificates[0].Device.Serial != "C02AAA" {
		t.Errorf("expiring within 45000h: %d %+v", code, ans)
	}

	// a Mac whose certificate lives one day (the server runs with a short lifetime: this is how a test makes a near-expiry certificate), and one that was issued but never used
	l.cfg.SCEPValidityDays = 1
	l.cfg.Metrics = metrics.New("test")
	l.restart()
	b := &fakeDevice{udid: "BBBBBBBB-0000-4000-8000-000000000002", serial: "C02BBB"}
	l.identify(b)
	near(t, "the one-day certificate", b.cert.NotAfter, 1, time.Hour)
	l.enrollWithIdentity(b)
	l.identify(&fakeDevice{udid: "CCCCCCCC-0000-4000-8000-000000000003"}) // never checks in
	code, ans := l.expiring("")
	if code != 200 || ans.Total != 1 || ans.Certificates[0].EnrollmentID != b.udid || ans.Certificates[0].Expired || ans.Certificates[0].ExpiresInSeconds < 23*3600 || ans.Certificates[0].Device == nil || ans.Certificates[0].Device.Serial != "C02BBB" {
		t.Errorf("expiring with a one-day certificate: %d %+v", code, ans)
	}
	if v, ok := l.soonestSeconds(); !ok || v < 23*3600 || v > 25*3600 {
		t.Errorf("soonest metric with a one-day certificate: %v %v", v, ok)
	}
	if code, ans := l.expiring("?within=45000h&limit=1"); code != 200 || ans.Total != 2 || len(ans.Certificates) != 1 || ans.Certificates[0].EnrollmentID != b.udid {
		t.Errorf("limit: %d %+v", code, ans)
	}
	// the device list carries the certificate too
	code, body, _ := l.do("GET", "/v1/devices", "", true)
	if code != 200 || strings.Count(body, `"identity_certificate"`) != 2 {
		t.Errorf("device list: %d %.300s", code, body)
	}

	// renewal: the Mac is sent a new enrollment profile, gets a new identity and enrolls with it; the server accepts it and from then on reports the new certificate
	l.cfg.SCEPValidityDays = 400
	l.cfg.Metrics = metrics.New("test")
	l.restart()
	oldCert := b.cert
	oldIdentity := *b
	l.identify(b)
	if b.cert.SerialNumber.Cmp(oldCert.SerialNumber) == 0 {
		t.Fatal("the renewal gave the same certificate")
	}
	l.enrollWithIdentity(b)
	if na, ok := l.deviceCert(b.udid); !ok || na.Sub(b.cert.NotAfter).Abs() > time.Second {
		t.Errorf("after renewal the device record says %v (present %v), the new certificate says %v", na, ok, b.cert.NotAfter)
	}
	near(t, "the renewed certificate", b.cert.NotAfter, 400, 2*24*time.Hour)
	// nothing revoked the old certificate: a device that has not switched yet keeps working until it expires
	if code, body := l.checkin(&oldIdentity, oldIdentity.tokenUpdate()); code != 200 {
		t.Errorf("the old certificate after the renewal: %d %s", code, body)
	}
	if code, ans := l.expiring(""); code != 200 || ans.Total != 0 {
		t.Errorf("expiring after renewal (the old certificate was replaced): %d %+v", code, ans)
	}
	if v, ok := l.soonestSeconds(); !ok || v < 399*86400 || v > 401*86400 {
		t.Errorf("soonest metric after renewal: %v %v", v, ok)
	}

	// A certificate is tied to a device when the device presents it in an Authenticate. A device that got a new identity and goes on with a TokenUpdate (no Authenticate) is refused: renewal
	// has to reach Authenticate, which is what a re-sent enrollment profile does. Whether a real Mac sends one is unverified (docs/operations.md).
	a2 := *a
	l.identify(&a2)
	if code, _ := l.checkin(&a2, a2.tokenUpdate()); code == 200 {
		t.Error("a new identity that was never presented in an Authenticate was accepted")
	}
	if code, b := l.checkin(&a2, a2.authenticate()); code != 200 {
		t.Errorf("Authenticate with the new identity: %d %s", code, b)
	}
	if code, b := l.checkin(&a2, a2.tokenUpdate()); code != 200 {
		t.Errorf("TokenUpdate after it: %d %s", code, b)
	}

	// the API wants its key and the right questions
	if code, _, _ := l.do("GET", "/v1/certificates/expiring", "", false); code != 401 {
		t.Errorf("without a key: %d", code)
	}
	if code, _, _ := l.do("POST", "/v1/certificates/expiring", "", true); code != 405 {
		t.Errorf("POST: %d", code)
	}
	for _, q := range []string{"?within=soon", "?within=0s", "?within=-5h", "?within=999999h", "?limit=0", "?limit=5000", "?limit=x"} {
		if code, _ := l.expiring(q); code != 400 {
			t.Errorf("%s: %d, want 400", q, code)
		}
	}

	// a deleted device is not reported
	if code, _, _ := l.do("DELETE", "/v1/devices/"+b.udid, "", true); code != 204 {
		t.Fatalf("delete: %d", code)
	}
	if code, ans := l.expiring("?within=45000h"); code != 200 || ans.Total != 1 || ans.Certificates[0].EnrollmentID != a.udid {
		t.Errorf("expiring after deleting B: %d %+v", code, ans)
	}
}

// The APNs token of an enrollment can be read and cleared through the API; a cleared token stays cleared until the device sends a new one.
func TestPushTokenAPI(t *testing.T) {
	l := newLifecycle(t, "fleetcore_pushtoken_test")
	l.cfg.EnrollAuthorize = nil
	l.cfg.PushURL = "https://127.0.0.1:9"
	l.restart()
	if code, b, _ := l.do("PUT", "/v1/pushcert", string(newPushCert(t, "com.apple.mgmt.External.pushtoken", time.Now().Add(24*time.Hour))), true); code != 200 {
		t.Fatalf("push certificate: %d %s", code, b)
	}
	d := &fakeDevice{udid: "DDDDDDDD-0000-4000-8000-000000000004", serial: "C02DDD"}
	l.identify(d)
	l.enrollWithIdentity(d)

	path := "/v1/enrollments/" + d.udid + "/push-token"
	type state struct {
		HasToken bool   `json:"has_token"`
		Token    string `json:"token"`
		Stale    bool   `json:"stale"`
		Topic    string `json:"topic"`
	}
	read := func() state {
		code, b, _ := l.do("GET", path, "", true)
		var s state
		if code != 200 || json.Unmarshal([]byte(b), &s) != nil {
			t.Fatalf("GET %s: %d %s", path, code, b)
		}
		if strings.Contains(b, "magic") || strings.Contains(b, "AAECAwQFBgcICQoLDA0ODxAREhMUFRYXGBkaGxwdHh8") || strings.Contains(b, "000102030405060708090a0b0c0d0e0f1011") {
			t.Errorf("the response leaks the token or the push magic: %s", b)
		}
		return s
	}
	if s := read(); !s.HasToken || s.Token != "00010203" || s.Stale || s.Topic != "com.apple.mgmt.External.pushtoken" {
		t.Errorf("fresh: %+v", s)
	}
	if code, _, _ := l.do("GET", path, "", false); code != 401 {
		t.Errorf("without a key: %d", code)
	}
	if code, _, _ := l.do("DELETE", path, "", false); code != 401 {
		t.Errorf("DELETE without a key: %d", code)
	}
	if code, _, _ := l.do("GET", "/v1/enrollments/NOPE/push-token", "", true); code != 404 {
		t.Errorf("unknown: %d", code)
	}
	if code, _, _ := l.do("DELETE", "/v1/enrollments/NOPE/push-token", "", true); code != 404 {
		t.Errorf("DELETE unknown: %d", code)
	}
	if code, b, _ := l.do("DELETE", path, "", true); code != 204 {
		t.Fatalf("DELETE: %d %s", code, b)
	}
	if s := read(); s.HasToken || s.Token != "" {
		t.Errorf("after clearing: %+v", s)
	}
	if code, b, _ := l.do("GET", "/v1/enrollments/"+d.udid, "", true); code != 200 || !strings.Contains(b, `"enabled":true`) {
		t.Errorf("the enrollment after clearing: %d %s", code, b)
	}
	// the device's next TokenUpdate brings the token back
	l.enrollWithIdentity(d)
	if s := read(); !s.HasToken || s.Token != "00010203" {
		t.Errorf("after a new TokenUpdate: %+v", s)
	}
}
