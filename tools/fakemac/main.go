// fakemac plays a Mac against a real fleetcore: it downloads the enrollment profile, gets its identity from the SCEP service, enrolls with signed check-ins
// (Authenticate, TokenUpdate, and a user channel when asked), then polls for commands and answers them with canned results until told to stop.
// It exists so a whole stack (fleetcore, the Fleet API, the gateway) can be proven without hardware. Nothing here is Apple's: pushes never arrive, so the
// device polls on its own.
//
//	fakemac -base http://127.0.0.1:9000 [-asis] -code CODE | -profile URL [-udid U] [-serial S] [-user] [-expect-expiry-within 48h]
//
// Standard input is the control: "poll" polls once and prints how many commands it answered, "checkout" sends CheckOut and stops polling, "idle" polls once, "quit" exits.
// "identity" prints the identity certificate in use, and "renew" does what a Mac does when it is sent a fresh enrollment profile: it downloads the profile again, gets a new identity
// from SCEP and enrolls with it (Authenticate, TokenUpdate). Everything it does is printed as one line.
//
// The server decides how long an identity certificate lives (FLEETCORE_SCEP_VALIDITY_DAYS), so a Mac with a near-expiry certificate is made by running the server with a short lifetime
// (1 day); -expect-expiry-within makes fakemac stop with an error unless the certificate it was given expires that soon, so a test fails rather than passes by accident.
// What a real Mac does with a re-sent profile is not tested here: only the server's side of it.
package main

import (
	"bufio"
	"bytes"
	"context"
	"crypto/rand"
	"crypto/rsa"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"flag"
	"fmt"
	"io"
	"math/big"
	"net/http"
	"net/url"
	"os"
	"strings"
	"time"

	kitlog "github.com/go-kit/kit/log"
	"github.com/micromdm/plist"
	scepclient "github.com/micromdm/scep/v2/client"
	"github.com/micromdm/scep/v2/cryptoutil/x509util"
	"github.com/smallstep/pkcs7"
	"github.com/smallstep/scep"
)

func main() {
	base := flag.String("base", "", "fleetcore base URL (the profile's own addresses are used unless -rewrite is set)")
	code := flag.String("code", "", "enrollment code for GET /enroll")
	profileURL := flag.String("profile", "", "download the profile from this full URL instead of <base>/enroll (the Fleet API's invite link, for example)")
	asis := flag.Bool("asis", false, "use the profile's own SCEP and server addresses (a gateway that serves a tenant under a path prefix) instead of -base plus their paths")
	udid := flag.String("udid", "", "device UDID (random when empty)")
	serial := flag.String("serial", "", "serial number (random when empty)")
	user := flag.Bool("user", false, "also enroll a user channel")
	supervised := flag.Bool("supervised", false, "report IsSupervised=true, and act as a declarative management client: on each poll compare the server's declaration token, fetch what changed and send a status report")
	expectWithin := flag.Duration("expect-expiry-within", 0, "stop with an error unless the identity certificate expires within this long (0: no check); each certificate is checked, a renewed one too")
	nopoll := flag.Bool("nopoll", false, "do not poll on a timer: only when a \"poll\" line arrives on standard input")
	flag.Parse()
	if *base == "" {
		fatal("-base is required")
	}
	if *udid == "" {
		*udid = strings.ToUpper(randHex(4) + "-" + randHex(2) + "-" + randHex(2) + "-" + randHex(2) + "-" + randHex(6))
	}
	if *serial == "" {
		*serial = "C02" + strings.ToUpper(randHex(4))
	}
	ctx := context.Background()
	httpc := &http.Client{Timeout: 20 * time.Second, Transport: &http.Transport{TLSClientConfig: &tls.Config{InsecureSkipVerify: true}}}
	http.DefaultTransport = httpc.Transport

	// 1. the profile (downloaded again on a renewal: each one carries a new SCEP challenge)
	u := *base + "/enroll"
	if *code != "" {
		u += "?code=" + url.QueryEscape(*code)
	}
	if *profileURL != "" {
		u = *profileURL
	}
	loadProfile := func() (scepURL, challenge, serverURL, topic string) {
		resp, err := httpc.Get(u)
		if err != nil {
			fatal("profile: " + err.Error())
		}
		body, _ := io.ReadAll(resp.Body)
		resp.Body.Close()
		if resp.StatusCode != 200 {
			fatal(fmt.Sprintf("profile: %d %s", resp.StatusCode, strings.TrimSpace(string(body))))
		}
		var prof struct{ PayloadContent []map[string]interface{} }
		if err := plist.Unmarshal(body, &prof); err != nil {
			fatal("profile: " + err.Error())
		}
		for _, p := range prof.PayloadContent {
			switch p["PayloadType"] {
			case "com.apple.security.scep":
				c := p["PayloadContent"].(map[string]interface{})
				scepURL, _ = c["URL"].(string)
				challenge, _ = c["Challenge"].(string)
			case "com.apple.mdm":
				serverURL, _ = p["ServerURL"].(string)
				topic, _ = p["Topic"].(string)
			}
		}
		if scepURL == "" || serverURL == "" || challenge == "" {
			fatal("the profile has no SCEP or MDM payload")
		}
		return scepURL, challenge, serverURL, topic
	}
	scepURL, challenge, serverURL, topic := loadProfile()
	out("profile", "topic="+topic, "server_url="+serverURL, "scep_url="+scepURL)

	// 2. the identity. The profile's addresses are the public ones; this talks to the base it was given.
	key, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		fatal(err.Error())
	}
	scepTo := *base + "/scep"
	if *asis {
		scepTo = scepURL
	}
	cert, err := scepEnroll(ctx, scepTo, challenge, *udid, key)
	if err != nil {
		fatal("scep: " + err.Error())
	}
	identityLine := func() {
		out("identity", "cn="+cert.Subject.CommonName, "serial="+cert.SerialNumber.String(), "not_after="+cert.NotAfter.UTC().Format(time.RFC3339), fmt.Sprintf("expires_in=%ds", int64(time.Until(cert.NotAfter)/time.Second)))
		if *expectWithin > 0 && time.Until(cert.NotAfter) > *expectWithin {
			fatal(fmt.Sprintf("the identity certificate expires at %s, which is not within %s: run the server with a shorter FLEETCORE_SCEP_VALIDITY_DAYS", cert.NotAfter.UTC().Format(time.RFC3339), *expectWithin))
		}
	}
	identityLine()

	su, _ := url.Parse(serverURL)
	target := *base + su.EscapedPath()
	if su.RawQuery != "" {
		target += "?" + su.RawQuery
	}
	if *asis {
		target = serverURL
	}
	post := func(checkin bool, body string) (int, []byte) {
		sd, err := pkcs7.NewSignedData([]byte(body))
		if err != nil {
			fatal(err.Error())
		}
		if err := sd.AddSigner(cert, key, pkcs7.SignerInfoConfig{}); err != nil {
			fatal(err.Error())
		}
		sd.Detach()
		sig, _ := sd.Finish()
		req, _ := http.NewRequest("PUT", target, strings.NewReader(body))
		if checkin {
			req.Header.Set("Content-Type", "application/x-apple-aspen-mdm-checkin")
		} else {
			req.Header.Set("Content-Type", "application/x-apple-aspen-mdm")
		}
		req.Header.Set("Mdm-Signature", base64.StdEncoding.EncodeToString(sig))
		r, err := httpc.Do(req)
		if err != nil {
			fatal(err.Error())
		}
		defer r.Body.Close()
		b, _ := io.ReadAll(r.Body)
		return r.StatusCode, b
	}

	// 3. enroll
	const userID, userGUID = "user-1", "9D4F0B3A-0000-4000-8000-00000000AAAA"
	enrollID := *udid
	steps := []struct{ name, msg string }{
		{"Authenticate", dict(`<key>BuildVersion</key><string>24A335</string><key>MessageType</key><string>Authenticate</string><key>OSVersion</key><string>15.0</string><key>ProductName</key><string>Mac15,6</string><key>SerialNumber</key><string>` + *serial + `</string><key>Topic</key><string>` + topic + `</string><key>UDID</key><string>` + *udid + `</string><key>DeviceName</key><string>fakemac</string>`)},
		{"TokenUpdate", dict(`<key>AwaitingConfiguration</key><false/><key>MessageType</key><string>TokenUpdate</string><key>PushMagic</key><string>magic-` + *udid + `</string><key>Token</key><data>` + base64.StdEncoding.EncodeToString([]byte(randHex(16))) + `</data><key>Topic</key><string>` + topic + `</string><key>UDID</key><string>` + *udid + `</string>`)},
	}
	if *user {
		steps = append(steps, struct{ name, msg string }{"TokenUpdate(user)", dict(`<key>MessageType</key><string>TokenUpdate</string><key>NotOnConsole</key><false/><key>PushMagic</key><string>magic-user</string><key>Token</key><data>` + base64.StdEncoding.EncodeToString([]byte(randHex(16))) + `</data><key>Topic</key><string>` + topic + `</string><key>UDID</key><string>` + *udid + `</string><key>UserID</key><string>` + userGUID + `</string><key>UserLongName</key><string>Fake User</string><key>UserShortName</key><string>fake</string>`)})
	}
	for _, s := range steps {
		c, b := post(true, s.msg)
		out("checkin", s.name, fmt.Sprintf("status=%d", c))
		if c != 200 {
			fatal(fmt.Sprintf("%s: %d %s", s.name, c, strings.TrimSpace(string(b))))
		}
	}
	_ = enrollID
	out("ready", "udid="+*udid, "serial="+*serial)

	// 4. poll and answer
	poll := func(userChannel bool) int {
		extra := ""
		if userChannel {
			extra = `<key>UserID</key><string>` + userGUID + `</string>`
		}
		answered := 0
		msg := dict(`<key>Status</key><string>Idle</string><key>UDID</key><string>` + *udid + `</string>` + extra)
		for i := 0; i < 20; i++ {
			c, b := post(false, msg)
			if c != 200 {
				out("poll", fmt.Sprintf("status=%d", c), strings.TrimSpace(string(b)))
				return answered
			}
			if len(bytes.TrimSpace(b)) == 0 {
				return answered
			}
			var cmd struct {
				CommandUUID string
				Command     struct{ RequestType string }
			}
			if err := plist.Unmarshal(b, &cmd); err != nil {
				out("poll", "undecodable command: "+err.Error())
				return answered
			}
			out("command", cmd.Command.RequestType, "uuid="+cmd.CommandUUID)
			ack := dict(`<key>CommandUUID</key><string>` + cmd.CommandUUID + `</string>` + result(cmd.Command.RequestType, *udid, *serial, *supervised) + `<key>Status</key><string>Acknowledged</string><key>UDID</key><string>` + *udid + `</string>` + extra)
			// the answer is also the next poll: the device reports and is handed the next command
			msg = ack
			answered++
		}
		return answered
	}
	// declarative management client: the server's token against the last one synced; on a change fetch the manifest and every declaration, then report them all valid and active
	lastToken := ""
	ddm := func() {
		if !*supervised {
			return
		}
		dm := func(endpoint, data string) (int, []byte) {
			extra := ""
			if data != "" {
				extra = `<key>Data</key><data>` + base64.StdEncoding.EncodeToString([]byte(data)) + `</data>`
			}
			return post(true, dict(`<key>MessageType</key><string>DeclarativeManagement</string><key>Endpoint</key><string>`+endpoint+`</string><key>UDID</key><string>`+*udid+`</string>`+extra))
		}
		c, b := dm("tokens", "")
		var tok struct {
			SyncTokens struct{ DeclarationsToken string }
		}
		if c != 200 || json.Unmarshal(b, &tok) != nil || tok.SyncTokens.DeclarationsToken == lastToken {
			return
		}
		c, b = dm("declaration-items", "")
		var man struct {
			Declarations      map[string][]struct{ Identifier, ServerToken string }
			DeclarationsToken string
		}
		if c != 200 || json.Unmarshal(b, &man) != nil {
			out("ddm", fmt.Sprintf("declaration-items status=%d", c))
			return
		}
		report := map[string][]map[string]any{}
		n := 0
		for group, list := range man.Declarations {
			kind := map[string]string{"Activations": "activation", "Configurations": "configuration", "Assets": "asset", "Management": "management"}[group]
			for _, d := range list {
				if c, b := dm("declaration/"+kind+"/"+d.Identifier, ""); c != 200 {
					out("ddm", fmt.Sprintf("declaration/%s/%s status=%d %s", kind, d.Identifier, c, strings.TrimSpace(string(b))))
					continue
				}
				n++
				report[strings.ToLower(group)] = append(report[strings.ToLower(group)], map[string]any{"identifier": d.Identifier, "server-token": d.ServerToken, "active": true, "valid": "valid"})
			}
		}
		st, _ := json.Marshal(map[string]any{"StatusItems": map[string]any{"management": map[string]any{"declarations": report}}})
		c, _ = dm("status", string(st))
		lastToken = man.DeclarationsToken
		out("ddm", fmt.Sprintf("synced=%d token=%s status_report=%d", n, lastToken, c))
	}
	in := bufio.NewScanner(os.Stdin)
	tick := time.NewTicker(1 * time.Second)
	lines := make(chan string)
	go func() {
		for in.Scan() {
			lines <- strings.TrimSpace(in.Text())
		}
		close(lines)
	}()
	for {
		select {
		case <-tick.C:
			if *nopoll {
				continue
			}
			poll(false)
			if *user {
				poll(true)
			}
			ddm()
		case l, ok := <-lines:
			if !ok || l == "quit" {
				return
			}
			if l == "poll" {
				n := poll(false)
				if *user {
					n += poll(true)
				}
				ddm()
				out("polled", fmt.Sprintf("answered=%d", n))
			}
			if l == "identity" {
				identityLine()
			}
			if l == "renew" {
				// A fresh profile has a new challenge; a new key and certificate replace the old ones for every request after it.
				scepURL2, challenge2, _, _ := loadProfile()
				scepTo2 := *base + "/scep"
				if *asis {
					scepTo2 = scepURL2
				}
				newKey, err := rsa.GenerateKey(rand.Reader, 2048)
				if err != nil {
					fatal(err.Error())
				}
				newCert, err := scepEnroll(ctx, scepTo2, challenge2, *udid, newKey)
				if err != nil {
					out("renew", "failed", "scep: "+err.Error())
					continue
				}
				oldCert, oldKey := cert, key
				cert, key = newCert, newKey
				identityLine()
				ok := true
				for _, s := range steps[:2] {
					c, b := post(true, s.msg)
					out("checkin", s.name, fmt.Sprintf("status=%d", c))
					if c != 200 {
						out("renew", "failed", s.name+": "+strings.TrimSpace(string(b)))
						ok = false
						break
					}
				}
				if !ok {
					cert, key = oldCert, oldKey
					continue
				}
				out("renew", "ok", "serial="+cert.SerialNumber.String())
			}
			if l == "checkout" {
				c, _ := post(true, dict(`<key>MessageType</key><string>CheckOut</string><key>Topic</key><string>`+topic+`</string><key>UDID</key><string>`+*udid+`</string>`))
				out("checkout", fmt.Sprintf("status=%d", c))
				return
			}
		}
	}
}

func scepEnroll(ctx context.Context, scepURL, challenge, cn string, key *rsa.PrivateKey) (*x509.Certificate, error) {
	csrDER, err := x509util.CreateCertificateRequest(rand.Reader, &x509util.CertificateRequest{
		CertificateRequest: x509.CertificateRequest{Subject: pkix.Name{CommonName: cn, Organization: []string{"fakemac"}}, SignatureAlgorithm: x509.SHA256WithRSA},
		ChallengePassword:  challenge,
	}, key)
	if err != nil {
		return nil, err
	}
	csr, err := x509.ParseCertificateRequest(csrDER)
	if err != nil {
		return nil, err
	}
	self := &x509.Certificate{SerialNumber: big.NewInt(1), Subject: csr.Subject, NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(time.Hour), KeyUsage: x509.KeyUsageDigitalSignature}
	selfDER, err := x509.CreateCertificate(rand.Reader, self, self, key.Public(), key)
	if err != nil {
		return nil, err
	}
	selfCert, _ := x509.ParseCertificate(selfDER)
	c, err := scepclient.New(scepURL, kitlog.NewNopLogger())
	if err != nil {
		return nil, err
	}
	caResp, n, err := c.GetCACert(ctx, "")
	if err != nil {
		return nil, err
	}
	var caCerts []*x509.Certificate
	if n > 1 {
		caCerts, err = scep.CACerts(caResp)
	} else {
		caCerts, err = x509.ParseCertificates(caResp)
	}
	if err != nil {
		return nil, err
	}
	msg, err := scep.NewCSRRequest(csr, &scep.PKIMessage{MessageType: scep.PKCSReq, Recipients: caCerts, SignerKey: key, SignerCert: selfCert, CSRReqMessage: &scep.CSRReqMessage{ChallengePassword: challenge}})
	if err != nil {
		return nil, err
	}
	raw, err := c.PKIOperation(ctx, msg.Raw)
	if err != nil {
		return nil, err
	}
	rm, err := scep.ParsePKIMessage(raw, scep.WithCACerts(caCerts))
	if err != nil {
		return nil, err
	}
	if rm.PKIStatus != scep.SUCCESS {
		return nil, fmt.Errorf("SCEP failed: %s", rm.FailInfo.String())
	}
	if err := rm.DecryptPKIEnvelope(selfCert, key); err != nil {
		return nil, err
	}
	return rm.CertRepMessage.Certificate, nil
}

func result(requestType, udid, serial string, supervised bool) string {
	switch requestType {
	case "DeviceInformation":
		return `<key>QueryResponses</key><dict><key>UDID</key><string>` + udid + `</string><key>SerialNumber</key><string>` + serial + `</string><key>DeviceName</key><string>fakemac</string><key>OSVersion</key><string>15.0</string><key>BuildVersion</key><string>24A335</string><key>ModelName</key><string>MacBook Pro</string><key>Model</key><string>Mac15,6</string><key>ProductName</key><string>Mac15,6</string><key>IsSupervised</key>` + map[bool]string{true: "<true/>", false: "<false/>"}[supervised] + `<key>AvailableDeviceCapacity</key><real>120.5</real><key>DeviceCapacity</key><real>494.4</real><key>BatteryLevel</key><real>0.9</real></dict>`
	case "SecurityInfo":
		return `<key>SecurityInfo</key><dict><key>FDE_Enabled</key><true/><key>FDE_HasPersonalRecoveryKey</key><false/><key>FirewallSettings</key><dict><key>FirewallEnabled</key><true/><key>BlockAllIncoming</key><false/><key>StealthMode</key><false/></dict><key>SystemIntegrityProtectionEnabled</key><true/><key>ManagementStatus</key><dict><key>EnrolledViaDEP</key><false/><key>IsUserEnrollment</key><false/><key>IsActivationLockManageable</key><false/></dict></dict>`
	case "ProfileList":
		return `<key>ProfileList</key><array/>`
	case "InstalledApplicationList":
		return `<key>InstalledApplicationList</key><array><dict><key>Identifier</key><string>com.apple.Safari</string><key>Name</key><string>Safari</string><key>ShortVersion</key><string>18.0</string></dict></array>`
	}
	return ""
}

func dict(inner string) string {
	return `<?xml version="1.0" encoding="UTF-8"?><!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd"><plist version="1.0"><dict>` + inner + `</dict></plist>`
}

func out(kind string, parts ...string) { fmt.Println(kind + " " + strings.Join(parts, " ")) }
func fatal(m string)                   { fmt.Fprintln(os.Stderr, "fakemac: "+m); os.Exit(1) }
func randHex(n int) string {
	b := make([]byte, n)
	_, _ = rand.Read(b)
	return hex.EncodeToString(b)
}
