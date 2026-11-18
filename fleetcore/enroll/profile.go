// Package enroll builds the enrollment profile a device installs to enroll in a fleetcore server: a SCEP payload that gets the device its identity certificate, and an MDM payload that
// points it at the server. fleetcore serves it itself (no separate web service), with a fresh one-use SCEP challenge in every copy.
package enroll

import (
	"context"
	"crypto/rand"
	"errors"
	"fmt"
	"net/http"
	"net/url"
	"strings"

	"github.com/micromdm/plist"
)

// Options describe the profile.
type Options struct {
	Organization string
	// Identifier is the profile's PayloadIdentifier (reverse-DNS), for example "com.example.mdm.enroll".
	Identifier string
	// ServerURL is where devices send MDM commands and check-ins (https://host/mdm).
	ServerURL string
	// CheckInURL is a separate check-in endpoint (https://host/checkin); empty to use ServerURL for both.
	CheckInURL string
	// SCEPURL is where the device asks for its identity (https://host/scep).
	SCEPURL string
	// Topic is the APNs topic of the push certificate (com.apple.mgmt.External.<uuid>). Leave it empty and set TopicFrom to read it when a profile is made.
	Topic string
	// TopicFrom reads the topic when a profile is made, so a push certificate uploaded while the server runs takes effect at once. It returns "" when there is no push certificate yet.
	TopicFrom func(ctx context.Context) (string, error)
	// URLParams are added to the query of the check-in and command URLs in the profile, so every request of the enrolled device carries them back (an invite token, for example).
	URLParams map[string]string
	// SignMessage makes the device sign every request (Mdm-Signature header); use it when TLS is terminated in front of the server and the client certificate does not reach it.
	SignMessage bool
	// ACMEDirectoryURL, if set, makes the device get its identity by ACME with hardware attestation (a key that never leaves the device, proven by a certificate chain from Apple)
	// instead of SCEP. It needs iOS 16, iPadOS 16, macOS 13.1 or later.
	ACMEDirectoryURL string
	// RemovalDisallowed stops the person removing the profile on a supervised device.
	RemovalDisallowed bool
	// BYOD makes a User Enrollment profile (account-driven enrollment of a personal device): the organization manages only its own data. ManagedAppleID is the person's Managed Apple
	// Account and SubjectCN the name the device's identity certificate carries (a UDID is not available on User Enrollment).
	BYOD           bool
	ManagedAppleID string
	SubjectCN      string
}

// ErrNoTopic is returned when there is no push certificate yet, so no APNs topic to put in a profile.
var ErrNoTopic = errors.New("there is no push certificate yet: upload one with PUT /v1/pushcert")

// Resolve fills in the topic from TopicFrom when Topic is empty.
func (o Options) Resolve(ctx context.Context) (Options, error) {
	if o.Topic == "" && o.TopicFrom != nil {
		t, err := o.TopicFrom(ctx)
		if err != nil {
			return o, err
		}
		if t == "" {
			return o, ErrNoTopic
		}
		o.Topic = t
	}
	return o, nil
}

type paramsKey struct{}

// WithURLParams returns a context whose enrollment profiles carry the parameters (see Options.URLParams); the profile handler reads them from the request's context.
func WithURLParams(ctx context.Context, p map[string]string) context.Context {
	return context.WithValue(ctx, paramsKey{}, p)
}

// URLParamsFrom returns the parameters WithURLParams put in the context.
func URLParamsFrom(ctx context.Context) map[string]string {
	p, _ := ctx.Value(paramsKey{}).(map[string]string)
	return p
}

func addParams(raw string, p map[string]string) (string, error) {
	if len(p) == 0 || raw == "" {
		return raw, nil
	}
	u, err := url.Parse(raw)
	if err != nil {
		return "", err
	}
	q := u.Query()
	for k, v := range p {
		q.Set(k, v)
	}
	u.RawQuery = q.Encode()
	return u.String(), nil
}

// Build returns the profile as an XML property list, with the SCEP challenge in it.
func Build(o Options, challenge string) ([]byte, error) {
	var err error
	if o.ServerURL, err = addParams(o.ServerURL, o.URLParams); err != nil {
		return nil, err
	}
	if o.CheckInURL, err = addParams(o.CheckInURL, o.URLParams); err != nil {
		return nil, err
	}
	if o.Identifier == "" || o.ServerURL == "" || o.SCEPURL == "" || o.Topic == "" {
		return nil, fmt.Errorf("an enrollment profile needs an identifier, a server URL, a SCEP URL and a push topic")
	}
	org := o.Organization
	if org == "" {
		org = "Device Management"
	}
	scepUUID := uuid()
	cn := "%HardwareUUID%"
	if o.SubjectCN != "" {
		cn = o.SubjectCN
	}
	mdm := map[string]interface{}{
		"PayloadType":             "com.apple.mdm",
		"PayloadVersion":          1,
		"PayloadIdentifier":       o.Identifier + ".mdm",
		"PayloadUUID":             uuid(),
		"PayloadDisplayName":      "Device management",
		"AccessRights":            8191,
		"CheckOutWhenRemoved":     true,
		"IdentityCertificateUUID": scepUUID,
		"ServerURL":               o.ServerURL,
		"SignMessage":             o.SignMessage,
		"Topic":                   o.Topic,
		"ServerCapabilities":      []string{"com.apple.mdm.per-user-connections", "com.apple.mdm.bootstraptoken", "com.apple.mdm.token"},
	}
	if o.CheckInURL != "" {
		mdm["CheckInURL"] = o.CheckInURL
	}
	if o.BYOD {
		if o.ManagedAppleID == "" || o.SubjectCN == "" {
			return nil, fmt.Errorf("a User Enrollment profile needs the person's Managed Apple Account and a name for the identity certificate")
		}
		delete(mdm, "AccessRights") // User Enrollment grants no rights over the device
		mdm["EnrollmentMode"] = "BYOD"
		mdm["AssignedManagedAppleID"] = o.ManagedAppleID
	}
	scep := map[string]interface{}{
		"PayloadType":        "com.apple.security.scep",
		"PayloadVersion":     1,
		"PayloadIdentifier":  o.Identifier + ".scep",
		"PayloadUUID":        scepUUID,
		"PayloadDisplayName": "Device identity",
		"PayloadContent": map[string]interface{}{
			"URL":        o.SCEPURL,
			"Name":       "Device Management Identity",
			"Subject":    [][][]string{{{"O", org}}, {{"CN", cn}}},
			"Challenge":  challenge,
			"Key Type":   "RSA",
			"Keysize":    2048,
			"Key Usage":  5, // signing and encryption
			"Retries":    3,
			"RetryDelay": 10,
		},
	}
	root := map[string]interface{}{
		"PayloadType":         "Configuration",
		"PayloadVersion":      1,
		"PayloadIdentifier":   o.Identifier,
		"PayloadUUID":         uuid(),
		"PayloadDisplayName":  org + " Device Management",
		"PayloadDescription":  "Enrolls this device in " + org + " device management.",
		"PayloadOrganization": org,
		"PayloadContent":      []interface{}{scep, mdm},
	}
	if o.ACMEDirectoryURL != "" {
		// The identity is made by ACME with attestation; the profile has no challenge to carry.
		scep = map[string]interface{}{
			"PayloadType":        "com.apple.security.acme",
			"PayloadVersion":     1,
			"PayloadIdentifier":  o.Identifier + ".acme",
			"PayloadUUID":        scepUUID,
			"PayloadDisplayName": "Device identity",
			"DirectoryURL":       o.ACMEDirectoryURL,
			"ClientIdentifier":   uuid(),
			"KeyType":            "ECSECPrimeRandom",
			"KeySize":            384,
			"HardwareBound":      true,
			"Attest":             true,
			"UsageFlags":         1,
			"Subject":            [][][]string{{{"O", org}}, {{"CN", cn}}},
		}
		root["PayloadContent"] = []interface{}{scep, mdm}
	}
	if o.RemovalDisallowed {
		root["PayloadRemovalDisallowed"] = true
	}
	return plist.MarshalIndent(root, "  ")
}

// ChallengeSource makes one-use challenge passwords (the CA's challenge store).
type ChallengeSource interface {
	SCEPChallenge() (string, error)
}

// Handler serves the profile. Every request makes a new one-use challenge, so the link can be shared without sharing a standing secret; put the access policy in front of it (a code, an invite)
// as the deployment needs.
func Handler(o Options, challenges ChallengeSource, authorize func(*http.Request) error) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodGet && r.Method != http.MethodPost {
			http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
			return
		}
		if authorize != nil {
			if err := authorize(r); err != nil {
				http.Error(w, err.Error(), http.StatusForbidden)
				return
			}
		}
		pw, err := challenges.SCEPChallenge()
		if err != nil {
			http.Error(w, "could not make a challenge", http.StatusInternalServerError)
			return
		}
		po, err := o.Resolve(r.Context())
		if err == nil {
			po.URLParams = URLParamsFrom(r.Context())
		}
		var body []byte
		if err == nil {
			body, err = Build(po, pw)
		}
		if err != nil {
			http.Error(w, err.Error(), http.StatusServiceUnavailable)
			return
		}
		w.Header().Set("Content-Type", "application/x-apple-aspen-config")
		w.Header().Set("Content-Disposition", `attachment; filename="enroll.mobileconfig"`)
		w.Header().Set("Cache-Control", "no-store")
		_, _ = w.Write(body)
	})
}

func uuid() string {
	b := make([]byte, 16)
	_, _ = rand.Read(b)
	b[6] = (b[6] & 0x0f) | 0x40
	b[8] = (b[8] & 0x3f) | 0x80
	return strings.ToUpper(fmt.Sprintf("%x-%x-%x-%x-%x", b[0:4], b[4:6], b[6:8], b[8:10], b[10:]))
}
