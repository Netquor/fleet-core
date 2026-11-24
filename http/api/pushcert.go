package api

import (
	"bytes"
	"crypto/tls"
	"crypto/x509"
	"encoding/pem"
	"errors"
	"fmt"
	"io"
	"net/http"
	"strings"
	"time"

	"github.com/micromdm/nanolib/log"
	"github.com/micromdm/nanolib/log/ctxlog"
	"github.com/netquor/fleetcore/cryptoutil"
	"github.com/netquor/fleetcore/storage"
)

// PushCertResponseJson describes a stored APNs push certificate. The private key is never part of it.
type PushCertResponseJson struct {
	// Topic is the "topic" (UID attribute) of the certificate; enrollment profiles carry it.
	Topic string `json:"topic"`
	// NotAfter is when the certificate expires.
	NotAfter time.Time `json:"not_after"`
	// Subject is the certificate's subject, for example "UID=com.apple.mgmt.External.x,CN=APSP:x".
	Subject string `json:"subject"`
}

// ErrorResponseJson is the error body of the management API.
type ErrorResponseJson struct {
	Error string `json:"error"`
}

func pushCertResponse(pemCert []byte) (*PushCertResponseJson, error) {
	cert, err := cryptoutil.DecodePEMCertificate(pemCert)
	if err != nil {
		return nil, err
	}
	topic, err := cryptoutil.TopicFromCert(cert)
	if err != nil {
		return nil, err
	}
	return &PushCertResponseJson{Topic: topic, NotAfter: cert.NotAfter, Subject: subjectString(cert)}, nil
}

var subjectNames = map[string]string{"2.5.4.3": "CN", "2.5.4.6": "C", "2.5.4.7": "L", "2.5.4.8": "ST", "2.5.4.10": "O", "2.5.4.11": "OU", "0.9.2342.19200300.100.1.1": "UID"}

// subjectString writes the subject in the order the certificate has it, with the names people know: Go's own String shows an attribute it has no name for (Apple's UID) as
// hex of its DER, which says nothing.
func subjectString(cert *x509.Certificate) string {
	var parts []string
	for _, atv := range cert.Subject.Names { // every attribute of a parsed certificate, in the order it has them
		name, ok := subjectNames[atv.Type.String()]
		if !ok {
			name = atv.Type.String()
		}
		parts = append(parts, fmt.Sprintf("%s=%v", name, atv.Value))
	}
	return strings.Join(parts, ",")
}

// pushCertFor finds the certificate the "topic" query parameter names, or the active one (the one stored last) without it. nil when there is none.
func pushCertFor(r *http.Request, store storage.PushCertManager) (*storage.PushCertInfo, error) {
	if topic := r.URL.Query().Get("topic"); topic != "" {
		return store.PushCertInfo(r.Context(), topic)
	}
	return store.ActivePushCert(r.Context())
}

// NewRetrievePushCertHandler returns the topic, expiry and subject of a stored APNs push certificate: the one named by the optional "topic" query parameter, else the active one
// (the one stored last). It answers 404 when there is none. The key is never returned.
// Example: GET /v1/pushcert
func NewRetrievePushCertHandler(store storage.PushCertManager, logger log.Logger) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		logger := ctxlog.Logger(r.Context(), logger)
		info, err := pushCertFor(r, store)
		if err != nil {
			logAndWriteJSONError(logger, w, "retrieve push cert", err, http.StatusInternalServerError)
			return
		}
		if info == nil {
			logAndWriteJSONError(logger, w, "retrieve push cert", errors.New("no push certificate is stored"), http.StatusNotFound)
			return
		}
		out, err := pushCertResponse(info.CertPEM)
		if err != nil {
			logAndWriteJSONError(logger, w, "decode and parse push cert", err, http.StatusInternalServerError)
			return
		}
		writeJSON(w, out, http.StatusOK, logger)
	}
}

// NewDeletePushCertHandler removes a push certificate and its key: the one named by the optional "topic" query parameter, else the active one. It answers 204 whether or not there was
// one. Devices enrolled under that topic cannot be pushed to until a certificate for it is uploaded again.
func NewDeletePushCertHandler(store storage.PushCertManager, logger log.Logger) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		logger := ctxlog.Logger(r.Context(), logger)
		info, err := pushCertFor(r, store)
		if err != nil {
			logAndWriteJSONError(logger, w, "find push cert", err, http.StatusInternalServerError)
			return
		}
		if info != nil {
			if _, err := store.DeletePushCert(r.Context(), info.Topic); err != nil {
				logAndWriteJSONError(logger, w, "delete push cert", err, http.StatusInternalServerError)
				return
			}
			logger.Info("msg", "deleted push cert", "topic", info.Topic)
		}
		w.WriteHeader(http.StatusNoContent)
	}
}

// readPEMCertAndKey reads a PEM-encoded certificate and non-encrypted
// private key from input bytes and returns the separate PEM certificate
// and private key in cert and key respectively.
func readPEMCertAndKey(input []byte) (cert []byte, key []byte, err error) {
	// if the PEM blocks are mushed together with no newline then add one
	input = bytes.ReplaceAll(input, []byte("----------"), []byte("-----\n-----"))
	var block *pem.Block
	for {
		block, input = pem.Decode(input)
		if block == nil {
			break
		}
		if block.Type == "CERTIFICATE" {
			cert = pem.EncodeToMemory(block)
		} else if block.Type == "PRIVATE KEY" || strings.HasSuffix(block.Type, " PRIVATE KEY") {
			if x509.IsEncryptedPEMBlock(block) {
				err = errors.New("private key PEM appears to be encrypted")
				break
			}
			key = pem.EncodeToMemory(block)
		} else {
			err = fmt.Errorf("unrecognized PEM type: %q", block.Type)
			break
		}
	}
	return
}

// NewStorePushCertHandler reads a PEM-encoded certificate and private
// key from the HTTP body and saves it to storage. A certificate for a topic that is
// already stored replaces it; one for a new topic becomes the active one. The topic is
// in effect at once: enrollment profiles carry it from the next request. This effectively
// enables us to do something like:
// `% cat push.pem push.key | curl -T - http://example.com:9001/v1/pushcert` to
// upload our MDM APNs push cert.
func NewStorePushCertHandler(storage storage.PushCertStorer, logger log.Logger) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		logger := ctxlog.Logger(r.Context(), logger)

		// read the body of the request
		b, err := io.ReadAll(http.MaxBytesReader(w, r.Body, 1<<20))
		if err != nil {
			status := 0
			var tooBig *http.MaxBytesError
			if errors.As(err, &tooBig) {
				status = http.StatusRequestEntityTooLarge
			}
			logAndWriteJSONError(logger, w, "reading body", err, status)
			return
		}

		// parse for the two separate cert and key PEM blocks
		certPEM, keyPEM, err := readPEMCertAndKey(b)
		if err != nil {
			logAndWriteJSONError(logger, w, "reading PEM cert and key", err, http.StatusBadRequest)
			return
		}

		// sanity check the provided cert and key to make sure they're usable as a pair.
		_, err = tls.X509KeyPair(certPEM, keyPEM)
		if err != nil {
			logAndWriteJSONError(logger, w, "parse X509 key pair", err, http.StatusBadRequest)
			return
		}

		// parse the certificate (to get the data out of it)
		cert, err := cryptoutil.DecodePEMCertificate(certPEM)
		if err != nil {
			logAndWriteJSONError(logger, w, "decode PEM cert", err, http.StatusBadRequest)
			return
		}

		// An expired certificate would become the active one (its topic goes into every new enrollment profile) and Apple would refuse every push made with it.
		if now := time.Now(); now.After(cert.NotAfter) {
			logAndWriteJSONError(logger, w, "check push cert", fmt.Errorf("the certificate expired on %s: renew it in the Apple Push Certificates Portal and upload the new one", cert.NotAfter.UTC().Format(time.RFC3339)), http.StatusBadRequest)
			return
		} else if now.Add(10 * time.Minute).Before(cert.NotBefore) { // a little leeway for clocks that differ
			logAndWriteJSONError(logger, w, "check push cert", fmt.Errorf("the certificate is not valid before %s", cert.NotBefore.UTC().Format(time.RFC3339)), http.StatusBadRequest)
			return
		}

		// get the topic from the certificate
		topic, err := cryptoutil.TopicFromCert(cert)
		if err != nil {
			logAndWriteJSONError(logger, w, "topic from cert", err, http.StatusBadRequest)
			return
		}

		// store the push cert and key
		err = storage.StorePushCert(r.Context(), certPEM, keyPEM)
		if err != nil {
			logAndWriteJSONError(logger, w, "store push cert", err, 0)
			return
		}

		// debug log our success
		logger.Debug("msg", "stored push cert", "topic", topic)

		// JSON API response
		out := &PushCertResponseJson{
			Topic:    topic,
			NotAfter: cert.NotAfter,
			Subject:  subjectString(cert),
		}

		writeJSON(w, out, http.StatusOK, logger)
	}
}
