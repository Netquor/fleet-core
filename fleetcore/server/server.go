// Package server puts a whole MDM server in one process: the fleetcore protocol service, a SCEP certificate authority, enrollment profiles, TLS, and the management API, all on one
// HTTP handler and one storage. It is what cmd/fleetcore runs; tests run it in-process.
package server

import (
	"context"
	"crypto/subtle"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"fmt"
	"net/http"
	"os"
	"strconv"
	"strings"
	"sync"
	"time"

	kitlog "github.com/go-kit/kit/log"
	"github.com/micromdm/nanodep/godep"
	nlhttp "github.com/micromdm/nanolib/http"
	"github.com/micromdm/nanolib/http/trace"
	"github.com/micromdm/nanolib/log"
	nanoapi "github.com/netquor/fleetcore/api"
	"github.com/netquor/fleetcore/certverify"
	"github.com/netquor/fleetcore/cryptoutil"
	"github.com/netquor/fleetcore/docstore"
	docmongo "github.com/netquor/fleetcore/docstore/mongo"
	"github.com/netquor/fleetcore/fleetcore/acme"
	"github.com/netquor/fleetcore/fleetcore/admin"
	"github.com/netquor/fleetcore/fleetcore/applicability"
	"github.com/netquor/fleetcore/fleetcore/blueprints"
	"github.com/netquor/fleetcore/fleetcore/byod"
	"github.com/netquor/fleetcore/fleetcore/commands"
	"github.com/netquor/fleetcore/fleetcore/ddm"
	"github.com/netquor/fleetcore/fleetcore/dep"
	"github.com/netquor/fleetcore/fleetcore/enroll"
	"github.com/netquor/fleetcore/fleetcore/enrolllink"
	"github.com/netquor/fleetcore/fleetcore/identity"
	"github.com/netquor/fleetcore/fleetcore/listing"
	"github.com/netquor/fleetcore/fleetcore/metrics"
	"github.com/netquor/fleetcore/fleetcore/osreleases"
	"github.com/netquor/fleetcore/fleetcore/outbox"
	"github.com/netquor/fleetcore/fleetcore/pki"
	"github.com/netquor/fleetcore/fleetcore/ratelimit"
	"github.com/netquor/fleetcore/fleetcore/relay"
	"github.com/netquor/fleetcore/fleetcore/schemas"
	"github.com/netquor/fleetcore/fleetcore/seal"
	"github.com/netquor/fleetcore/fleetcore/userauth"
	"github.com/netquor/fleetcore/fleetcore/vault"
	"github.com/netquor/fleetcore/fleetcore/vault/docstorage"
	"github.com/netquor/fleetcore/fleetcore/vpp"
	"github.com/netquor/fleetcore/fleetcore/workflows"
	httpapi "github.com/netquor/fleetcore/http/api"
	httpmdm "github.com/netquor/fleetcore/http/mdm"
	"github.com/netquor/fleetcore/mdm"
	"github.com/netquor/fleetcore/push"
	"github.com/netquor/fleetcore/push/apns"
	pushsvc "github.com/netquor/fleetcore/push/service"
	"github.com/netquor/fleetcore/service"
	"github.com/netquor/fleetcore/service/certauth"
	"github.com/netquor/fleetcore/service/mdmservice"
	"github.com/netquor/fleetcore/service/multi"
	"github.com/netquor/fleetcore/service/webhook"
	"github.com/netquor/fleetcore/storage"
	"github.com/netquor/fleetcore/storage/mongodb"

	scepchallenge "github.com/micromdm/scep/v2/challenge"
	scepdepot "github.com/micromdm/scep/v2/depot"
	scepserver "github.com/micromdm/scep/v2/server"
	"go.mongodb.org/mongo-driver/v2/mongo"
	"go.mongodb.org/mongo-driver/v2/mongo/readpref"
)

// CertSource is how the device's identity certificate reaches the MDM handlers.
type CertSource string

const (
	// CertFromTLS: the device presents it in the TLS handshake (this server terminates TLS).
	CertFromTLS CertSource = "tls"
	// CertFromSignature: the device signs each request (Mdm-Signature) and TLS may end anywhere in front (a CDN, a proxy). The enrollment profile sets SignMessage.
	CertFromSignature CertSource = "signature"
	// CertFromHeader: a proxy in front passes the certificate in a header (Config.CertHeader).
	CertFromHeader CertSource = "header"
)

// Config is everything a server needs.
type Config struct {
	// BaseURL is the public address devices use, for example https://mdm.example.com (no trailing slash).
	BaseURL string
	// Organization names the CA and the profile.
	Organization string
	// ProfileIdentifier is the enrollment profile's identifier, for example com.example.mdm.enroll.
	ProfileIdentifier string

	Storage storage.AllStorage
	// PKIDB and PKITenant: where the CA lives (MongoDB). Tenant empty: the database is one tenant's.
	PKIDB     *mongo.Database
	PKITenant string
	// Docs is the document backend (docstore) that packages ported to the generic document port store into: today the vault. The composition root chooses it by configuration (FLEETCORE_STORE).
	// Nil: MongoDB, in PKIDB, with the collections prefixed "docs_"; secrets and the audit trail that earlier versions kept in vault_secrets and vault_audit are copied over once at start.
	Docs docstore.Backend
	// CAPass encrypts the CA's private key at rest; empty stores it unencrypted (development only).
	CAPass string
	CA     pki.CAOptions
	// SCEPValidityDays is how long a device identity certificate lives: 1 to 3650 days; 0 means DefaultSCEPValidityDays (1825, five years).
	SCEPValidityDays int
	// ChallengeTTL is how long a one-use SCEP challenge works (default 24 hours).
	ChallengeTTL time.Duration

	CertSource CertSource
	CertHeader string

	// APIKey enables the management API under /v1 (HTTP basic auth: the password is the key; the user name is ignored); empty disables it unless AdminCA is set.
	APIKey string
	// APIKeys are further keys, each named: a call made with one is logged and audited as that name (basic auth password = the key). Give each person or system its own, so revoking one
	// does not disturb the others and the audit trail says who acted.
	APIKeys map[string]string
	// AdminCA, if set, makes the management API require a client certificate that chains to it (mutual TLS: the strongest way for an operator or a control plane to reach a tenant's
	// server, with no shared secret). With APIKey as well, both are required. The server must terminate TLS itself for this (the certificate is read from the connection).
	AdminCA *x509.CertPool
	// PushURL overrides the APNs server (tests).
	PushURL string
	// WebhookURL receives every MDM event; WebhookHMACKey signs them.
	WebhookURL     string
	WebhookHMACKey string
	// WebhookMaxBackoff is the longest wait between attempts to deliver an event the receiver did not take (default 2 minutes; the wait starts at one second and doubles).
	WebhookMaxBackoff time.Duration
	// SeparateCheckin serves check-ins at /checkin and commands at /mdm.
	SeparateCheckin bool
	// EnrollAuthorize, if set, decides who may download an enrollment profile (a code, an invite, a session).
	EnrollAuthorize func(*http.Request) error

	// Sealer seals secrets at rest with this tenant's key (seal.Keyring.For(tenant), or seal.ForTenantKeys when the server holds only its tenant's key). Without one, secrets are stored as
	// given: development only. Give the same sealer to the MongoDB storage (mongodb.WithSealer), which the server does not create.
	Sealer seal.Interface
	// BYOD turns on account-driven User Enrollment (personal devices signed in with a Managed Apple Account). Nil: off.
	BYOD *BYODConfig
	// ADERoots are the trust anchors for the device certificates that sign an Automated Device Enrollment request; nil uses Apple's.
	ADERoots *x509.CertPool
	// VPPBaseURL and AppStoreLookupURL override Apple's Apps and Books and App Store catalog endpoints (tests).
	VPPBaseURL, AppStoreLookupURL string
	// Metrics, if set, instruments the server and serves /metrics (Prometheus text) behind the management login, or a bearer MetricsToken for the scraper.
	Metrics      *metrics.Metrics
	MetricsToken string
	// RelaySinks receive the events (NATS, a webhook...) in addition to the event log and the subscriptions, which are always on with the management API.
	RelaySinks []relay.Sink
	// RelayHooks lets a metrics layer watch the relay.
	RelayHooks relay.Hooks
	// EventsAllowPrivate lets event subscriptions point at private and loopback addresses (and plain http there); by default they cannot.
	EventsAllowPrivate bool
	// UserAuth turns on the UserAuthenticate handshake for network and mobile users (macOS bound to a directory, Shared iPad). Nil: users are declined (or the zero-length challenge).
	UserAuth *UserAuthConfig
	// ACME turns on the ACME server with device attestation (/acme). Nil: off.
	ACME *ACMEConfig
	// MAIDDEPName is the DEP name whose key signs Managed Apple Account tokens; empty uses the only DEP name there is.
	MAIDDEPName string
	// CommandRetention, when positive, deletes commands whose device answered with a final status (Acknowledged, Error, CommandFormatError) longer ago than this, with their results; checked
	// hourly. Zero keeps everything for ever, which means the command history and the results grow without bound. At least 24 hours.
	CommandRetention time.Duration
	// TrustForwardedFor makes the per-address limits (below) use the last address in X-Forwarded-For, which a reverse proxy in front appended, instead of the connection's address. Set it
	// when such a proxy is in front (otherwise every client counts as the proxy), and never when clients can reach the server directly (they could name any address).
	TrustForwardedFor bool
	// SCEPRateLimit is how many SCEP requests one address may send a minute (default 600; -1 for no limit).
	SCEPRateLimit int
	// NoFeeds stops the server from reaching out to Apple (the device-management schemas on GitHub, the OS releases feed). The built-in snapshot is used.
	NoFeeds bool

	Logger log.Logger
	Debug  bool
	// Version is shown at /version.
	Version string
}

// UserAuthConfig sets up the UserAuthenticate handshake.
type UserAuthConfig struct {
	// Realm is named in the challenge and in every stored digest hash.
	Realm string
	// Directory holds digest hashes (HA1) of the people the server accepts; Verifier asks a bridge that holds the passwords. At least one.
	Directory userauth.Directory
	Verifier  userauth.Verifier
	// RequireToken refuses user-channel requests from a user who never completed the handshake. Without it only users who have a token are held to it.
	RequireToken bool
}

// enforced puts the AuthToken check in front of the user channel's requests.
type enforced struct {
	service.CheckinAndCommandService
	e *userauth.Enforcer
}

func (x enforced) TokenUpdate(r *mdm.Request, m *mdm.TokenUpdate) error {
	if err := x.e.Check(r, m.AuthToken); err != nil {
		return err
	}
	return x.CheckinAndCommandService.TokenUpdate(r, m)
}

func (x enforced) CommandAndReportResults(r *mdm.Request, m *mdm.CommandResults) (*mdm.Command, error) {
	if err := x.e.Check(r, m.AuthToken); err != nil {
		return nil, err
	}
	return x.CheckinAndCommandService.CommandAndReportResults(r, m)
}

// ACMEConfig sets up device identities by ACME with hardware attestation.
type ACMEConfig struct {
	// ForEnrollment makes the enrollment profiles ask for the identity by ACME instead of SCEP (devices need iOS 16, macOS 13.1 or later).
	ForEnrollment bool
	// AllowUnassigned lets any genuine Apple device get a certificate; by default only devices Apple assigned to this server (Automated Device Enrollment) may.
	AllowUnassigned bool
	// Roots are the trust anchors for attestations; nil uses Apple's.
	Roots *x509.CertPool
}

// BYODConfig sets up account-driven User Enrollment.
type BYODConfig struct {
	Auth byod.Authenticator
	// LoginURL is the identity provider's sign-in page for devices that have no token yet.
	LoginURL string
}

// Server is a configured fleetcore.
type Server struct {
	Handler http.Handler
	// CAPool holds the device-identity CA: the roots a client certificate is checked against, and what a TLS listener offers as acceptable client CAs.
	CAPool *x509.CertPool
	Depot  *pki.MongoDepot
	// DEP is Automated Device Enrollment (nil without an API key). Call Run to start its syncers.
	DEP *dep.Service
	// Blueprints keeps devices matching their blueprints; Run starts it.
	Blueprints *blueprints.Engine
	// Relay turns database changes into events (the log, the sinks, the subscriptions); Dispatcher delivers the log to subscriptions. Both are nil without the management API; run both.
	Relay      *relay.Relay
	Dispatcher *relay.Dispatcher
	// Webhook posts the events stored in the outbox to the webhook URL (nil without one); Run starts it.
	Webhook    *outbox.Dispatcher
	sealer     seal.Interface
	bpStore    *blueprints.Store
	ddmStore   *ddm.Store
	releases   *osreleases.Refresher
	schemaFeed *schemas.Refresher
	vault      *vault.Store
	vpp        *vpp.Store
	workflows  *workflows.Service
	evStore    *relay.Store
	cfg        Config
}

const (
	endpointMDM     = "/mdm"
	endpointCheckin = "/checkin"
	endpointSCEP    = "/scep"
	endpointEnroll  = "/enroll"
)

// New builds the server: it makes the CA on first start, wires SCEP, the enrollment profile, the MDM service and the API, and returns the handler.
func New(ctx context.Context, cfg Config) (*Server, error) {
	if cfg.BaseURL == "" || cfg.Storage == nil || cfg.PKIDB == nil {
		return nil, errors.New("fleetcore needs a base URL, a storage and a database for the CA")
	}
	cfg.BaseURL = strings.TrimRight(cfg.BaseURL, "/")
	if cfg.Logger == nil {
		cfg.Logger = log.NopLogger
	}
	if cfg.CertSource == "" {
		cfg.CertSource = CertFromTLS
	}
	if err := ValidateSCEPValidityDays(cfg.SCEPValidityDays); err != nil {
		return nil, err
	}
	if cfg.SCEPValidityDays == 0 {
		cfg.SCEPValidityDays = DefaultSCEPValidityDays
	}
	if cfg.ProfileIdentifier == "" {
		cfg.ProfileIdentifier = "mdm.enroll"
	}
	if cfg.CA.CommonName == "" {
		cfg.CA.CommonName = "Device Management CA"
	}
	if cfg.CA.Organization == "" {
		cfg.CA.Organization = cfg.Organization
	}

	// ---- the CA and SCEP ----
	depot, err := pki.NewMongoDepot(ctx, cfg.PKIDB, cfg.PKITenant)
	if err != nil {
		return nil, fmt.Errorf("pki: %w", err)
	}
	depot.Sealer = cfg.Sealer
	caCert, err := depot.EnsureCA(ctx, cfg.CAPass, cfg.CA)
	if err != nil {
		return nil, fmt.Errorf("ca: %w", err)
	}
	crts, key, err := depot.CA([]byte(cfg.CAPass))
	if err != nil {
		return nil, fmt.Errorf("ca: %w", err)
	}
	if _, err := depot.BackfillFingerprints(ctx); err != nil {
		return nil, fmt.Errorf("pki: %w", err)
	}
	if end := time.Now().AddDate(0, 0, cfg.SCEPValidityDays); end.After(caCert.NotAfter) {
		cfg.Logger.Info("msg", "the device identity CA expires before a new identity certificate would: certificates stop working when the CA does, so rotate the CA before then", "ca_expires", caCert.NotAfter.UTC().Format(time.RFC3339), "validity_days", cfg.SCEPValidityDays)
	}
	challenges := depot.Challenges(cfg.ChallengeTTL)
	signer := scepdepot.NewSigner(depot, scepdepot.WithCAPass(cfg.CAPass), scepdepot.WithAllowRenewalDays(0), scepdepot.WithValidityDays(cfg.SCEPValidityDays))
	csrSigner := scepchallenge.Middleware(challenges, scepserver.SignCSRAdapter(signer))
	scepSvc, err := scepserver.NewService(crts[0], key, csrSigner, scepserver.WithLogger(kitlog.NewNopLogger()))
	if err != nil {
		return nil, fmt.Errorf("scep: %w", err)
	}
	scepHandler := scepserver.MakeHTTPHandler(scepserver.MakeServerEndpoints(scepSvc), scepSvc, kitlog.NewNopLogger())

	pool := x509.NewCertPool()
	pool.AddCert(caCert)
	caPEM := cryptoutil.PEMCertificate(caCert.Raw)
	poolVerifier, err := certverify.NewPoolVerifier(caPEM, nil, x509.ExtKeyUsageClientAuth)
	if err != nil {
		return nil, err
	}
	// A device that was deleted must not get back in with the certificate it still holds.
	var verifier httpmdm.CertVerifier = poolVerifier
	if rev, ok := cfg.Storage.(certverify.Revocations); ok {
		verifier = &certverify.RevocationVerifier{Next: poolVerifier, Revoked: rev, Hash: certauth.HashCert}
	}

	// ---- the MDM service ----
	logger := cfg.Logger
	ddmStore, err := ddm.NewStore(ctx, cfg.PKIDB, cfg.PKITenant)
	if err != nil {
		return nil, fmt.Errorf("declarative management: %w", err)
	}
	// Secrets are sealed with the tenant's key when a keyring is configured.
	sealer := cfg.Sealer
	if sealer != nil {
		ddmStore.Sealer = sealer
	}
	ddmSvc := &ddm.Service{Store: ddmStore}
	tokenMux := mdmservice.NewTokenMux()
	var uaService service.UserAuthenticate = mdmservice.NewUAService(cfg.Storage, false)
	var uaEnforcer *userauth.Enforcer
	var uaStore *userauth.Store
	if ua := cfg.UserAuth; ua != nil {
		var err error
		uaStore, err = userauth.NewStore(ctx, cfg.PKIDB, cfg.PKITenant)
		if err != nil {
			return nil, err
		}
		uas := &userauth.Service{Store: uaStore, Realm: ua.Realm, Directory: ua.Directory, Verifier: ua.Verifier, Messages: cfg.Storage, Fallback: uaService}
		if cfg.Metrics != nil {
			uas.Observe = cfg.Metrics.UserAuth
		}
		uaService = uas
		uaEnforcer = &userauth.Enforcer{Store: uaStore, Require: ua.RequireToken}
	}
	nano := mdmservice.New(cfg.Storage,
		mdmservice.WithDeclarativeManagement(ddmSvc),
		mdmservice.WithUserAuthenticate(uaService),
		mdmservice.WithGetToken(tokenMux),
		mdmservice.WithLogger(logger.With("service", "fleetcore")))
	var popts []apns.Option
	if cfg.PushURL != "" {
		popts = append(popts, apns.WithPushServerURL(cfg.PushURL))
	}
	ps := pushsvc.New(cfg.Storage, cfg.Storage, apns.NewFactory(popts...), logger.With("service", "push"))
	var pusher push.Pusher = ps
	if rec, ok := cfg.Storage.(listing.PushRecorder); ok {
		pusher = recordingPusher{Pusher: ps, rec: rec, logger: logger.With("service", "push")}
	}
	if cfg.Metrics != nil {
		pusher = cfg.Metrics.WrapPusher(pusher)
	}

	// ---- blueprints: desired state, kept true by a reconciler that learns of devices from check-ins ----
	bpStore, err := blueprints.NewStore(ctx, cfg.PKIDB, cfg.PKITenant)
	if err != nil {
		return nil, fmt.Errorf("blueprints: %w", err)
	}
	bpStore.Sealer = sealer
	profileRules, err := applicability.NewRegistry(ctx, cfg.PKIDB, cfg.PKITenant)
	if err != nil {
		return nil, fmt.Errorf("applicability: %w", err)
	}
	catalog := &osreleases.Catalog{}
	relFeed := &osreleases.Refresher{Catalog: catalog, DB: cfg.PKIDB, Logf: func(f string, a ...any) { logger.Info("msg", fmt.Sprintf(f, a...)) }}
	if err := relFeed.Load(ctx); err != nil {
		return nil, fmt.Errorf("os releases: %w", err)
	}
	schemaFeed := &schemas.Refresher{Ref: "release", DB: cfg.PKIDB, Logf: func(f string, a ...any) { logger.Info("msg", fmt.Sprintf(f, a...)) }}
	if err := schemaFeed.Load(ctx); err != nil {
		return nil, fmt.Errorf("schemas: %w", err)
	}
	pe, err := nanoapi.NewPushEnqueuer(cfg.Storage, pusher, nanoapi.WithLogger(logger.With("service", "blueprints")))
	if err != nil {
		return nil, err
	}
	engine := blueprints.New(bpStore, pushEnqueuer{pe}, profileRules, catalog, logger.With("service", "blueprints"), blueprints.Config{})
	if cfg.Metrics != nil {
		engine.Observe = cfg.Metrics.Reconciled
	}
	vaultRepo, err := openVaultRepo(ctx, cfg, logger)
	if err != nil {
		return nil, fmt.Errorf("vault: %w", err)
	}
	vaultStore := vault.NewStore(vaultRepo)
	if sealer != nil {
		vaultStore.Sealer = sealer
	}
	wf, err := workflows.New(ctx, cfg.PKIDB, cfg.PKITenant, bpStore, pushEnqueuer{pe}, vaultStore, logger.With("service", "workflows"))
	if err != nil {
		return nil, fmt.Errorf("workflows: %w", err)
	}
	if sealer != nil {
		wf.Sealer = sealer
	}
	vppStore, err := vpp.NewStore(ctx, cfg.PKIDB, cfg.PKITenant)
	if err != nil {
		return nil, fmt.Errorf("vpp: %w", err)
	}
	if sealer != nil {
		vppStore.Sealer = sealer
	}
	licensing := &vpp.Licensing{Store: vppStore, BaseURL: cfg.VPPBaseURL}
	engine.Apps = licensing
	engine.DDM = ddmStore
	engine.BaseURL = cfg.BaseURL
	engine.Organization = cfg.Organization
	ddmSvc.OnStatus = engine.OnStatus
	// A new Apple release or schema changes what is out of date and what applies: look at every device again.
	relFeed.OnChange = func([]osreleases.Release) {
		_ = bpStore.Touch(context.Background(), blueprints.Rule{})
		engine.Invalidate()
	}
	schemas.OnChange(func(*schemas.Set) { _ = bpStore.Touch(context.Background(), blueprints.Rule{}) })

	var byodStore *byod.Store
	if cfg.BYOD != nil {
		if byodStore, err = byod.NewStore(ctx, cfg.PKIDB, cfg.PKITenant); err != nil {
			return nil, fmt.Errorf("byod: %w", err)
		}
	}
	observer := &blueprints.Observer{Store: bpStore, DDM: ddmStore, Logger: logger.With("service", "observer")}
	observer.OnResult = append(observer.OnResult, wf.HandleResult)
	if byodStore != nil {
		observer.BYOD = byodStore
	}
	var primary service.CheckinAndCommandService = nano
	if uaEnforcer != nil {
		primary = enforced{nano, uaEnforcer}
	}
	svcs := []service.CheckinAndCommandService{primary, observer}
	var webhookOutbox *outbox.Store
	var webhookDispatcher *outbox.Dispatcher
	if cfg.WebhookURL != "" {
		// Each event is stored as soon as the device's request has been handled and posted from the outbox, in order and with retries, so a receiver that is down loses none.
		webhookOutbox, err = outbox.New(ctx, cfg.PKIDB, cfg.PKITenant, sealer)
		if err != nil {
			return nil, fmt.Errorf("webhook outbox: %w", err)
		}
		whOpts := []webhook.Option{webhook.WithTokenUpdateTalley(cfg.Storage), webhook.WithEventID(trace.GetTraceID), webhook.WithSpool(webhookOutbox)}
		svcs = append(svcs, webhook.New(cfg.WebhookURL, whOpts...))
		var doer webhook.Doer = &http.Client{Timeout: 15 * time.Second}
		if cfg.WebhookHMACKey != "" {
			doer = webhook.NewHMACDoer(doer, []byte(cfg.WebhookHMACKey))
		}
		webhookDispatcher = &outbox.Dispatcher{Store: webhookOutbox, URL: cfg.WebhookURL, Doer: doer, MaxBackoff: cfg.WebhookMaxBackoff, Logf: func(f string, a ...any) { logger.Info("msg", fmt.Sprintf(f, a...)) }}
	}
	var mdmService service.CheckinAndCommandService = multi.New(logger.With("service", "multi"), svcs...)
	certOpts := []certauth.Option{certauth.WithLogger(logger.With("service", "certauth"))}
	mdmService = certauth.New(mdmService, cfg.Storage, certOpts...)
	if cfg.Metrics != nil {
		mdmService = cfg.Metrics.WrapService(mdmService)
	}

	mux := http.NewServeMux()
	mdmAuth := nlhttp.NewMWMux(mux)
	switch cfg.CertSource {
	case CertFromTLS:
		mdmAuth.Use(func(h http.Handler) http.Handler {
			return httpmdm.CertExtractTLSMiddleware(h, logger.With("handler", "cert-extract"))
		})
	case CertFromHeader:
		if cfg.CertHeader == "" {
			return nil, errors.New("CertFromHeader needs a header name")
		}
		mdmAuth.Use(func(h http.Handler) http.Handler {
			return httpmdm.CertExtractPEMHeaderMiddleware(h, cfg.CertHeader, logger.With("handler", "cert-extract"))
		})
	case CertFromSignature:
		mdmAuth.Use(func(h http.Handler) http.Handler {
			return httpmdm.CertExtractMdmSignatureMiddleware(h, httpmdm.MdmSignatureVerifierFunc(cryptoutil.VerifyMdmSignature), httpmdm.SigLogWithLogger(logger.With("handler", "cert-extract")))
		})
	default:
		return nil, fmt.Errorf("unknown certificate source %q", cfg.CertSource)
	}
	mdmAuth.Use(func(h http.Handler) http.Handler {
		return httpmdm.CertVerifyMiddleware(h, verifier, logger.With("handler", "cert-verify"))
	})
	if cfg.SeparateCheckin {
		mdmAuth.Handle(endpointCheckin, httpmdm.CheckinHandler(mdmService, logger.With("handler", "checkin")))
		mdmAuth.Handle(endpointMDM, httpmdm.CommandAndReportResultsHandler(mdmService, logger.With("handler", "command")))
	} else {
		mdmAuth.Handle(endpointMDM, httpmdm.CheckinAndCommandHandler(mdmService, logger.With("handler", "checkin-command")))
	}

	// What declarations point devices at (a legacy profile, an asset's data) is downloaded here, with the device's identity like any MDM request.
	download := httpmdm.CertWithEnrollmentIDMiddleware(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		blob, err := ddmStore.GetBlob(r.Context(), httpmdm.GetEnrollmentID(r.Context()), r.URL.Path[strings.LastIndex(r.URL.Path, "/")+1:])
		if err != nil {
			http.Error(w, http.StatusText(http.StatusInternalServerError), http.StatusInternalServerError)
			return
		}
		if blob == nil {
			http.NotFound(w, r)
			return
		}
		w.Header().Set("Content-Type", blob.ContentType)
		_, _ = w.Write(blob.Body)
	}), certauth.HashCert, cfg.Storage, true, logger.With("handler", "ddm-download"))
	mdmAuth.Handle("/ddm/profile/", download)
	mdmAuth.Handle("/ddm/asset/", download)

	// ---- SCEP and enrollment ----
	// SCEP needs no login (the one-use challenge inside the request is the proof), and each request costs a private key operation: one address may send SCEPRateLimit requests a minute
	// (default 600, enough for an office of Macs behind one address enrolling together); -1 turns it off.
	scepLimit := cfg.SCEPRateLimit
	if scepLimit == 0 {
		scepLimit = 600
	}
	if scepLimit > 0 {
		perAddress := ratelimit.New(scepLimit, time.Minute)
		inner := scepHandler
		scepHandler = http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			key := ratelimit.ClientKey(r, cfg.TrustForwardedFor)
			if wait, blocked := perAddress.Blocked(key); blocked {
				w.Header().Set("Retry-After", strconv.Itoa(int(wait/time.Second)+1))
				http.Error(w, "too many requests from this address: try again later", http.StatusTooManyRequests)
				return
			}
			perAddress.Fail(key) // every request counts; the limiter only knows "failures"
			inner.ServeHTTP(w, r)
		})
	}
	mux.Handle(endpointSCEP, scepHandler)
	prof := enroll.Options{
		Organization: cfg.Organization, Identifier: cfg.ProfileIdentifier, ServerURL: cfg.BaseURL + endpointMDM, SCEPURL: cfg.BaseURL + endpointSCEP,
		TopicFrom: func(ctx context.Context) (string, error) {
			// read at each request: a push certificate uploaded while the server runs takes effect at once
			info, err := cfg.Storage.ActivePushCert(ctx)
			if err != nil || info == nil {
				return "", err
			}
			return info.Topic, nil
		},
		SignMessage: cfg.CertSource == CertFromSignature,
	}
	if cfg.SeparateCheckin {
		prof.CheckInURL = cfg.BaseURL + endpointCheckin
	}
	var acmeAssigned func(ctx context.Context, serial string) (string, bool, error)
	if cfg.ACME != nil {
		acmeStore, err := acme.NewStore(ctx, cfg.PKIDB, cfg.PKITenant)
		if err != nil {
			return nil, fmt.Errorf("acme: %w", err)
		}
		srv := &acme.Server{Store: acmeStore, BaseURL: cfg.BaseURL, Roots: cfg.ACME.Roots, Issuer: &acme.CAIssuer{Depot: depot, Pass: cfg.CAPass, Organization: cfg.Organization, Days: cfg.SCEPValidityDays}}
		srv.Authorize = func(ctx context.Context, id acme.Identifier) error {
			if cfg.ACME.AllowUnassigned {
				return nil
			}
			if id.Type != "permanent-identifier" || acmeAssigned == nil {
				return errors.New("only devices Apple assigned to this server may get a certificate")
			}
			if _, ok, err := acmeAssigned(ctx, id.Value); err != nil || !ok {
				return errors.New("not assigned")
			}
			return nil
		}
		mux.Handle("/acme/", srv.Handler())
		if cfg.ACME.ForEnrollment {
			prof.ACMEDirectoryURL = cfg.BaseURL + "/acme/directory"
		}
	}
	// An enrollment link (minted with POST /v1/enrollment-links) is a code that lets its holder download the profile, and the parameters it carries go into the profile's URLs, so the
	// device's check-ins bring them back. A code that is no link falls through to the configured way of authorizing a download.
	links, err := enrolllink.NewStore(ctx, cfg.PKIDB, cfg.PKITenant)
	if err != nil {
		return nil, fmt.Errorf("enrollment links: %w", err)
	}
	type redeemedKey struct{}
	// Guessing the enrollment code: an address with ten wrong codes in a minute is turned away for the rest of that minute, whatever it sends (devices that enroll with the right code are not
	// counted, so an office of Macs behind one address is not slowed).
	codeGuesses := ratelimit.New(10, time.Minute)
	tooMany := func(w http.ResponseWriter, wait time.Duration) {
		w.Header().Set("Retry-After", strconv.Itoa(int(wait/time.Second)+1))
		http.Error(w, "too many wrong enrollment codes from this address: try again later", http.StatusTooManyRequests)
	}
	withLink := func(next http.Handler) http.Handler {
		return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if wait, blocked := codeGuesses.Blocked(ratelimit.ClientKey(r, cfg.TrustForwardedFor)); blocked && cfg.EnrollAuthorize != nil {
				tooMany(w, wait)
				return
			}
			if code := r.URL.Query().Get("code"); code != "" {
				l, err := links.Redeem(r.Context(), code)
				if err != nil {
					http.Error(w, "could not check the enrollment link", http.StatusInternalServerError)
					return
				}
				if l != nil {
					ctx := context.WithValue(r.Context(), redeemedKey{}, true)
					next.ServeHTTP(w, r.WithContext(enroll.WithURLParams(ctx, l.URLParams)))
					return
				}
			}
			next.ServeHTTP(w, r)
		})
	}
	authorize := func(r *http.Request) error {
		if r.Context().Value(redeemedKey{}) != nil || cfg.EnrollAuthorize == nil {
			return nil
		}
		err := cfg.EnrollAuthorize(r)
		if err != nil {
			codeGuesses.Fail(ratelimit.ClientKey(r, cfg.TrustForwardedFor))
		}
		return err
	}
	mux.Handle(endpointEnroll, withLink(enroll.Handler(prof, challenges, authorize)))
	if cfg.BYOD != nil {
		// Account-driven User Enrollment: the endpoint wants the person's token from the identity provider; the discovery document points devices at it.
		mux.Handle("/enroll/byod", withLink(byod.Handler(byod.Config{Auth: cfg.BYOD.Auth, LoginURL: cfg.BYOD.LoginURL, Profile: prof, Challenges: challenges, Store: byodStore})))
		mux.Handle("/.well-known/com.apple.remotemanagement", byod.WellKnown(cfg.BaseURL+"/enroll/byod"))
	}
	mux.HandleFunc("/ca.pem", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/x-pem-file")
		_, _ = w.Write(caPEM)
	})
	// /healthz says the process is up (for a liveness probe); /readyz says it can reach its database, so a load balancer takes an instance out of rotation when it cannot. Neither needs a login
	// and neither says more than ok or not.
	mux.HandleFunc("/healthz", func(w http.ResponseWriter, r *http.Request) { _, _ = w.Write([]byte("ok")) })
	mux.HandleFunc("/readyz", func(w http.ResponseWriter, r *http.Request) {
		ctx, cancel := context.WithTimeout(r.Context(), 3*time.Second)
		defer cancel()
		if err := cfg.PKIDB.Client().Ping(ctx, readpref.Primary()); err != nil {
			logger.Info("msg", "not ready: the database does not answer", "err", err)
			http.Error(w, "the database is not reachable", http.StatusServiceUnavailable)
			return
		}
		_, _ = w.Write([]byte("ready"))
	})
	mux.HandleFunc("/version", nlhttp.NewJSONVersionHandler(cfg.Version))

	// adminAuth guards the management API: a client certificate from the admin CA and/or the API key, and every call is logged with who made it.
	// An address that sends 30 wrong logins in a minute is turned away for the rest of that minute, whatever it sends.
	badLogins := ratelimit.New(30, time.Minute)
	adminAuth := func(next http.Handler) http.Handler {
		return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			who := ""
			addr := ratelimit.ClientKey(r, cfg.TrustForwardedFor)
			if wait, blocked := badLogins.Blocked(addr); blocked {
				w.Header().Set("Retry-After", strconv.Itoa(int(wait/time.Second)+1))
				http.Error(w, "too many failed logins from this address: try again later", http.StatusTooManyRequests)
				return
			}
			denied := func() {
				badLogins.Fail(addr)
				if cfg.Metrics != nil {
					cfg.Metrics.AdminAuth(false, "none")
				}
			}
			if cfg.AdminCA != nil {
				if r.TLS == nil || len(r.TLS.PeerCertificates) == 0 {
					denied()
					http.Error(w, "a client certificate is required", http.StatusUnauthorized)
					return
				}
				leaf := r.TLS.PeerCertificates[0]
				inter := x509.NewCertPool()
				for _, c := range r.TLS.PeerCertificates[1:] {
					inter.AddCert(c)
				}
				if _, err := leaf.Verify(x509.VerifyOptions{Roots: cfg.AdminCA, Intermediates: inter, KeyUsages: []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth}}); err != nil {
					denied()
					http.Error(w, "the client certificate is not accepted", http.StatusUnauthorized)
					return
				}
				who = leaf.Subject.String()
			}
			if cfg.APIKey != "" || len(cfg.APIKeys) > 0 {
				_, pass, ok := r.BasicAuth()
				name := ""
				if ok {
					// every key is compared, so the time taken does not say which one was close
					if cfg.APIKey != "" && subtle.ConstantTimeCompare([]byte(pass), []byte(cfg.APIKey)) == 1 {
						name = "api key"
					}
					for n, k := range cfg.APIKeys {
						if subtle.ConstantTimeCompare([]byte(pass), []byte(k)) == 1 {
							name = "key " + n
						}
					}
				}
				if name == "" {
					denied()
					w.Header().Set("WWW-Authenticate", `Basic realm="fleetcore"`)
					http.Error(w, "unauthorized", http.StatusUnauthorized)
					return
				}
				if who == "" {
					who = name
				}
			}
			if actor := cleanActor(r.Header.Get("X-Actor")); actor != "" && who != "" { // a control plane names the person it acts for
				who += " (" + actor + ")"
			}
			if cfg.Metrics != nil {
				method := "key"
				if cfg.AdminCA != nil {
					method = "certificate"
				}
				cfg.Metrics.AdminAuth(true, method)
			}
			logger.Info("msg", "admin api", "who", who, "method", r.Method, "path", r.URL.Path)
			next.ServeHTTP(w, r.WithContext(admin.With(r.Context(), who)))
		})
	}

	// ---- management API ----
	if cfg.Metrics != nil {
		// Prometheus scrapes with a bearer token (-metrics-token), or with the management login.
		mh := cfg.Metrics.Handler()
		login := adminAuth(mh)
		mux.Handle("/metrics", http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if tok := cfg.MetricsToken; tok != "" {
				if a := r.Header.Get("Authorization"); strings.HasPrefix(a, "Bearer ") && subtle.ConstantTimeCompare([]byte(strings.TrimPrefix(a, "Bearer ")), []byte(tok)) == 1 {
					mh.ServeHTTP(w, r)
					return
				}
			}
			if cfg.APIKey == "" && len(cfg.APIKeys) == 0 && cfg.AdminCA == nil && cfg.MetricsToken == "" {
				http.NotFound(w, r) // no way to log in: the endpoint does not exist
				return
			}
			if cfg.APIKey == "" && len(cfg.APIKeys) == 0 && cfg.AdminCA == nil {
				w.Header().Set("WWW-Authenticate", `Bearer realm="fleetcore"`)
				http.Error(w, "unauthorized", http.StatusUnauthorized)
				return
			}
			login.ServeHTTP(w, r)
		}))
	}
	var depSvc *dep.Service
	var evStore *relay.Store
	var eventRelay *relay.Relay
	var eventDispatcher *relay.Dispatcher
	if cfg.APIKey != "" || len(cfg.APIKeys) > 0 || cfg.AdminCA != nil {
		depStore, err := dep.New(ctx, cfg.PKIDB, cfg.PKITenant, cfg.CAPass)
		if err != nil {
			return nil, fmt.Errorf("dep storage: %w", err)
		}
		depStore.Sealer = sealer
		if depSvc, err = dep.NewService(ctx, cfg.PKIDB, depStore, cfg.PKITenant, logger.With("service", "dep")); err != nil {
			return nil, fmt.Errorf("dep service: %w", err)
		}
		acmeAssigned = depSvc.Lookup
		depSvc.EnrollURL = cfg.BaseURL + "/enroll/ade"
		depSvc.OnDevices = func(ctx context.Context, name string, isFetch bool, resp *godep.FetchDeviceResponseJson) {
			supervised, _ := depSvc.ProfileFacts(ctx, name)
			for _, d := range resp.Devices {
				dd := blueprints.DEPDevice{Serial: d.SerialNumber, Model: d.Model, DEPName: name, Supervised: supervised}
				if d.Os != nil {
					dd.OS = string(*d.Os)
				}
				if d.DeviceAssignedDate != nil {
					dd.AssignedAt = *d.DeviceAssignedDate
				}
				removed := d.OpType != nil && *d.OpType == godep.DeviceJsonOpTypeDeleted
				engine.DEPDeviceEvent(ctx, dd, removed)
				if !removed {
					engine.PreLicense(ctx, dd) // the apps it will get are licensed to its serial number before it enrolls
				}
			}
		}
		// A device Apple assigned to this server asks for its enrollment profile here, with no code or sign-in.
		mux.Handle("/enroll/ade", (&dep.ADE{Roots: cfg.ADERoots, Service: depSvc, Profile: prof, Challenges: challenges}).Handler())
		tokenMux.Handle("com.apple.maid", depSvc.GetToken(cfg.MAIDDEPName))
		mux.Handle("/v1/dep/", adminAuth(depSvc.Handler("/v1/dep")))

		apiAuth := nlhttp.NewMWMux(mux)
		apiAuth.Use(func(h http.Handler) http.Handler { return adminAuth(h) })
		httpapi.HandleAPIv1("/v1", apiAuth, logger, cfg.Storage, pusher)

		// ---- JSON command API ----
		var results commands.ResultReader
		if rr, ok := cfg.Storage.(interface {
			CommandResults(ctx context.Context, commandUUID string) ([]mongodb.CommandResult, error)
		}); ok {
			results = resultAdapter{rr}
		}
		var cl commands.Lister
		if l, ok := cfg.Storage.(listing.Lister); ok {
			cl = commandLister{l}
			pt, _ := cfg.Storage.(listing.PushTokens)
			lh := adminAuth(http.StripPrefix("/v1", listingHandler(l, pt)))
			for _, p := range []string{"/v1/enrollments", "/v1/enrollments/", "/v1/queue", "/v1/queue/"} {
				mux.Handle(p, lh)
			}
		}
		ch, err := commands.Handler("/v1/commands", commands.Default(), cfg.Storage, pusher, results, cl, logger.With("handler", "commands"))
		if err != nil {
			return nil, fmt.Errorf("command api: %w", err)
		}
		mux.Handle("/v1/commands", adminAuth(ch))
		mux.Handle("/v1/commands/", adminAuth(ch))

		// ---- blueprints, groups, devices, platform applicability, schemas, OS releases ----
		identities := identity.Directory{DB: cfg.PKIDB, Tenant: cfg.PKITenant}
		bpAPI := &blueprints.API{Engine: engine, Applicability: profileRules, OSReleases: relFeed, SchemaRefresher: schemaFeed, Identities: identities}
		mux.Handle("/v1/certificates/expiring", adminAuth(expiringCertificates(identities, bpStore.GetDevice)))
		var bootstrap workflows.BootstrapReader
		if b, ok := cfg.Storage.(workflows.BootstrapReader); ok {
			bootstrap = b
		}
		bpAPI.ResolveApp = func(ctx context.Context, adam string) (string, error) {
			info, err := vpp.Lookup(ctx, nil, cfg.AppStoreLookupURL, adam, "")
			if err != nil {
				return "", err
			}
			return info.BundleID, nil
		}
		vppHandler := adminAuth(http.StripPrefix("/v1", licensing.Handler()))
		mux.Handle("/v1/vpp/", vppHandler)
		wfAPI := &workflows.API{S: wf, Bootstrap: bootstrap}
		eraser := deviceEraser{
			mdm: cfg.Storage.DeleteDevice,
			perEnrollment: []func(context.Context, string) error{ddmStore.DeleteDevice, func(ctx context.Context, id string) error {
				if uaStore == nil {
					return nil
				}
				return uaStore.Forget(ctx, id)
			}},
			perDevice: []func(context.Context, string) error{
				func(ctx context.Context, id string) error { _, err := bpStore.DeleteDevice(ctx, id); return err },
				wf.DeleteDevice,
				func(ctx context.Context, id string) error {
					_, err := vaultStore.DeleteDevice(ctx, id, whoIs(ctx))
					return err
				},
			},
		}
		bpHandler := adminAuth(deleteDevices(eraser, http.StripPrefix("/v1", wfAPI.Handler(bpAPI.Handler()))))
		linksHandler := adminAuth(http.StripPrefix("/v1", (&enrolllink.API{Store: links, EnrollURL: cfg.BaseURL + endpointEnroll, Actor: whoIs}).Handler()))
		mux.Handle("/v1/enrollment-links", linksHandler)
		mux.Handle("/v1/enrollment-links/", linksHandler)
		if webhookOutbox != nil {
			mux.Handle("/v1/webhook/status", adminAuth(webhookStatus(webhookOutbox, cfg.WebhookURL)))
			deadHandler := adminAuth(webhookDead(webhookOutbox))
			mux.Handle("/v1/webhook/dead", deadHandler)
			mux.Handle("/v1/webhook/dead/requeue", deadHandler)
		}
		// ---- events: the log, the sinks, subscriptions ----
		evStore, err = relay.NewStore(ctx, cfg.PKIDB, cfg.PKITenant, sealer)
		if err != nil {
			return nil, fmt.Errorf("events: %w", err)
		}
		hooks := cfg.RelayHooks
		if cfg.Metrics != nil {
			hooks = cfg.Metrics.RelayHooks()
		}
		eventRelay = &relay.Relay{DB: cfg.PKIDB, Tenant: cfg.PKITenant, Store: evStore, Sinks: cfg.RelaySinks, Hooks: hooks, Logger: logger.With("service", "relay")}
		eventDispatcher = &relay.Dispatcher{Relay: eventRelay, Store: evStore, Client: relay.SafeClient(cfg.EventsAllowPrivate)}
		evHandler := adminAuth(http.StripPrefix("/v1", (&relay.API{Store: evStore, Dispatcher: eventDispatcher, AllowPrivate: cfg.EventsAllowPrivate}).Handler()))
		for _, p := range []string{"/v1/events", "/v1/events/", "/v1/event-subscriptions", "/v1/event-subscriptions/"} {
			mux.Handle(p, evHandler)
		}
		for _, p := range []string{"/v1/blueprints", "/v1/blueprints/", "/v1/applications", "/v1/groups", "/v1/groups/", "/v1/devices", "/v1/devices/", "/v1/applicability", "/v1/applicability/", "/v1/schemas", "/v1/schemas/", "/v1/os-releases", "/v1/os-releases/", "/v1/ddm/"} {
			mux.Handle(p, bpHandler)
		}
	}

	var handler http.Handler = trace.NewTraceLoggingHandler(mux, logger.With("handler", "log"), newTraceID)
	if cfg.Metrics != nil {
		cfg.Metrics.Registry.MustRegister(&metrics.DB{Database: cfg.PKIDB, Tenant: cfg.PKITenant, Releases: catalog, Relay: evStore})
		handler = cfg.Metrics.Middleware(handler)
	}
	return &Server{Webhook: webhookDispatcher, Relay: eventRelay, Dispatcher: eventDispatcher, Handler: handler, CAPool: pool, Depot: depot, DEP: depSvc, Blueprints: engine, sealer: sealer, bpStore: bpStore, ddmStore: ddmStore, releases: relFeed, schemaFeed: schemaFeed, vault: vaultStore, vpp: vppStore, workflows: wf, evStore: evStore, cfg: cfg}, nil
}

// TLSConfig for a listener that terminates TLS here: the given certificate (a public one devices trust), and a request for a client certificate, which is checked by the MDM handlers
// against the device-identity CA (not at the handshake, so browsers, SCEP clients and the enrollment page are not turned away).
func (s *Server) TLSConfig(certFile, keyFile string) (*tls.Config, error) {
	cert, err := tls.LoadX509KeyPair(certFile, keyFile)
	if err != nil {
		return nil, err
	}
	return &tls.Config{Certificates: []tls.Certificate{cert}, ClientAuth: tls.RequestClientCert, MinVersion: tls.VersionTLS12}, nil
}

func newTraceID(_ *http.Request) string {
	b := make([]byte, 8)
	f, err := os.Open("/dev/urandom")
	if err == nil {
		defer f.Close()
		_, _ = f.Read(b)
	}
	return fmt.Sprintf("%x", b)
}

// Run starts the background work (the blueprint reconciler, the DEP syncers, the feeds from Apple) and returns when ctx ends.
//
// It waits for everything it started to stop before it returns, so a process that shuts down on a signal does not close the database under a reconciler or a webhook delivery in the middle
// of its work.
func (s *Server) Run(ctx context.Context) error {
	var wg sync.WaitGroup
	defer wg.Wait()
	start := func(f func()) {
		wg.Add(1)
		go func() { defer wg.Done(); f() }()
	}
	start(func() { s.Blueprints.Run(ctx) })
	if s.Webhook != nil {
		start(func() { s.Webhook.Run(ctx) })
	}
	if p, ok := s.cfg.Storage.(interface {
		PruneCommands(context.Context, time.Time) (int, int, error)
	}); ok && s.cfg.CommandRetention > 0 {
		start(func() {
			prune := func() {
				q, c, err := p.PruneCommands(ctx, time.Now().Add(-s.cfg.CommandRetention))
				switch {
				case err != nil && ctx.Err() == nil:
					s.cfg.Logger.Info("msg", "pruning old commands failed", "err", err, "queue_entries", q, "commands", c)
				case q+c > 0:
					s.cfg.Logger.Info("msg", "pruned old commands", "queue_entries", q, "commands", c, "older_than", s.cfg.CommandRetention.String())
				}
			}
			select {
			case <-ctx.Done():
				return
			case <-time.After(time.Minute): // not in the first minute: the start-up work comes first
			}
			prune()
			t := time.NewTicker(time.Hour)
			defer t.Stop()
			for {
				select {
				case <-ctx.Done():
					return
				case <-t.C:
					prune()
				}
			}
		})
	}
	if !s.cfg.NoFeeds {
		start(func() { s.releases.Run(ctx, time.Hour) })
		start(func() { s.schemaFeed.Run(ctx, 24*time.Hour) })
	}
	if s.DEP == nil {
		<-ctx.Done()
		return nil
	}
	return s.DEP.Run(ctx)
}

// pushEnqueuer queues commands for the blueprint engine and wakes the devices. A push that cannot be delivered (the device is offline) is not a failure: the command waits in the queue.
type pushEnqueuer struct{ pe *nanoapi.PushEnqueuer }

func (p pushEnqueuer) Enqueue(ctx context.Context, ids []string, body []byte) error {
	res, _, err := p.pe.RawCommandEnqueueWithPush(ctx, body, ids, false)
	if res != nil {
		if res.EnqueueError != nil {
			return res.EnqueueError
		}
		for _, st := range res.Status {
			if st.EnqueueError != nil {
				return st.EnqueueError
			}
		}
		return nil
	}
	return err
}

// resultAdapter lets the MongoDB storage's results feed the command API without either importing the other.
type resultAdapter struct {
	s interface {
		CommandResults(ctx context.Context, commandUUID string) ([]mongodb.CommandResult, error)
	}
}

func (a resultAdapter) CommandResults(ctx context.Context, uuid string) ([]commands.Result, error) {
	rows, err := a.s.CommandResults(ctx, uuid)
	if err != nil {
		return nil, err
	}
	out := make([]commands.Result, len(rows))
	for i, r := range rows {
		out[i] = commands.Result{ID: r.ID, Status: r.Status, QueuedAt: r.QueuedAt, ResultAt: r.ResultAt, Result: r.Result}
	}
	return out, nil
}

// Rekey seals every stored secret with the current master key: values written before sealing was configured, and those under an older key after a rotation. It reports how many
// documents each store changed. It is safe to run again, and while the server runs.
func (s *Server) Rekey(ctx context.Context) (map[string]int, error) {
	if s.sealer == nil {
		return nil, errors.New("no master key is configured: nothing to seal with")
	}
	out := map[string]int{}
	var err error
	if out["blueprints"], err = s.bpStore.RewrapBlueprints(ctx); err != nil {
		return out, fmt.Errorf("blueprints: %w", err)
	}
	if out["declarations"], err = s.ddmStore.Rewrap(ctx); err != nil {
		return out, fmt.Errorf("declarations: %w", err)
	}
	if changed, err := s.Depot.Reseal(ctx, s.cfg.CAPass); err != nil {
		return out, fmt.Errorf("the CA key: %w", err)
	} else if changed {
		out["ca key"] = 1
	}
	if s.DEP != nil {
		if out["dep"], err = s.DEP.Store.Rewrap(ctx); err != nil {
			return out, fmt.Errorf("dep: %w", err)
		}
	}
	if out["vault"], err = s.vault.Rewrap(ctx); err != nil {
		return out, fmt.Errorf("vault: %w", err)
	}
	if out["vpp"], err = s.vpp.Rewrap(ctx); err != nil {
		return out, fmt.Errorf("vpp tokens: %w", err)
	}
	if out["workflows"], err = s.workflows.Rewrap(ctx); err != nil {
		return out, fmt.Errorf("workflows: %w", err)
	}
	if s.evStore != nil {
		if out["subscriptions"], err = s.evStore.Rewrap(ctx); err != nil {
			return out, fmt.Errorf("event subscriptions: %w", err)
		}
	}
	if r, ok := s.cfg.Storage.(interface {
		Rewrap(context.Context) (int, error)
	}); ok {
		if out["mdm"], err = r.Rewrap(ctx); err != nil {
			return out, fmt.Errorf("mdm storage: %w", err)
		}
	}
	return out, nil
}

// DocsPrefix is the collection prefix of the document backend that the server makes itself on MongoDB.
const DocsPrefix = "docs_"

// openVaultRepo builds the vault's repository over the configured document backend. With none configured it uses MongoDB (the PKIDB database) and brings the vault of earlier versions along.
func openVaultRepo(ctx context.Context, cfg Config, logger log.Logger) (*docstorage.Repo, error) {
	be, legacy := cfg.Docs, false
	if be == nil {
		var err error
		if be, err = docmongo.New(ctx, cfg.PKIDB, docstorage.Specs(), docmongo.WithPrefix(DocsPrefix)); err != nil {
			return nil, err
		}
		legacy = true
	}
	repo, err := docstorage.New(be, cfg.PKITenant)
	if err != nil {
		return nil, err
	}
	if legacy {
		secrets, audits, err := repo.ImportLegacyMongo(ctx, cfg.PKIDB, cfg.PKITenant)
		if err != nil {
			return nil, fmt.Errorf("import the earlier vault: %w", err)
		}
		if secrets+audits > 0 {
			logger.Info("msg", "vault: copied the earlier collections into the document store", "secrets", secrets, "audit_entries", audits)
		}
		if n := repo.LegacySkipped(); n > 0 {
			logger.Info("msg", "vault: skipped earlier secret rows that carry no version", "skipped", n)
		}
	}
	return repo, nil
}

// cleanActor makes the name a caller gives in X-Actor safe for the audit log: printable ASCII only, trimmed, at most 128 characters.
func cleanActor(s string) string {
	var b strings.Builder
	for _, r := range s {
		if r >= 0x20 && r < 0x7f {
			b.WriteRune(r)
			if b.Len() >= 128 {
				break
			}
		}
	}
	return strings.TrimSpace(b.String())
}
