// fleetcore is a whole MDM server in one binary: MDM protocol, SCEP certificate authority, enrollment profiles, TLS and the management API, on MongoDB.
package main

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"flag"
	"fmt"
	"net/http"
	"os"
	"os/signal"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"time"

	"github.com/micromdm/nanolib/log/stdlogfmt"
	"github.com/nats-io/nats.go"
	"github.com/netquor/fleetcore/fleetcore/byod"
	"github.com/netquor/fleetcore/fleetcore/metrics"
	"github.com/netquor/fleetcore/fleetcore/provision"
	"github.com/netquor/fleetcore/fleetcore/relay"
	"github.com/netquor/fleetcore/fleetcore/seal"
	"github.com/netquor/fleetcore/fleetcore/server"
	"github.com/netquor/fleetcore/fleetcore/userauth"
	"github.com/netquor/fleetcore/storage/mongodb"
	"go.mongodb.org/mongo-driver/v2/mongo"
	"go.mongodb.org/mongo-driver/v2/mongo/options"
	"golang.org/x/crypto/acme/autocert"
)

var version = "dev"

// minSecretLen is the shortest management key or token the server accepts: 16 characters, as for the named keys.
const minSecretLen = 16

func env(name, def string) string {
	if v := os.Getenv(name); v != "" {
		return v
	}
	return def
}

// envBool reads a switch: 1, true, yes or on turn it on; unset, empty, 0, false, no or off leave it off. Anything else stops the start, because a typo that silently turned on an open
// enrollment (or turned off metrics) is worse than a refusal. (Earlier versions treated any non-empty value as on, so FLEETCORE_ENROLL_OPEN=false opened enrollment.)
func envBool(name string) bool {
	switch strings.ToLower(strings.TrimSpace(os.Getenv(name))) {
	case "", "0", "false", "no", "off":
		return false
	case "1", "true", "yes", "on":
		return true
	}
	fmt.Fprintf(os.Stderr, "fleetcore: %s must be 1, true, yes, on, 0, false, no, off or empty, not %q\n", name, os.Getenv(name))
	os.Exit(2)
	return false
}

// envInt reads a non-negative number; an unset variable is 0 (the default); a value that is no number stops the start.
func envInt(name string) int {
	v := strings.TrimSpace(os.Getenv(name))
	if v == "" {
		return 0
	}
	n, err := strconv.Atoi(v)
	if err != nil || n < 0 {
		fmt.Fprintf(os.Stderr, "fleetcore: %s must be a whole number of zero or more, not %q\n", name, v)
		os.Exit(2)
	}
	return n
}

// envDuration reads a non-negative duration such as 24h; an unset variable is 0 (the default); a value that is no duration stops the start.
func envDuration(name string) time.Duration {
	v := strings.TrimSpace(os.Getenv(name))
	if v == "" {
		return 0
	}
	d, err := time.ParseDuration(v)
	if err != nil || d < 0 {
		fmt.Fprintf(os.Stderr, "fleetcore: %s must be a duration such as 24h, not %q\n", name, v)
		os.Exit(2)
	}
	return d
}

func main() {
	if adminCommand(os.Args[1:]) {
		return
	}
	var (
		listen         = flag.String("listen", env("FLEETCORE_LISTEN", ":9000"), "address to listen on")
		base           = flag.String("url", env("FLEETCORE_URL", ""), "public base URL devices use, for example https://mdm.example.com")
		org            = flag.String("org", env("FLEETCORE_ORG", "MDM"), "organization name for the CA and the profile")
		uri            = flag.String("mongo", env("FLEETCORE_MONGO_URI", "mongodb://127.0.0.1:27017/?replicaSet=rs0"), "MongoDB URI")
		mongoCert      = flag.String("mongo-cert", env("FLEETCORE_MONGO_CERT", ""), "client certificate and key (PEM) this server authenticates to MongoDB with (MONGODB-X509, no password)")
		adminCA        = flag.String("admin-ca", env("FLEETCORE_ADMIN_CA", ""), "CA certificate (PEM) whose client certificates may use the management API (mutual TLS); needs TLS terminated by this server")
		byodIssuer     = flag.String("byod-issuer", env("FLEETCORE_BYOD_ISSUER", ""), "OpenID Connect issuer whose tokens may start a User Enrollment (BYOD); turns account-driven enrollment on")
		byodJWKS       = flag.String("byod-jwks", env("FLEETCORE_BYOD_JWKS", ""), "URL of the issuer's signing keys (JWKS)")
		byodAud        = flag.String("byod-audience", env("FLEETCORE_BYOD_AUDIENCE", ""), "audience the tokens must carry")
		byodClaim      = flag.String("byod-claim", env("FLEETCORE_BYOD_CLAIM", "email"), "token claim that holds the person's Managed Apple Account")
		byodLogin      = flag.String("byod-login-url", env("FLEETCORE_BYOD_LOGIN_URL", ""), "identity provider sign-in page for devices that have no token yet")
		maidDEP        = flag.String("maid-dep", env("FLEETCORE_MAID_DEP", ""), "DEP name whose key signs Managed Apple Account tokens (default: the only one)")
		uaRealm        = flag.String("ua-realm", env("FLEETCORE_UA_REALM", ""), "realm of the UserAuthenticate digest challenge for network and mobile users; turns that handshake on")
		uaUsers        = flag.String("ua-users", env("FLEETCORE_UA_USERS", ""), "file of user:realm:ha1 lines (see: fleetcore ua-hash) the people are checked against")
		uaVerify       = flag.String("ua-verify-url", env("FLEETCORE_UA_VERIFY_URL", ""), "bridge to your directory that checks a digest it holds the password for")
		uaSecret       = flag.String("ua-verify-secret", env("FLEETCORE_UA_VERIFY_SECRET", ""), "bearer secret for the bridge")
		uaRequire      = flag.Bool("ua-require-token", envBool("FLEETCORE_UA_REQUIRE_TOKEN"), "refuse user-channel requests from a user who has not completed the handshake")
		relayNATS      = flag.String("relay-nats", env("FLEETCORE_RELAY_NATS", ""), "NATS URL to publish events to (enrollments, commands, application state, blueprints, DEP assignments)")
		relayPfx       = flag.String("relay-nats-prefix", env("FLEETCORE_RELAY_NATS_PREFIX", "fleetcore.events"), "subject prefix of the events: <prefix>.<type>.<key>")
		relayJS        = flag.Bool("relay-jetstream", envBool("FLEETCORE_RELAY_JETSTREAM"), "publish through JetStream with an acknowledgement (the stream must exist)")
		relayHook      = flag.String("relay-webhook", env("FLEETCORE_RELAY_WEBHOOK", ""), "URL to post events to, signed with -relay-webhook-secret")
		metricsOn      = flag.Bool("metrics", !envBool("FLEETCORE_NO_METRICS"), "serve Prometheus metrics at /metrics (login: the management API key or certificate, or -metrics-token)")
		metricsToken   = flag.String("metrics-token", env("FLEETCORE_METRICS_TOKEN", ""), "bearer token a Prometheus scraper uses at /metrics")
		relayTypesFlag = flag.String("relay-types", env("FLEETCORE_RELAY_TYPES", ""), "event types (comma separated, e.g. command.*,device.*) the NATS and webhook sinks take; empty is all")
		eventsPrivate  = flag.Bool("events-allow-private", envBool("FLEETCORE_EVENTS_ALLOW_PRIVATE"), "let event subscriptions point at private and loopback addresses")
		relaySec       = flag.String("relay-webhook-secret", env("FLEETCORE_RELAY_WEBHOOK_SECRET", ""), "HMAC secret that signs the webhook body")
		enrollSec      = flag.String("enroll-secret", env("FLEETCORE_ENROLL_SECRET", ""), "code required to download the enrollment profile (?code=, bearer token or basic-auth password)")
		enrollURL      = flag.String("enroll-auth-url", env("FLEETCORE_ENROLL_AUTH_URL", ""), "forward-auth URL: a 2xx answer to the profile request's headers lets it through")
		enrollOpen     = flag.Bool("enroll-open", envBool("FLEETCORE_ENROLL_OPEN"), "let anyone who can reach the server download the enrollment profile")
		apiKeys        = flag.String("api-keys", env("FLEETCORE_API_KEYS", ""), "further management API keys as name:key,name:key (calls are logged under the name)")
		sepCheckin     = flag.Bool("separate-checkin", envBool("FLEETCORE_SEPARATE_CHECKIN"), "serve check-ins at /checkin and commands at /mdm")
		scepDays       = flag.Int("scep-validity-days", envInt("FLEETCORE_SCEP_VALIDITY_DAYS"), "days a device identity certificate lives, 1 to 3650 (default 1825, five years). Nothing renews a certificate by itself: see docs/operations.md")
		challengeT     = flag.Duration("challenge-ttl", envDuration("FLEETCORE_CHALLENGE_TTL"), "how long a one-use SCEP challenge works (default 24h)")
		webhookURL     = flag.String("webhook-url", env("FLEETCORE_WEBHOOK_URL", ""), "post every check-in and command report as a webhook event (stored and retried until this URL answers 200)")
		webhookKey     = flag.String("webhook-hmac-key", env("FLEETCORE_WEBHOOK_HMAC_KEY", ""), "HMAC key that signs those events (X-Hmac-Signature)")
		acmeOn         = flag.Bool("acme", envBool("FLEETCORE_ACME"), "serve ACME with Apple device attestation at /acme (hardware-bound device identities)")
		acmeEnroll     = flag.Bool("acme-for-enrollment", envBool("FLEETCORE_ACME_FOR_ENROLLMENT"), "enrollment profiles ask for the identity by ACME instead of SCEP (iOS 16, macOS 13.1 or later)")
		acmeOpen       = flag.Bool("acme-allow-unassigned", envBool("FLEETCORE_ACME_ALLOW_UNASSIGNED"), "any genuine Apple device may get a certificate, not only those assigned by Apple Business Manager")
		mongoCA        = flag.String("mongo-ca", env("FLEETCORE_MONGO_CA", ""), "CA certificate that signed the MongoDB servers' certificates")
		storeKind      = flag.String("store", env("FLEETCORE_STORE", "mongo"), "database that holds the features stored through the document port (today: the vault): mongo or postgres. Everything else stays on MongoDB")
		pgURL          = flag.String("pg-url", env("FLEETCORE_PG_URL", ""), "PostgreSQL connection URL, when -store=postgres")
		dbName         = flag.String("db", env("FLEETCORE_DB", "fleetcore"), "database name")
		tenant         = flag.String("tenant", env("FLEETCORE_TENANT", ""), "tenant id (shared-collections mode); empty: the database belongs to one tenant")
		caPass         = flag.String("ca-pass", env("FLEETCORE_CA_PASS", ""), "passphrase that encrypts the CA key at rest")
		apiKey         = flag.String("api-key", env("FLEETCORE_API_KEY", ""), "management API key (HTTP basic auth, user fleetcore); empty disables the API")
		source         = flag.String("cert-source", env("FLEETCORE_CERT_SOURCE", "tls"), "where the device certificate comes from: tls, signature or header")
		header         = flag.String("cert-header", env("FLEETCORE_CERT_HEADER", ""), "header carrying the certificate when cert-source=header")
		tlsCert        = flag.String("tls-cert", env("FLEETCORE_TLS_CERT", ""), "TLS certificate file")
		tlsKey         = flag.String("tls-key", env("FLEETCORE_TLS_KEY", ""), "TLS key file")
		acme           = flag.String("autocert", env("FLEETCORE_AUTOCERT", ""), "host name to get a Let's Encrypt certificate for (serves :443 and :80)")
		acmeDir        = flag.String("autocert-dir", env("FLEETCORE_AUTOCERT_DIR", "autocert-cache"), "directory that keeps autocert certificates")
		masterKey      = flag.String("master-key", env("FLEETCORE_MASTER_KEY", ""), "master keys that seal secrets at rest: base64, 32 bytes each, comma separated, the current one first (old ones stay to open older data)")
		masterFile     = flag.String("master-key-file", env("FLEETCORE_MASTER_KEY_FILE", ""), "file holding the master keys (same format); use instead of -master-key")
		tenantKeys     = flag.String("tenant-keys", env("FLEETCORE_TENANT_KEYS", ""), "this tenant's own keys, <id>:<base64>, current first (from 'fleetcore tenant-key'): the server then never holds the master key")
		rekey          = flag.Bool("rekey", false, "seal every stored secret with the current master key, print what changed and exit")
		cmdRetention   = flag.Duration("command-retention", envDuration("FLEETCORE_COMMAND_RETENTION"), "delete commands that devices answered longer ago than this, with their results (at least 24h; the default, 0, is off: everything is kept for ever and the database grows without bound)")
		scepRate       = flag.Int("scep-rate-limit", envInt("FLEETCORE_SCEP_RATE_LIMIT"), "SCEP requests one client address may send a minute (default 600; -1 for no limit)")
		trustXFF       = flag.Bool("trust-forwarded-for", envBool("FLEETCORE_TRUST_FORWARDED_FOR"), "count clients by the last X-Forwarded-For address (the one a reverse proxy in front appended) in the per-address limits; set it behind a proxy, never when clients reach the server directly")
		allowUnsealed  = flag.Bool("allow-unsealed", envBool("FLEETCORE_ALLOW_UNSEALED"), "start with no master key, tenant keys or CA passphrase: secrets and the CA key are then stored unencrypted (development only)")
		noFeeds        = flag.Bool("no-feeds", envBool("FLEETCORE_NO_FEEDS"), "do not contact Apple's feeds (device-management schemas on GitHub, OS releases); use the built-in snapshot")
		debug          = flag.Bool("debug", false, "log more")
		showVer        = flag.Bool("version", false, "print the version and exit")
	)
	flag.Parse()
	if *showVer {
		fmt.Println(version)
		return
	}
	if *base == "" {
		fmt.Fprintln(os.Stderr, "fleetcore: -url (or FLEETCORE_URL) is required")
		os.Exit(2)
	}
	switch *storeKind {
	case "mongo":
	case "postgres":
		if *pgURL == "" {
			fmt.Fprintln(os.Stderr, "fleetcore: -store=postgres needs -pg-url (or FLEETCORE_PG_URL)")
			os.Exit(2)
		}
	default:
		fmt.Fprintf(os.Stderr, "fleetcore: -store must be mongo or postgres, not %q\n", *storeKind)
		os.Exit(2)
	}
	logger := stdlogfmt.New(stdlogfmt.WithDebugFlag(*debug))
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()

	sealer, err := tenantSealer(*tenantKeys, *masterKey, *masterFile, *caPass, *tenant)
	if err != nil {
		fatal(logger, err)
	}
	if sealer == nil {
		if !*allowUnsealed {
			fatal(logger, errors.New("no key to seal secrets with: set FLEETCORE_TENANT_KEYS (or FLEETCORE_MASTER_KEY, from 'fleetcore keygen'), or -allow-unsealed (FLEETCORE_ALLOW_UNSEALED=1) for development, where secrets and the CA key are stored unencrypted"))
		}
		logger.Info("msg", "no key: secrets and the CA key are stored unencrypted (-allow-unsealed). Never run like this with real devices")
	}
	if err := server.ValidateSCEPValidityDays(*scepDays); err != nil {
		fatal(logger, fmt.Errorf("-scep-validity-days: %w", err))
	}
	if *cmdRetention == 0 {
		logger.Info("msg", "command retention is off (FLEETCORE_COMMAND_RETENTION is unset): every command and every result a device sent is kept for ever and the database grows without bound; set it (for example 2160h) to delete answered commands after that time")
	}
	if *cmdRetention < 0 || (*cmdRetention > 0 && *cmdRetention < 24*time.Hour) {
		fatal(logger, errors.New("-command-retention must be 0 (keep everything) or at least 24h"))
	}
	if *apiKey != "" && len(*apiKey) < minSecretLen {
		fatal(logger, fmt.Errorf("-api-key must be at least %d characters (use: fleetcore keygen, or openssl rand -hex 24)", minSecretLen))
	}
	if *metricsToken != "" && len(*metricsToken) < minSecretLen {
		fatal(logger, fmt.Errorf("-metrics-token must be at least %d characters", minSecretLen))
	}
	if *enrollSec != "" && len(*enrollSec) < minSecretLen {
		logger.Info("msg", "-enroll-secret is shorter than the length that withstands guessing; use at least "+strconv.Itoa(minSecretLen)+" random characters", "length", len(*enrollSec))
	}
	if !strings.HasPrefix(*base, "https://") {
		logger.Info("msg", "-url is not https: the enrollment profile sends devices to this address, and the management and device traffic carries secrets; set FLEETCORE_URL to the public https address (TLS may end at a proxy in front)", "url", *base)
	}
	clientOpts := options.Client().ApplyURI(*uri)
	if *mongoCert != "" {
		if clientOpts, err = provision.X509Options(*uri, *mongoCert, *mongoCA); err != nil {
			fatal(logger, err)
		}
	}
	mc, err := mongo.Connect(clientOpts)
	if err != nil {
		fatal(logger, err)
	}
	defer mc.Disconnect(context.Background())
	docs, closeDocs, err := openDocs(ctx, *storeKind, *pgURL)
	if err != nil {
		fatal(logger, err)
	}
	defer closeDocs()
	opts := []mongodb.Option{mongodb.WithClient(mc), mongodb.WithDatabase(*dbName)}
	if sealer != nil {
		opts = append(opts, mongodb.WithSealer(sealer))
	}
	if *tenant != "" {
		opts = append(opts, mongodb.WithTenant(*tenant))
	}
	store, err := mongodb.New(ctx, opts...)
	if err != nil {
		fatal(logger, err)
	}
	var adminPool *x509.CertPool
	if *adminCA != "" {
		if *tlsCert == "" && *acme == "" {
			fatal(logger, errors.New("-admin-ca needs this server to terminate TLS (-tls-cert and -tls-key, or -autocert): the client certificate is read from the connection"))
		}
		pem, err := os.ReadFile(*adminCA)
		if err != nil {
			fatal(logger, err)
		}
		adminPool = x509.NewCertPool()
		if !adminPool.AppendCertsFromPEM(pem) {
			fatal(logger, errors.New("no certificate in the -admin-ca file"))
		}
	}
	var acmeCfg *server.ACMEConfig
	if *acmeOn || *acmeEnroll {
		acmeCfg = &server.ACMEConfig{ForEnrollment: *acmeEnroll, AllowUnassigned: *acmeOpen}
	}
	var relaySinks []relay.Sink
	relayTypes := relay.SplitList(*relayTypesFlag)
	if bad := relay.ValidPatterns(relayTypes); bad != "" {
		fatal(logger, fmt.Errorf("-relay-types: %q matches no event type", bad))
	}
	if *relayNATS != "" {
		nc, err := nats.Connect(*relayNATS, nats.Name("fleetcore-relay"), nats.MaxReconnects(-1))
		if err != nil {
			fatal(logger, fmt.Errorf("-relay-nats: %w", err))
		}
		defer nc.Close()
		relaySinks = append(relaySinks, relay.Sink{Name: "nats", Out: &relay.NATS{Conn: nc, Prefix: *relayPfx, Stream: *relayJS}, Types: relayTypes})
	}
	if *relayHook != "" {
		relaySinks = append(relaySinks, relay.Sink{Name: "webhook", Out: &relay.Webhook{URL: *relayHook, Secret: []byte(*relaySec)}, Types: relayTypes})
	}
	if *storeKind == "postgres" && (len(relaySinks) > 0 || *metricsOn) {
		logger.Info("msg", "-store=postgres: the event relay's vault.access events and the vault gauges in /metrics read MongoDB and stay empty for vault data stored in Postgres")
	}
	namedKeys := map[string]string{}
	for _, pair := range strings.Split(*apiKeys, ",") {
		if pair = strings.TrimSpace(pair); pair == "" {
			continue
		}
		name, key, ok := strings.Cut(pair, ":")
		if !ok || name == "" || len(key) < 16 {
			fatal(logger, errors.New("-api-keys wants name:key pairs, each key at least 16 characters"))
		}
		namedKeys[name] = key
	}
	if *enrollSec == "" && *enrollURL == "" && !*enrollOpen {
		logger.Info("msg", "enrollment is closed: only an enrollment link (POST /v1/enrollment-links) opens it. Set -enroll-secret or -enroll-auth-url, or -enroll-open to let anyone download the profile (ADE and account-driven enrollment are unaffected)")
	}
	var metricSet *metrics.Metrics
	if *metricsOn {
		metricSet = metrics.New(version)
	}
	var uaCfg *server.UserAuthConfig
	if *uaRealm != "" {
		uaCfg = &server.UserAuthConfig{Realm: *uaRealm, RequireToken: *uaRequire}
		if *uaUsers != "" {
			d, err := userauth.LoadFileDirectory(*uaUsers)
			if err != nil {
				fatal(logger, err)
			}
			uaCfg.Directory = d
		}
		if *uaVerify != "" {
			uaCfg.Verifier = &userauth.HTTPVerifier{URL: *uaVerify, Secret: *uaSecret}
		}
		if uaCfg.Directory == nil && uaCfg.Verifier == nil {
			fatal(logger, errors.New("-ua-realm needs -ua-users or -ua-verify-url"))
		}
	}
	var byodCfg *server.BYODConfig
	if *byodIssuer != "" {
		if *byodJWKS == "" || *byodAud == "" {
			fatal(logger, errors.New("-byod-issuer needs -byod-jwks and -byod-audience"))
		}
		byodCfg = &server.BYODConfig{Auth: &byod.OIDC{Issuer: *byodIssuer, JWKSURL: *byodJWKS, Audience: *byodAud, Claim: *byodClaim}, LoginURL: *byodLogin}
	}
	srv, err := server.New(ctx, server.Config{
		BaseURL: *base, Organization: *org, Storage: store, PKIDB: mc.Database(*dbName), PKITenant: *tenant, Docs: docs,
		CAPass: *caPass, CertSource: server.CertSource(*source), CertHeader: *header, APIKey: *apiKey, Logger: logger, Debug: *debug, Version: version, NoFeeds: *noFeeds, Sealer: sealer, AdminCA: adminPool, BYOD: byodCfg, MAIDDEPName: *maidDEP, ACME: acmeCfg, UserAuth: uaCfg,
		APIKeys: namedKeys, Metrics: metricSet, MetricsToken: *metricsToken, RelaySinks: relaySinks, EventsAllowPrivate: *eventsPrivate, EnrollAuthorize: enrollAuthorizer(*enrollSec, *enrollURL, *enrollOpen), SeparateCheckin: *sepCheckin, TrustForwardedFor: *trustXFF, SCEPRateLimit: *scepRate, CommandRetention: *cmdRetention, SCEPValidityDays: *scepDays, ChallengeTTL: *challengeT, WebhookURL: *webhookURL, WebhookHMACKey: *webhookKey,
	})
	if err != nil {
		fatal(logger, err)
	}

	var workers sync.WaitGroup // the event relay and its dispatcher; Run (below) waits for its own
	if srv.Relay != nil && !*rekey {
		workers.Add(2)
		go func() { defer workers.Done(); _ = srv.Relay.Run(ctx) }()
		go func() { defer workers.Done(); srv.Dispatcher.Run(ctx) }()
	}
	if *rekey {
		res, err := srv.Rekey(ctx)
		for k, v := range res {
			fmt.Printf("%-14s %d changed\n", k, v)
		}
		if err != nil {
			fatal(logger, err)
		}
		return
	}
	background := make(chan struct{})
	go func() {
		defer close(background)
		if err := srv.Run(ctx); err != nil {
			logger.Info("msg", "background work stopped", "err", err)
		}
		workers.Wait()
	}()
	// Timeouts bound what one slow or silent client can hold: the headers, the whole request body (the largest are uploads of blueprints and assets), and an idle kept-alive connection.
	// There is no write timeout because the event stream (GET /v1/events/stream) is a long response.
	hs := &http.Server{Addr: *listen, Handler: srv.Handler, ReadHeaderTimeout: 15 * time.Second, ReadTimeout: 5 * time.Minute, IdleTimeout: 2 * time.Minute, MaxHeaderBytes: 64 << 10}
	var serve func() error
	switch {
	case *acme != "":
		m := &autocert.Manager{Prompt: autocert.AcceptTOS, HostPolicy: autocert.HostWhitelist(*acme), Cache: autocert.DirCache(*acmeDir)}
		cfg := m.TLSConfig()
		if *source == "tls" {
			cfg.ClientAuth = tls.RequestClientCert
		}
		hs.Addr, hs.TLSConfig = ":443", cfg
		redirect := &http.Server{Addr: ":80", Handler: m.HTTPHandler(nil), ReadHeaderTimeout: 10 * time.Second, ReadTimeout: 30 * time.Second, WriteTimeout: 30 * time.Second, IdleTimeout: time.Minute, MaxHeaderBytes: 16 << 10}
		go func() {
			if err := redirect.ListenAndServe(); err != nil && !errors.Is(err, http.ErrServerClosed) {
				logger.Info("msg", "port 80 listener stopped", "err", err)
			}
		}()
		defer redirect.Close()
		serve = func() error { return hs.ListenAndServeTLS("", "") }
	case *tlsCert != "" && *tlsKey != "":
		cfg, err := srv.TLSConfig(*tlsCert, *tlsKey)
		if err != nil {
			fatal(logger, err)
		}
		hs.TLSConfig = cfg
		serve = func() error { return hs.ListenAndServeTLS("", "") }
	default:
		if *source == "tls" {
			fatal(logger, errors.New("cert-source=tls needs TLS here: give -tls-cert and -tls-key, or -autocert, or put a proxy in front and use cert-source=signature"))
		}
		serve = hs.ListenAndServe
	}
	// On SIGTERM or SIGINT: stop taking requests, let the ones in flight finish (up to 25 seconds), then let the background work (the reconciler, the webhook outbox, the syncers) stop and
	// return, so the deferred disconnects run after the work is done. serve returns the moment Shutdown is called; the process must wait for Shutdown, not exit with it.
	drained := make(chan struct{})
	go func() {
		defer close(drained)
		<-ctx.Done()
		logger.Info("msg", "shutting down: finishing requests in flight")
		c, cancel := context.WithTimeout(context.Background(), 25*time.Second)
		defer cancel()
		if err := hs.Shutdown(c); err != nil {
			logger.Info("msg", "shutdown did not finish in time; closing connections", "err", err)
			_ = hs.Close()
		}
		select {
		case <-background:
		case <-time.After(10 * time.Second):
			logger.Info("msg", "background work did not stop within 10 seconds")
		}
	}()
	logger.Info("msg", "fleetcore listening", "addr", hs.Addr, "url", *base, "version", version, "cert_source", strings.ToLower(*source))
	if err := serve(); err != nil && !errors.Is(err, http.ErrServerClosed) {
		fatal(logger, err)
	}
	<-drained
	logger.Info("msg", "stopped")
}

func fatal(l interface{ Info(...interface{}) }, err error) {
	l.Info("msg", "fatal", "err", err)
	os.Exit(1)
}

// tenantSealer builds the sealer for this tenant: from the tenant's own keys (preferred: the server never sees the master key), from master keys, or from the CA passphrase when that is all
// there is. nil means no encryption (development).
func tenantSealer(tenantKeys, masterKeys, masterFile, passphrase, tenant string) (seal.Interface, error) {
	if tenantKeys != "" {
		return seal.ForTenantKeys(tenant, seal.ParseTenantKeys(tenantKeys)...)
	}
	if masterFile != "" {
		b, err := os.ReadFile(masterFile)
		if err != nil {
			return nil, err
		}
		masterKeys = string(b)
	}
	switch {
	case masterKeys != "":
		ks, err := seal.ParseKeys(masterKeys)
		if err != nil {
			return nil, err
		}
		ring, err := seal.NewKeyring(ks...)
		if err != nil {
			return nil, err
		}
		return ring.For(tenant), nil
	case passphrase != "":
		ring, err := seal.FromPassphrase(passphrase)
		if err != nil {
			return nil, err
		}
		return ring.For(tenant), nil
	}
	return nil, nil
}
