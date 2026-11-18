// Package enrolllink makes enrollment links: a code that lets one person (or one invitation) download the enrollment profile, with parameters that the enrolled device then sends back
// on every check-in (an invite token, for example). The management API mints them (POST /v1/enrollment-links); the profile endpoint redeems them (/enroll?code=...).
// Only a hash of the code is stored: a copy of the database cannot be used to enroll a device.
package enrolllink

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"net/http"
	"strings"
	"time"

	"go.mongodb.org/mongo-driver/v2/bson"
	"go.mongodb.org/mongo-driver/v2/mongo"
	"go.mongodb.org/mongo-driver/v2/mongo/options"
)

const (
	collection = "enroll_links"
	// DefaultTTL is how long a link works when the request does not say.
	DefaultTTL = 7 * 24 * time.Hour
	// MaxTTL is the longest a link may live.
	MaxTTL = 90 * 24 * time.Hour
)

// Link is one enrollment link.
type Link struct {
	// ID names the link for revoking and inspecting it; it is not the code.
	ID string `json:"id" bson:"id"`
	// Code is only set when the link is minted: it is not stored.
	Code string `json:"code,omitempty" bson:"-"`
	// User is who the link is for (a label the API keeps; put whatever the check-in must carry in URLParams).
	User string `json:"user,omitempty" bson:"user"`
	// URLParams are added to the check-in and command URLs of the profile, so every request of the device carries them (webhook url_params).
	URLParams map[string]string `json:"url_params,omitempty" bson:"url_params"`
	// SingleUse links work once.
	SingleUse bool       `json:"single_use" bson:"single_use"`
	Uses      int        `json:"uses" bson:"uses"`
	CreatedAt time.Time  `json:"created_at" bson:"created_at"`
	CreatedBy string     `json:"created_by,omitempty" bson:"created_by"`
	ExpiresAt time.Time  `json:"expires_at" bson:"expires_at"`
	UsedAt    *time.Time `json:"used_at,omitempty" bson:"used_at,omitempty"`
}

// Store keeps links in MongoDB, scoped to a tenant like the other collections.
type Store struct {
	c   *mongo.Collection
	tid string
	// Now is the clock (tests set it).
	Now func() time.Time
}

// NewStore returns the store and makes its indexes. tenant may be empty (the database belongs to one tenant).
func NewStore(ctx context.Context, db *mongo.Database, tenant string) (*Store, error) {
	s := &Store{c: db.Collection(collection), tid: tenant}
	if _, err := s.c.Indexes().CreateMany(ctx, []mongo.IndexModel{
		{Keys: bson.D{{Key: "expires_at", Value: 1}}, Options: options.Index().SetExpireAfterSeconds(7 * 24 * 3600)}, // expired links are kept a week, then go
		{Keys: s.lead(bson.D{{Key: "id", Value: 1}})},
	}); err != nil {
		return nil, err
	}
	return s, nil
}

func (s *Store) lead(k bson.D) bson.D {
	if s.tid == "" {
		return k
	}
	return append(bson.D{{Key: "t", Value: 1}}, k...)
}

func (s *Store) now() time.Time {
	if s.Now != nil {
		return s.Now()
	}
	return time.Now().UTC()
}

func (s *Store) key(codeHash string) string {
	if s.tid == "" {
		return codeHash
	}
	return s.tid + "\x1f" + codeHash
}

func (s *Store) scope(f bson.D) bson.D {
	if s.tid == "" {
		return f
	}
	return append(bson.D{{Key: "t", Value: s.tid}}, f...)
}

func hashCode(code string) string {
	h := sha256.Sum256([]byte("fleetcore-enroll-link\x00" + code))
	return hex.EncodeToString(h[:])
}

// ErrInvalid is returned for a request the API cannot honor.
var ErrInvalid = errors.New("invalid enrollment link")

// Mint makes a link and returns it with its code (shown once). ttl 0 uses DefaultTTL.
func (s *Store) Mint(ctx context.Context, l Link, ttl time.Duration, by string) (*Link, error) {
	if ttl == 0 {
		ttl = DefaultTTL
	}
	if ttl < 0 || ttl > MaxTTL {
		return nil, ErrInvalid
	}
	for k, v := range l.URLParams {
		if k == "" || strings.ContainsAny(k, "\x00") || len(k) > 64 || len(v) > 512 {
			return nil, ErrInvalid
		}
	}
	b := make([]byte, 24)
	if _, err := rand.Read(b); err != nil {
		return nil, err
	}
	code := base64.RawURLEncoding.EncodeToString(b)
	h := hashCode(code)
	l.ID = h[:16]
	l.Code = code
	l.CreatedAt = s.now()
	l.CreatedBy = by
	l.ExpiresAt = l.CreatedAt.Add(ttl)
	l.Uses = 0
	l.UsedAt = nil
	doc := bson.D{{Key: "_id", Value: s.key(h)}, {Key: "id", Value: l.ID}, {Key: "user", Value: l.User}, {Key: "url_params", Value: l.URLParams}, {Key: "single_use", Value: l.SingleUse},
		{Key: "uses", Value: 0}, {Key: "created_at", Value: l.CreatedAt}, {Key: "created_by", Value: by}, {Key: "expires_at", Value: l.ExpiresAt}}
	if s.tid != "" {
		doc = append(bson.D{{Key: "t", Value: s.tid}}, doc...)
	}
	if _, err := s.c.InsertOne(ctx, doc); err != nil {
		return nil, err
	}
	return &l, nil
}

// Redeem finds the live link a code belongs to and counts the use. nil, nil when the code is unknown, expired, revoked, or a single-use link already used.
func (s *Store) Redeem(ctx context.Context, code string) (*Link, error) {
	if code == "" {
		return nil, nil
	}
	h := hashCode(code)
	now := s.now()
	filter := bson.D{{Key: "_id", Value: s.key(h)}, {Key: "expires_at", Value: bson.D{{Key: "$gt", Value: now}}},
		{Key: "$or", Value: bson.A{bson.D{{Key: "single_use", Value: false}}, bson.D{{Key: "uses", Value: 0}}}}}
	var l Link
	err := s.c.FindOneAndUpdate(ctx, filter, bson.D{{Key: "$inc", Value: bson.D{{Key: "uses", Value: 1}}}, {Key: "$set", Value: bson.D{{Key: "used_at", Value: now}}}},
		options.FindOneAndUpdate().SetReturnDocument(options.After)).Decode(&l)
	if errors.Is(err, mongo.ErrNoDocuments) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	return &l, nil
}

// Get returns a link by ID (without its code); nil when there is none.
func (s *Store) Get(ctx context.Context, id string) (*Link, error) {
	var l Link
	err := s.c.FindOne(ctx, s.scope(bson.D{{Key: "id", Value: id}})).Decode(&l)
	if errors.Is(err, mongo.ErrNoDocuments) {
		return nil, nil
	}
	return &l, err
}

// Revoke removes a link; false when there was none.
func (s *Store) Revoke(ctx context.Context, id string) (bool, error) {
	res, err := s.c.DeleteOne(ctx, s.scope(bson.D{{Key: "id", Value: id}}))
	return err == nil && res.DeletedCount > 0, err
}

// API serves the management endpoints. Mount it with http.StripPrefix("/v1"):
//
//	POST   /enrollment-links        {"user","url_params","ttl_seconds","single_use"}  ->  201 {id, code, url, expires_at, ...}
//	GET    /enrollment-links/{id}   the link without its code (uses, used_at, expires_at)
//	DELETE /enrollment-links/{id}   204
type API struct {
	Store *Store
	// EnrollURL is the profile endpoint a minted link points at, for example https://mdm.example.com/enroll.
	EnrollURL string
	// Actor names who is calling (the management login), for the record.
	Actor func(context.Context) string
}

// Handler returns the endpoints.
func (a *API) Handler() http.Handler {
	write := func(w http.ResponseWriter, code int, v any) {
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(code)
		_ = json.NewEncoder(w).Encode(v)
	}
	mux := http.NewServeMux()
	mux.HandleFunc("POST /enrollment-links", func(w http.ResponseWriter, r *http.Request) {
		var req struct {
			User       string            `json:"user"`
			URLParams  map[string]string `json:"url_params"`
			TTLSeconds int               `json:"ttl_seconds"`
			SingleUse  bool              `json:"single_use"`
		}
		if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 1<<16)).Decode(&req); err != nil {
			write(w, 400, map[string]any{"error": "the body must be JSON: " + err.Error()})
			return
		}
		by := ""
		if a.Actor != nil {
			by = a.Actor(r.Context())
		}
		l, err := a.Store.Mint(r.Context(), Link{User: req.User, URLParams: req.URLParams, SingleUse: req.SingleUse}, time.Duration(req.TTLSeconds)*time.Second, by)
		if errors.Is(err, ErrInvalid) {
			write(w, 422, map[string]any{"error": "ttl_seconds must be 0 (default 7 days) to 90 days, and url_params keys and values must be short, non-empty strings"})
			return
		}
		if err != nil {
			write(w, 500, map[string]any{"error": err.Error()})
			return
		}
		write(w, 201, struct {
			*Link
			URL string `json:"url"`
		}{l, a.EnrollURL + "?code=" + l.Code})
	})
	mux.HandleFunc("GET /enrollment-links/{id}", func(w http.ResponseWriter, r *http.Request) {
		l, err := a.Store.Get(r.Context(), r.PathValue("id"))
		switch {
		case err != nil:
			write(w, 500, map[string]any{"error": err.Error()})
		case l == nil:
			write(w, 404, map[string]any{"error": "not found"})
		default:
			write(w, 200, l)
		}
	})
	mux.HandleFunc("DELETE /enrollment-links/{id}", func(w http.ResponseWriter, r *http.Request) {
		if _, err := a.Store.Revoke(r.Context(), r.PathValue("id")); err != nil {
			write(w, 500, map[string]any{"error": err.Error()})
			return
		}
		w.WriteHeader(204)
	})
	return mux
}
