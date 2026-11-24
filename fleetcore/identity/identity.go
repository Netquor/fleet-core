// Package identity answers when each device's identity certificate expires. The certificates are issued by the SCEP service (collection pki_certs, see package pki) and each device's
// enrollment is tied to the certificates it presented by their fingerprints (cert_auth_associations, see storage/mongodb); this joins the two.
//
// A device may hold several certificates: every re-enrollment issues a new one and the old one stays valid until it expires. The certificate that counts is the one that expires last, so a
// device that got a fresh certificate is no longer reported because of the old one. A certificate that was issued but never used by an enrolled device (an enrollment that was
// abandoned) belongs to no device and is not reported either.
package identity

import (
	"context"
	"sort"
	"time"

	"go.mongodb.org/mongo-driver/v2/bson"
	"go.mongodb.org/mongo-driver/v2/mongo"
	"go.mongodb.org/mongo-driver/v2/mongo/options"
)

// The collections of the SCEP depot and of the MDM storage's certificate associations. They are named here, not imported, so this package depends on neither.
const (
	collCerts = "pki_certs"
	collAssoc = "cert_auth_associations"
)

// batch is how many values one $in filter carries.
const batch = 500

// Cert is a device's current identity certificate.
type Cert struct {
	// EnrollmentID identifies the device (its device-channel enrollment, the ID of the device in every other API).
	EnrollmentID string    `json:"enrollment_id,omitempty"`
	CommonName   string    `json:"common_name"`
	Serial       string    `json:"serial"`
	Fingerprint  string    `json:"sha256"`
	NotBefore    time.Time `json:"not_before"`
	NotAfter     time.Time `json:"not_after"`
	// ExpiresInSeconds is how long the certificate has left when the answer was made; negative once it has expired.
	ExpiresInSeconds int64 `json:"expires_in_seconds"`
	// Expired is true once the certificate is past NotAfter: a device that has nothing newer is refused at its next request.
	Expired bool `json:"expired"`
}

// Directory reads the identity certificates of one tenant's database. Tenant is empty when the database belongs to one tenant.
type Directory struct {
	DB     *mongo.Database
	Tenant string
	// Now is the clock; nil means time.Now.
	Now func() time.Time
}

func (d Directory) now() time.Time {
	if d.Now != nil {
		return d.Now().UTC()
	}
	return time.Now().UTC()
}

func (d Directory) scope(f bson.D) bson.D {
	if d.Tenant == "" {
		return f
	}
	return append(bson.D{{Key: "t", Value: d.Tenant}}, f...)
}

type certRow struct {
	CN        string    `bson:"cn"`
	Serial    string    `bson:"serial"`
	NotBefore time.Time `bson:"not_before"`
	NotAfter  time.Time `bson:"not_after"`
	SHA256    string    `bson:"sha256"`
}

var certProjection = bson.D{{Key: "cn", Value: 1}, {Key: "serial", Value: 1}, {Key: "not_before", Value: 1}, {Key: "not_after", Value: 1}, {Key: "sha256", Value: 1}}

func (d Directory) cert(r certRow, enrollment string, now time.Time) Cert {
	return Cert{
		EnrollmentID: enrollment, CommonName: r.CN, Serial: r.Serial, Fingerprint: r.SHA256, NotBefore: r.NotBefore, NotAfter: r.NotAfter,
		ExpiresInSeconds: int64(r.NotAfter.Sub(now) / time.Second), Expired: !r.NotAfter.After(now),
	}
}

func chunks[T any](all []T) [][]T {
	var out [][]T
	for len(all) > 0 {
		n := min(batch, len(all))
		out = append(out, all[:n])
		all = all[n:]
	}
	return out
}

// hashesOf returns the fingerprints each enrollment is associated with.
func (d Directory) hashesOf(ctx context.Context, ids []string) (map[string][]string, error) {
	out := map[string][]string{}
	for _, part := range chunks(ids) {
		cur, err := d.DB.Collection(collAssoc).Find(ctx, d.scope(bson.D{{Key: "id", Value: bson.D{{Key: "$in", Value: part}}}}), options.Find().SetProjection(bson.D{{Key: "id", Value: 1}, {Key: "sha256", Value: 1}}))
		if err != nil {
			return nil, err
		}
		var rows []struct {
			ID   string `bson:"id"`
			Hash string `bson:"sha256"`
		}
		if err := cur.All(ctx, &rows); err != nil {
			return nil, err
		}
		for _, r := range rows {
			out[r.ID] = append(out[r.ID], r.Hash)
		}
	}
	return out, nil
}

// enrollmentsOf returns the enrollment each fingerprint is associated with.
func (d Directory) enrollmentsOf(ctx context.Context, hashes []string) (map[string]string, error) {
	out := map[string]string{}
	for _, part := range chunks(hashes) {
		cur, err := d.DB.Collection(collAssoc).Find(ctx, d.scope(bson.D{{Key: "sha256", Value: bson.D{{Key: "$in", Value: part}}}}), options.Find().SetProjection(bson.D{{Key: "id", Value: 1}, {Key: "sha256", Value: 1}}))
		if err != nil {
			return nil, err
		}
		var rows []struct {
			ID   string `bson:"id"`
			Hash string `bson:"sha256"`
		}
		if err := cur.All(ctx, &rows); err != nil {
			return nil, err
		}
		for _, r := range rows {
			out[r.Hash] = r.ID
		}
	}
	return out, nil
}

// certsByHash returns the certificates that carry the fingerprints and are not revoked.
func (d Directory) certsByHash(ctx context.Context, hashes []string) (map[string]certRow, error) {
	out := map[string]certRow{}
	for _, part := range chunks(hashes) {
		cur, err := d.DB.Collection(collCerts).Find(ctx, d.scope(bson.D{{Key: "sha256", Value: bson.D{{Key: "$in", Value: part}}}, {Key: "revoked", Value: false}}), options.Find().SetProjection(certProjection))
		if err != nil {
			return nil, err
		}
		var rows []certRow
		if err := cur.All(ctx, &rows); err != nil {
			return nil, err
		}
		for _, r := range rows {
			out[r.SHA256] = r
		}
	}
	return out, nil
}

// latest returns, for each enrollment, the certificate that expires last among those its enrollment is associated with.
func (d Directory) latest(ctx context.Context, ids []string, now time.Time) (map[string]Cert, error) {
	byID, err := d.hashesOf(ctx, ids)
	if err != nil {
		return nil, err
	}
	var all []string
	for _, hs := range byID {
		all = append(all, hs...)
	}
	certs, err := d.certsByHash(ctx, all)
	if err != nil {
		return nil, err
	}
	out := map[string]Cert{}
	for id, hs := range byID {
		var best *certRow
		for _, h := range hs {
			if c, ok := certs[h]; ok && (best == nil || c.NotAfter.After(best.NotAfter)) {
				c := c
				best = &c
			}
		}
		if best != nil {
			out[id] = d.cert(*best, id, now)
		}
	}
	return out, nil
}

// ForEnrollments returns the current identity certificate of each of the devices (by enrollment ID); a device with none is left out of the answer.
func (d Directory) ForEnrollments(ctx context.Context, ids []string) (map[string]Cert, error) {
	if len(ids) == 0 {
		return map[string]Cert{}, nil
	}
	return d.latest(ctx, ids, d.now())
}

// candidates returns the not revoked certificates that expire by before (and after after, when it is not zero), the soonest first, from the offset on.
func (d Directory) candidates(ctx context.Context, after, before time.Time, skip, limit int64) ([]certRow, error) {
	na := bson.D{{Key: "$lte", Value: before}}
	if !after.IsZero() {
		na = append(bson.D{{Key: "$gt", Value: after}}, na...)
	}
	opt := options.Find().SetSort(bson.D{{Key: "not_after", Value: 1}, {Key: "serial", Value: 1}}).SetProjection(certProjection).SetSkip(skip)
	if limit > 0 {
		opt.SetLimit(limit)
	}
	cur, err := d.DB.Collection(collCerts).Find(ctx, d.scope(bson.D{{Key: "revoked", Value: false}, {Key: "not_after", Value: na}}), opt)
	if err != nil {
		return nil, err
	}
	var rows []certRow
	return rows, cur.All(ctx, &rows)
}

// current keeps the candidates that are a device's current certificate: tied to an enrollment, and the one of that enrollment that expires last. Each comes with its enrollment.
func (d Directory) current(ctx context.Context, rows []certRow, now time.Time) ([]Cert, error) {
	hashes := make([]string, 0, len(rows))
	for _, r := range rows {
		if r.SHA256 != "" {
			hashes = append(hashes, r.SHA256)
		}
	}
	owner, err := d.enrollmentsOf(ctx, hashes)
	if err != nil {
		return nil, err
	}
	seen := map[string]bool{}
	var ids []string
	for _, id := range owner {
		if !seen[id] {
			seen[id] = true
			ids = append(ids, id)
		}
	}
	latest, err := d.latest(ctx, ids, now)
	if err != nil {
		return nil, err
	}
	var out []Cert
	for _, r := range rows {
		id, ok := owner[r.SHA256]
		if !ok {
			continue
		}
		if l, ok := latest[id]; ok && l.Fingerprint == r.SHA256 {
			out = append(out, l)
		}
	}
	return out, nil
}

// Expiring returns the devices whose current identity certificate expires within the period from now, with the ones that have expired already, the soonest first. total is how many there
// are; at most limit of them are returned (limit 0 returns all).
func (d Directory) Expiring(ctx context.Context, within time.Duration, limit int) (certs []Cert, total int, err error) {
	now := d.now()
	rows, err := d.candidates(ctx, time.Time{}, now.Add(within), 0, 0)
	if err != nil {
		return nil, 0, err
	}
	var all []Cert
	for _, part := range chunks(rows) {
		c, err := d.current(ctx, part, now)
		if err != nil {
			return nil, 0, err
		}
		all = append(all, c...)
	}
	// A device's certificates can fall in different chunks, but only the one that expires last is current, so each device appears once; the sort keeps the order the caller reads.
	sort.SliceStable(all, func(i, j int) bool { return all[i].NotAfter.Before(all[j].NotAfter) })
	total = len(all)
	if limit > 0 && len(all) > limit {
		all = all[:limit]
	}
	return all, total, nil
}

// Soonest returns the current certificate that expires next among those still valid (nil when no device has one). A certificate that has expired is not considered: those are what
// Expiring reports.
func (d Directory) Soonest(ctx context.Context) (*Cert, error) {
	now := d.now()
	far := now.AddDate(100, 0, 0)
	const page = 100
	// The soonest certificate of a device is almost always its current one, so the first page answers; superseded or orphaned certificates are skipped, a page at a time.
	for skip := int64(0); skip < 50*page; skip += page {
		rows, err := d.candidates(ctx, now, far, skip, page)
		if err != nil {
			return nil, err
		}
		c, err := d.current(ctx, rows, now)
		if err != nil {
			return nil, err
		}
		if len(c) > 0 {
			sort.SliceStable(c, func(i, j int) bool { return c[i].NotAfter.Before(c[j].NotAfter) })
			return &c[0], nil
		}
		if len(rows) < page {
			return nil, nil
		}
	}
	return nil, nil
}
