package mongodb

import (
	"context"
	"errors"
	"time"

	"github.com/netquor/fleetcore/fleetcore/listing"
	"go.mongodb.org/mongo-driver/v2/bson"
	"go.mongodb.org/mongo-driver/v2/mongo"
	"go.mongodb.org/mongo-driver/v2/mongo/options"
)

// tokenPrefix is how much of a push token the API shows.
const tokenPrefix = 8

// GetPushToken returns the token state of an enrollment; nil when there is no such enrollment.
func (s *MongoDBStorage) GetPushToken(ctx context.Context, id string) (*listing.PushToken, error) {
	var d struct {
		ID        string    `bson:"id"`
		Topic     string    `bson:"topic"`
		Token     string    `bson:"token_hex"`
		ClearedAt time.Time `bson:"push_cleared_at"`
		Failure   *struct {
			Status int       `bson:"status"`
			Reason string    `bson:"reason"`
			At     time.Time `bson:"at"`
		} `bson:"push_failure"`
	}
	err := s.db.Collection(cEnrollments).FindOne(ctx, bson.D{{Key: "_id", Value: s.pk(id)}},
		options.FindOne().SetProjection(bson.D{{Key: "id", Value: 1}, {Key: "topic", Value: 1}, {Key: "token_hex", Value: 1}, {Key: "push_cleared_at", Value: 1}, {Key: "push_failure", Value: 1}})).Decode(&d)
	if errors.Is(err, mongo.ErrNoDocuments) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	t := &listing.PushToken{ID: d.ID, Topic: d.Topic, HasToken: d.Token != "", ClearedAt: d.ClearedAt}
	if d.Token != "" {
		t.Token = d.Token[:min(tokenPrefix, len(d.Token))]
	}
	if d.Failure != nil {
		t.Failure = &listing.PushFailure{Status: d.Failure.Status, Reason: d.Failure.Reason, At: d.Failure.At}
		t.Stale = d.Token != ""
	}
	return t, nil
}

// ClearPushToken forgets the token and the push magic of an enrollment, and the refusal that was recorded for it. The device sends both again with its next TokenUpdate; until then pushes
// for the enrollment are not sent (RetrievePushInfo leaves it out).
func (s *MongoDBStorage) ClearPushToken(ctx context.Context, id string) (bool, error) {
	res, err := s.db.Collection(cEnrollments).UpdateOne(ctx, bson.D{{Key: "_id", Value: s.pk(id)}}, bson.D{
		{Key: "$set", Value: bson.D{{Key: "token_hex", Value: ""}, {Key: "push_magic", Value: ""}, {Key: "push_cleared_at", Value: now()}, {Key: "updated_at", Value: now()}}},
		{Key: "$unset", Value: bson.D{{Key: "push_failure", Value: ""}}},
	})
	if err != nil {
		return false, err
	}
	return res.MatchedCount > 0, nil
}

// RecordPushOutcomes stores the refusals and clears the refusal recorded for enrollments whose push APNs accepted since.
func (s *MongoDBStorage) RecordPushOutcomes(ctx context.Context, failed map[string]listing.PushFailure, accepted []string) error {
	for id, f := range failed {
		if _, err := s.db.Collection(cEnrollments).UpdateOne(ctx, bson.D{{Key: "_id", Value: s.pk(id)}},
			bson.D{{Key: "$set", Value: bson.D{{Key: "push_failure", Value: bson.D{{Key: "status", Value: f.Status}, {Key: "reason", Value: f.Reason}, {Key: "at", Value: f.At}}}}}}); err != nil {
			return err
		}
	}
	if len(accepted) == 0 {
		return nil
	}
	pks := make(bson.A, len(accepted))
	for i, id := range accepted {
		pks[i] = s.pk(id)
	}
	// tenant-ok: the ids in the filter are keyed with s.pk above
	_, err := s.db.Collection(cEnrollments).UpdateMany(ctx, bson.D{{Key: "_id", Value: bson.D{{Key: "$in", Value: pks}}}, {Key: "push_failure", Value: bson.D{{Key: "$exists", Value: true}}}},
		bson.D{{Key: "$unset", Value: bson.D{{Key: "push_failure", Value: ""}}}})
	return err
}
