package mongodb

import (
	"context"
	"errors"
	"strconv"
	"time"

	"github.com/netquor/fleetcore/cryptoutil"
	"github.com/netquor/fleetcore/storage"

	"go.mongodb.org/mongo-driver/v2/bson"
	"go.mongodb.org/mongo-driver/v2/mongo"
	"go.mongodb.org/mongo-driver/v2/mongo/options"
)

// RetrievePushCert returns the push certificate and key for the topic, and its stale token.
func (s *MongoDBStorage) RetrievePushCert(ctx context.Context, topic string) ([]byte, []byte, string, error) {
	var d struct {
		Cert  string `bson:"cert_pem"`
		Key   string `bson:"key_pem"`
		Stale int    `bson:"stale_token"`
	}
	if err := s.db.Collection(cPushCerts).FindOne(ctx, bson.D{{Key: "_id", Value: s.pk(topic)}}).Decode(&d); err != nil {
		return nil, nil, "", err
	}
	key, err := s.open("mdm.pushkey", d.Key)
	if err != nil {
		return nil, nil, "", err
	}
	return []byte(d.Cert), key, strconv.Itoa(d.Stale), nil
}

// IsPushCertStale reports whether the push certificate was replaced since staleToken was handed out.
func (s *MongoDBStorage) IsPushCertStale(ctx context.Context, topic, staleToken string) (bool, error) {
	have, err := strconv.Atoi(staleToken)
	if err != nil {
		return true, err
	}
	var d struct {
		Stale int `bson:"stale_token"`
	}
	err = s.db.Collection(cPushCerts).FindOne(ctx, bson.D{{Key: "_id", Value: s.pk(topic)}}, options.FindOne().SetProjection(bson.D{{Key: "stale_token", Value: 1}})).Decode(&d)
	if err != nil {
		return true, err
	}
	return d.Stale != have, nil
}

// StorePushCert stores (or replaces) a push certificate and key; replacing bumps the stale token so push services reload it.
func (s *MongoDBStorage) StorePushCert(ctx context.Context, pemCert, pemKey []byte) error {
	topic, err := cryptoutil.TopicFromPEMCert(pemCert)
	if err != nil {
		return err
	}
	sealedKey, err := s.seal("mdm.pushkey", pemKey)
	if err != nil {
		return err
	}
	_, err = s.db.Collection(cPushCerts).UpdateOne(ctx, bson.D{{Key: "_id", Value: s.pk(topic)}},
		mongo.Pipeline{{{Key: "$set", Value: s.stampSet(bson.D{
			{Key: "topic", Value: lit(topic)}, {Key: "cert_pem", Value: lit(string(pemCert))}, {Key: "key_pem", Value: lit(sealedKey)},
			{Key: "stale_token", Value: bson.D{{Key: "$cond", Value: bson.A{bson.D{{Key: "$eq", Value: bson.A{bson.D{{Key: "$type", Value: "$stale_token"}}, "missing"}}}, 0, bson.D{{Key: "$add", Value: bson.A{"$stale_token", 1}}}}}}},
			{Key: "created_at", Value: bson.D{{Key: "$ifNull", Value: bson.A{"$created_at", "$$NOW"}}}},
			{Key: "updated_at", Value: "$$NOW"},
		})}}},
		options.UpdateOne().SetUpsert(true))
	return err
}

type pushCertDoc struct {
	Topic     string    `bson:"topic"`
	Cert      string    `bson:"cert_pem"`
	UpdatedAt time.Time `bson:"updated_at"`
}

func (d pushCertDoc) info() *storage.PushCertInfo {
	return &storage.PushCertInfo{Topic: d.Topic, CertPEM: []byte(d.Cert), UpdatedAt: d.UpdatedAt}
}

// ActivePushCert returns the push certificate stored last; nil, nil when there is none.
func (s *MongoDBStorage) ActivePushCert(ctx context.Context) (*storage.PushCertInfo, error) {
	var d pushCertDoc
	err := s.db.Collection(cPushCerts).FindOne(ctx, s.scope(bson.D{}),
		options.FindOne().SetSort(bson.D{{Key: "updated_at", Value: -1}, {Key: "_id", Value: -1}}).SetProjection(bson.D{{Key: "topic", Value: 1}, {Key: "cert_pem", Value: 1}, {Key: "updated_at", Value: 1}})).Decode(&d)
	if errors.Is(err, mongo.ErrNoDocuments) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	return d.info(), nil
}

// PushCertInfo returns the certificate of a topic (never the key); nil, nil when there is none.
func (s *MongoDBStorage) PushCertInfo(ctx context.Context, topic string) (*storage.PushCertInfo, error) {
	var d pushCertDoc
	err := s.db.Collection(cPushCerts).FindOne(ctx, bson.D{{Key: "_id", Value: s.pk(topic)}},
		options.FindOne().SetProjection(bson.D{{Key: "topic", Value: 1}, {Key: "cert_pem", Value: 1}, {Key: "updated_at", Value: 1}})).Decode(&d)
	if errors.Is(err, mongo.ErrNoDocuments) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	return d.info(), nil
}

// DeletePushCert removes the certificate and key of a topic; false when there was none.
func (s *MongoDBStorage) DeletePushCert(ctx context.Context, topic string) (bool, error) {
	res, err := s.db.Collection(cPushCerts).DeleteOne(ctx, bson.D{{Key: "_id", Value: s.pk(topic)}})
	if err != nil {
		return false, err
	}
	return res.DeletedCount > 0, nil
}
