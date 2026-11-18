package mongodb

import (
	"context"
	"time"

	"github.com/netquor/fleetcore/fleetcore/listing"
	"go.mongodb.org/mongo-driver/v2/bson"
)

// SummarizeQueue counts pending commands across all enrollments, or one enrollment's when id is given. A command is stale when it was queued more than olderThan ago.
func (s *MongoDBStorage) SummarizeQueue(ctx context.Context, id string, olderThan time.Duration, idLimit int) (*listing.QueueSummary, error) {
	if idLimit <= 0 || idLimit > 10000 {
		idLimit = 1000
	}
	base := bson.D{{Key: "status", Value: nil}}
	if id != "" {
		base = append(base, bson.E{Key: "id", Value: id})
	}
	stale := append(append(bson.D{}, base...), bson.E{Key: "created_at", Value: bson.D{{Key: "$lt", Value: now().Add(-olderThan)}}})
	out := &listing.QueueSummary{StaleIDs: []string{}}
	var err error
	if out.Pending, err = s.db.Collection(cQueue).CountDocuments(ctx, s.scope(base)); err != nil {
		return nil, err
	}
	if out.StalePending, err = s.db.Collection(cQueue).CountDocuments(ctx, s.scope(stale)); err != nil {
		return nil, err
	}
	if out.StalePending > 0 {
		cur, err := s.db.Collection(cQueue).Aggregate(ctx, bson.A{
			bson.D{{Key: "$match", Value: s.scope(stale)}},
			bson.D{{Key: "$group", Value: bson.D{{Key: "_id", Value: "$id"}}}},
			bson.D{{Key: "$sort", Value: bson.D{{Key: "_id", Value: 1}}}},
			bson.D{{Key: "$limit", Value: int64(idLimit)}},
		})
		if err != nil {
			return nil, err
		}
		var rows []struct {
			ID string `bson:"_id"`
		}
		if err := cur.All(ctx, &rows); err != nil {
			return nil, err
		}
		for _, r := range rows {
			out.StaleIDs = append(out.StaleIDs, r.ID)
		}
	}
	return out, nil
}

// DeleteDevice removes a device and everything the MDM store holds for it: its enrollments (the device channel and every user channel), their queue entries and results, the commands
// nothing else still refers to, the certificate associations, and the device and user records. It returns the IDs of the enrollments it removed (none when nothing was there); running it again is harmless.
// The enrollments go last, so a run that stops half way can be repeated and still finds what is left.
func (s *MongoDBStorage) DeleteDevice(ctx context.Context, id string) ([]string, error) {
	var ids []string
	if err := s.db.Collection(cEnrollments).Distinct(ctx, "id", s.scope(bson.D{{Key: "device_id", Value: id}})).Decode(&ids); err != nil {
		return nil, err
	}
	have := map[string]bool{}
	for _, e := range ids {
		have[e] = true
	}
	if !have[id] {
		ids = append(ids, id)
	}
	found := len(have) > 0
	in := bson.D{{Key: "$in", Value: ids}}

	var uuids []string
	if err := s.db.Collection(cQueue).Distinct(ctx, "command_uuid", s.scope(bson.D{{Key: "id", Value: in}})).Decode(&uuids); err != nil {
		return nil, err
	}
	if len(uuids) > 0 {
		found = true
	}
	if _, err := s.db.Collection(cQueue).DeleteMany(ctx, s.scope(bson.D{{Key: "id", Value: in}})); err != nil {
		return nil, err
	}
	// a command other enrollments still have queued stays
	for start := 0; start < len(uuids); start += 500 {
		chunk := uuids[start:min(start+500, len(uuids))]
		var still []string
		if err := s.db.Collection(cQueue).Distinct(ctx, "command_uuid", s.scope(bson.D{{Key: "command_uuid", Value: bson.D{{Key: "$in", Value: chunk}}}})).Decode(&still); err != nil {
			return nil, err
		}
		keep := map[string]bool{}
		for _, u := range still {
			keep[u] = true
		}
		var del bson.A
		for _, u := range chunk {
			if !keep[u] {
				del = append(del, s.pk(u))
			}
		}
		if len(del) > 0 {
			if _, err := s.db.Collection(cCommands).DeleteMany(ctx, bson.D{{Key: "_id", Value: bson.D{{Key: "$in", Value: del}}}}); err != nil {
				return nil, err
			}
		}
	}
	if _, err := s.db.Collection(cCertAuth).DeleteMany(ctx, s.scope(bson.D{{Key: "id", Value: in}})); err != nil {
		return nil, err
	}
	if res, err := s.db.Collection(cUsers).DeleteMany(ctx, s.scope(bson.D{{Key: "$or", Value: bson.A{bson.D{{Key: "device_id", Value: id}}, bson.D{{Key: "id", Value: in}}}}})); err != nil {
		return nil, err
	} else if res.DeletedCount > 0 {
		found = true
	}
	if res, err := s.db.Collection(cDevices).DeleteOne(ctx, bson.D{{Key: "_id", Value: s.pk(id)}}); err != nil {
		return nil, err
	} else if res.DeletedCount > 0 {
		found = true
	}
	if _, err := s.db.Collection(cEnrollments).DeleteMany(ctx, s.scope(bson.D{{Key: "$or", Value: bson.A{bson.D{{Key: "device_id", Value: id}}, bson.D{{Key: "id", Value: in}}}}})); err != nil {
		return nil, err
	}
	if !found {
		return nil, nil
	}
	return ids, nil
}
