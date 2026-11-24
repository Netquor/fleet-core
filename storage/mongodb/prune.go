package mongodb

import (
	"context"
	"time"

	"go.mongodb.org/mongo-driver/v2/bson"
	"go.mongodb.org/mongo-driver/v2/mongo/options"
)

// PruneCommands deletes the queue entries whose device answered before the cutoff with a final status (Acknowledged, Error, CommandFormatError), with their results, and then the commands
// nothing refers to any more. Entries still waiting for an answer, and NotNow ones, are never touched, whatever their age. It works in batches, so it can be stopped by ending ctx and
// run again; it reports how many queue entries and commands it removed.
//
// Without it, every command ever queued and every result a device ever sent stays in the database: the blueprint reconciler queues commands continuously, and results (inventories) are large.
func (s *MongoDBStorage) PruneCommands(ctx context.Context, before time.Time) (queue, commands int, err error) {
	const batch = 500
	done := bson.A{"Acknowledged", "Error", "CommandFormatError"}
	for ctx.Err() == nil {
		cur, err := s.db.Collection(cQueue).Find(ctx, s.scope(bson.D{{Key: "status", Value: bson.D{{Key: "$in", Value: done}}}, {Key: "result_at", Value: bson.D{{Key: "$lt", Value: before}}}}),
			options.Find().SetLimit(batch).SetProjection(bson.D{{Key: "command_uuid", Value: 1}}))
		if err != nil {
			return queue, commands, err
		}
		var rows []struct {
			ID   any    `bson:"_id"`
			UUID string `bson:"command_uuid"`
		}
		if err := cur.All(ctx, &rows); err != nil {
			return queue, commands, err
		}
		if len(rows) == 0 {
			return queue, commands, nil
		}
		ids, seen := make(bson.A, 0, len(rows)), map[string]bool{}
		var uuids []string
		for _, r := range rows {
			ids = append(ids, r.ID)
			if !seen[r.UUID] {
				seen[r.UUID] = true
				uuids = append(uuids, r.UUID)
			}
		}
		// tenant-ok: the ids come from the scoped read above
		res, err := s.db.Collection(cQueue).DeleteMany(ctx, bson.D{{Key: "_id", Value: bson.D{{Key: "$in", Value: ids}}}})
		if err != nil {
			return queue, commands, err
		}
		queue += int(res.DeletedCount)
		var still []string
		if err := s.db.Collection(cQueue).Distinct(ctx, "command_uuid", s.scope(bson.D{{Key: "command_uuid", Value: bson.D{{Key: "$in", Value: uuids}}}})).Decode(&still); err != nil {
			return queue, commands, err
		}
		keep := map[string]bool{}
		for _, u := range still {
			keep[u] = true
		}
		var del bson.A
		for _, u := range uuids {
			if !keep[u] {
				del = append(del, s.pk(u))
			}
		}
		if len(del) > 0 {
			dres, err := s.db.Collection(cCommands).DeleteMany(ctx, bson.D{{Key: "_id", Value: bson.D{{Key: "$in", Value: del}}}})
			if err != nil {
				return queue, commands, err
			}
			commands += int(dres.DeletedCount)
		}
	}
	return queue, commands, ctx.Err()
}
