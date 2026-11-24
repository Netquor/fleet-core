package server

import (
	"context"
	"time"

	"github.com/micromdm/nanolib/log"
	"github.com/netquor/fleetcore/fleetcore/listing"
	"github.com/netquor/fleetcore/push"
	"github.com/netquor/fleetcore/push/apns"
)

// recordingPusher remembers, for each enrollment, whether APNs refused the last push because the device token is not usable (410 Unregistered, BadDeviceToken), and forgets it when a push is
// accepted. It never changes the answer of the push, and never clears a token itself: BadDeviceToken is also what APNs says for a token from the other APNs environment, so an administrator
// decides (DELETE /v1/enrollments/{id}/push-token).
type recordingPusher struct {
	push.Pusher
	rec    listing.PushRecorder
	logger log.Logger
}

func (p recordingPusher) Push(ctx context.Context, ids []string) (map[string]*push.Response, error) {
	res, err := p.Pusher.Push(ctx, ids)
	failed := map[string]listing.PushFailure{}
	var accepted []string
	now := time.Now().UTC()
	for id, r := range res {
		switch {
		case r == nil:
		case r.Err == nil:
			accepted = append(accepted, id)
		default:
			if status, reason, stale := apns.StaleToken(r.Err); stale {
				failed[id] = listing.PushFailure{Status: status, Reason: reason, At: now}
			}
		}
	}
	if len(failed) > 0 || len(accepted) > 0 {
		// The push is done whether or not the caller is still waiting; a short deadline keeps a slow database from holding up the next push.
		rctx, cancel := context.WithTimeout(context.WithoutCancel(ctx), 5*time.Second)
		defer cancel()
		if rerr := p.rec.RecordPushOutcomes(rctx, failed, accepted); rerr != nil {
			p.logger.Info("msg", "recording push outcomes", "err", rerr)
		}
	}
	return res, err
}
