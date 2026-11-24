package apns

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/netquor/fleetcore/mdm"
	"github.com/netquor/fleetcore/push"
	"golang.org/x/net/http2"
)

// Doer is ostensibly an *http.Client
type Doer interface {
	Do(req *http.Request) (*http.Response, error)
}

const (
	Development     = "https://api.development.push.apple.com"
	Development2197 = "https://api.development.push.apple.com:2197"
	Production      = "https://api.push.apple.com"
	Production2197  = "https://api.push.apple.com:2197"
)

// Provider sends pushes to Apple's APNs servers.
type Provider struct {
	client     Doer
	expiration time.Duration
	workers    int
	baseURL    string
}

// JSONPushError is a JSON error returned from the APNs service.
type JSONPushError struct {
	Reason    string `json:"reason"`
	Timestamp int64  `json:"timestamp"`
}

func (e *JSONPushError) Error() string {
	s := "APNs push error"
	if e == nil {
		return s + ": nil"
	}
	if e.Reason != "" {
		s += ": " + e.Reason
	}
	if e.Timestamp > 0 {
		s += ": timestamp " + strconv.FormatInt(e.Timestamp, 10)
	}
	return s
}

func newError(body io.Reader, statusCode int) error {
	var err error = new(JSONPushError)
	if decodeErr := json.NewDecoder(body).Decode(err); decodeErr != nil {
		err = fmt.Errorf("decoding JSON push error: %w", decodeErr)
	}
	return &StatusError{Status: statusCode, Err: err}
}

// StatusError is an answer of APNs that is not 200: its HTTP status, and the JSON error it carried (a *JSONPushError when the body could be read).
type StatusError struct {
	Status int
	Err    error
}

func (e *StatusError) Error() string { return fmt.Sprintf("push HTTP status: %d: %v", e.Status, e.Err) }
func (e *StatusError) Unwrap() error { return e.Err }

// StaleToken reports whether APNs refused a push because the device token is no longer usable: the device is gone or unregistered (410, Unregistered), or the token is not valid
// (BadDeviceToken). reason is what APNs said. BadDeviceToken is also what APNs answers when the token belongs to the other APNs environment (a development token sent to production, or the
// reverse) or is malformed, so it does not prove that the device is gone: the caller decides whether to forget the token.
func StaleToken(err error) (status int, reason string, ok bool) {
	var se *StatusError
	if !errors.As(err, &se) {
		return 0, "", false
	}
	var je *JSONPushError
	if errors.As(se.Err, &je) {
		reason = je.Reason
	}
	return se.Status, reason, se.Status == http.StatusGone || reason == "Unregistered" || reason == "BadDeviceToken"
}

// retries is how many more times a push is tried after a failure that may pass: APNs closed the connection with a GOAWAY, asked to slow down (429), or answered with a server error (500,
// 503). A device token APNs refuses (BadDeviceToken, Unregistered 410) or a certificate it refuses (403) is not retried: the answer would be the same. Neither is a push that could not connect
// at all: APNs is unreachable, and waiting here would hold up whatever sends the next push (the reconciler pushes one device at a time).
const retries = 2

// retryWait is the wait before retry number n (1 is the first retry): 200 ms, then 800 ms.
func retryWait(n int) time.Duration { return time.Duration(200*n*n) * time.Millisecond }

// transient reports whether a response may be different a moment later.
func transient(r *push.Response, status int) bool {
	if r.Err == nil {
		return false
	}
	return status == statusGoAway || status == http.StatusTooManyRequests || status == http.StatusInternalServerError || status == http.StatusServiceUnavailable
}

// statusGoAway stands for "APNs closed the connection" where there is no HTTP status.
const statusGoAway = -2

// do performs the HTTP push request, trying again (briefly, in step with ctx) when the failure may pass.
func (p *Provider) do(ctx context.Context, pushInfo *mdm.Push) *push.Response {
	for attempt := 0; ; attempt++ {
		resp, status := p.doOnce(ctx, pushInfo)
		if attempt >= retries || !transient(resp, status) {
			return resp
		}
		select {
		case <-ctx.Done():
			return resp
		case <-time.After(retryWait(attempt + 1)):
		}
	}
}

// doOnce makes one request and returns the response and APNs's HTTP status (0 when there was none: the connection failed; statusGoAway when APNs closed it).
func (p *Provider) doOnce(ctx context.Context, pushInfo *mdm.Push) (*push.Response, int) {
	jsonPayload := []byte(`{"mdm":"` + pushInfo.PushMagic + `"}`)

	url := p.baseURL + "/3/device/" + pushInfo.Token.String()
	req, err := http.NewRequestWithContext(ctx, "POST", url, bytes.NewReader(jsonPayload))

	if err != nil {
		return &push.Response{Err: err}, -1
	}

	req.Header.Set("Content-Type", "application/json")
	if p.expiration > 0 {
		exp := time.Now().Add(p.expiration)
		req.Header.Set("apns-expiration", strconv.FormatInt(exp.Unix(), 10))
	}
	r, err := p.client.Do(req)
	var goAwayErr http2.GoAwayError
	if errors.As(err, &goAwayErr) {
		body := strings.NewReader(goAwayErr.DebugData)
		return &push.Response{Err: newError(body, int(goAwayErr.ErrCode))}, statusGoAway // resp.StatusCode is not available so we use the err code from the GoAwayError
	} else if err != nil {
		return &push.Response{Err: err}, 0
	}

	defer r.Body.Close()
	response := &push.Response{Id: r.Header.Get("apns-id")}
	if r.StatusCode != http.StatusOK {
		response.Err = newError(io.LimitReader(r.Body, 1<<16), r.StatusCode)
	}
	return response, r.StatusCode
}

// pushSerial performs APNs pushes serially.
func (p *Provider) pushSerial(ctx context.Context, pushInfos []*mdm.Push) (map[string]*push.Response, error) {
	ret := make(map[string]*push.Response)
	for _, pushInfo := range pushInfos {
		if pushInfo == nil {
			continue
		}
		ret[pushInfo.Token.String()] = p.do(ctx, pushInfo)
	}
	return ret, nil
}

// pushConcurrent performs APNs pushes concurrently.
// It spawns worker goroutines and feeds them from the list of pushInfos.
func (p *Provider) pushConcurrent(ctx context.Context, pushInfos []*mdm.Push) (map[string]*push.Response, error) {
	// don't start more workers than we have pushes to send
	workers := p.workers
	if len(pushInfos) < workers {
		workers = len(pushInfos)
	}

	// response associates push.Response with token
	type response struct {
		token    string
		response *push.Response
	}

	jobs := make(chan *mdm.Push)
	results := make(chan response)
	var wg sync.WaitGroup

	// start our workers
	wg.Add(workers)
	for i := 0; i < workers; i++ {
		go func() {
			defer wg.Done()
			for pushInfo := range jobs {
				results <- response{
					token:    pushInfo.Token.String(),
					response: p.do(ctx, pushInfo),
				}
			}
		}()
	}

	// start the "feeder" (queue source)
	go func() {
		for _, pushInfo := range pushInfos {
			if pushInfo == nil {
				continue
			}

			jobs <- pushInfo
		}
		close(jobs)
	}()

	// watch for our workers finishing (they should after feeding is done)
	// stop the collector when the workers have finished.
	go func() {
		wg.Wait()
		close(results)
	}()

	// collect our results
	ret := make(map[string]*push.Response)
	for r := range results {
		ret[r.token] = r.response
	}

	return ret, nil
}

// Push sends APNs pushes to MDM enrollments.
func (p *Provider) Push(ctx context.Context, pushInfos []*mdm.Push) (map[string]*push.Response, error) {
	if len(pushInfos) < 1 {
		return nil, errors.New("no push data provided")
	} else if len(pushInfos) == 1 {
		return p.pushSerial(ctx, pushInfos)
	} else {
		return p.pushConcurrent(ctx, pushInfos)
	}
}
