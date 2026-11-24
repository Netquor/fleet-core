package apns

import (
	"bytes"
	"context"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/netquor/fleetcore/mdm"
	"golang.org/x/net/http2"
)

func TestPush(t *testing.T) {
	// our "raw" push info
	devicePushInfoStrings := [][]string{
		{
			"c2732227a1d8021cfaf781d71fb2f908c61f5861079a00954a5453f1d0281433",
			"47250C9C-1B37-4381-98A9-0B8315A441C7",
			"com.example.apns-topic",
		},
	}

	// test a single push
	t.Run("single-push", func(t *testing.T) {
		testPushDevices(t, devicePushInfoStrings)
	})

	devicePushInfoStrings = append(devicePushInfoStrings, []string{
		"7f1839ca30d5c6d36d6ae426258c4306c14eca90afd709a07375a85ad5a11c69",
		"1C0B33FD-9336-4A7A-A080-7BEA9BD032EC",
		"com.example.apns-topic",
	})

	// test a multiple push
	t.Run("multiple-push", func(t *testing.T) {
		testPushDevices(t, devicePushInfoStrings)
	})

	// test nil push info does not panic
	t.Run("nil-concurrent-push-info", func(t *testing.T) {
		prov := &Provider{
			baseURL: "https://example.com",
			client:  &errorDoer{},
			workers: 2,
		}

		resp, err := prov.Push(context.Background(), []*mdm.Push{nil, nil})
		if err != nil {
			t.Fatal(err)
		}
		if resp == nil {
			t.Fatal("expected non-nil response")
		}
		if len(resp) != 0 {
			t.Fatalf("expected empty response, got %d", len(resp))
		}
	})
}

func testPushDevices(t *testing.T, input [][]string) {
	// assemble it into a list and map
	devices := make(map[string]*mdm.Push)
	var pushInfos []*mdm.Push
	for _, devicePushInfos := range input {
		pushInfo := &mdm.Push{
			PushMagic: devicePushInfos[1],
			Topic:     devicePushInfos[2],
		}
		pushInfo.SetTokenString(devicePushInfos[0])
		devices[devicePushInfos[0]] = pushInfo
		pushInfos = append(pushInfos, pushInfo)
	}

	apnsID := "922D9F1F-B82E-B337-EDC9-DB4FC8527676"

	handler := http.NewServeMux()

	handler.HandleFunc("/3/device/", func(w http.ResponseWriter, r *http.Request) {
		url := r.URL.String()
		var device string
		var pushMagic string
		if len(url) > 11 && url[:10] == "/3/device/" {
			device = url[10:]
			if _, ok := devices[device]; !ok {
				t.Errorf("device id not present: %s", device)
			} else {
				pushMagic = devices[device].PushMagic
			}
		} else {
			t.Fatal("invalid URL form")
		}

		payload := []byte(`{"mdm":"` + pushMagic + `"}`)

		body, err := io.ReadAll(r.Body)
		if err != nil {
			t.Fatal(err)
		}
		if have, want := body, payload; !bytes.Equal(have, want) {
			t.Errorf("body: have %q, want %q", string(have), string(want))
		}

		w.Header().Set("apns-id", apnsID)
	})

	server := httptest.NewServer(handler)
	defer server.Close()

	prov := &Provider{
		baseURL: server.URL,
		client:  http.DefaultClient,
		workers: 2,
	}

	resp, err := prov.Push(context.Background(), pushInfos)
	if err != nil {
		t.Fatal(err)
	}

	for k, v := range resp {
		if _, ok := devices[k]; !ok || v == nil {
			t.Errorf("device not found (or is nil): %s", k)
		} else {
			if have, want := v.Id, apnsID; have != want {
				t.Errorf("url: have %q, want %q", have, want)
			}
		}
	}

}

type errorDoer struct{}

func (d *errorDoer) Do(*http.Request) (*http.Response, error) {
	return nil, errors.New("fake http error")
}

// goAwayDoer is a mock Doer that returns an http2.GoAwayError.
type goAwayDoer struct{}

func (d *goAwayDoer) Do(*http.Request) (*http.Response, error) {
	return nil, http2.GoAwayError{
		LastStreamID: 0,
		ErrCode:      http2.ErrCodeNo,
		DebugData:    "server shutting down",
	}
}

func TestPanicOnGoAwayError(t *testing.T) {
	prov := &Provider{
		baseURL: "https://example.com",
		client:  &goAwayDoer{},
	}

	pushInfo := &mdm.Push{
		PushMagic: "47250C9C-1B37-4381-98A9-0B8315A441C7",
		Topic:     "com.example.apns-topic",
	}
	pushInfo.SetTokenString("c2732227a1d8021cfaf781d71fb2f908c61f5861079a00954a5453f1d0281433")

	defer func() {
		if r := recover(); r != nil {
			t.Fatal("code panicked on GoAwayError, but should not")
		}
	}()

	prov.Push(context.Background(), []*mdm.Push{pushInfo})
}

// A push that APNs answers with a server error or a request to slow down is tried again; one it refuses for the device or the certificate is not.
func TestPushRetriesOnlyWhatMayPass(t *testing.T) {
	for _, c := range []struct {
		name   string
		status []int // the answers in order; the last repeats
		calls  int
		ok     bool
	}{
		{"service unavailable then fine", []int{503, 200}, 2, true},
		{"too many requests twice then fine", []int{429, 429, 200}, 3, true},
		{"server error forever gives up after the retries", []int{500}, 1 + retries, false},
		{"unregistered device is final", []int{410}, 1, false},
		{"bad certificate is final", []int{403}, 1, false},
	} {
		t.Run(c.name, func(t *testing.T) {
			calls := 0
			srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				st := c.status[min(calls, len(c.status)-1)]
				calls++
				if st != 200 {
					w.WriteHeader(st)
					_, _ = w.Write([]byte(`{"reason":"Test"}`))
					return
				}
				w.Header().Set("apns-id", "X")
			}))
			defer srv.Close()
			p := &Provider{client: srv.Client(), baseURL: srv.URL}
			pi := &mdm.Push{PushMagic: "m", Topic: "t"}
			_ = pi.SetTokenString("c2732227a1d8021cfaf781d71fb2f908c61f5861079a00954a5453f1d0281433")
			resp := p.do(context.Background(), pi)
			if calls != c.calls || (resp.Err == nil) != c.ok {
				t.Errorf("%d calls (want %d), error %v (want ok=%v)", calls, c.calls, resp.Err, c.ok)
			}
		})
	}
}
