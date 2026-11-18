package outbox

import (
	"net/http"
	"time"
)

type httpDoer struct{}

var client = &http.Client{Timeout: 15 * time.Second}

func (httpDoer) Do(r *http.Request) (*http.Response, error) { return client.Do(r) }
