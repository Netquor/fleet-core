// Package http includes handlers and utilties
package http

import (
	"bytes"
	"errors"
	"io"
	"net/http"
)

// MaxBodyBytes is the largest request body a device endpoint reads into memory: 16 MiB. A device's check-in or command report is a property list (the largest are application and
// certificate inventories), and the Mdm-Signature header is checked against the whole body before the sender is known, so an unbounded read would let anyone who can reach the server
// fill its memory.
const MaxBodyBytes = 16 << 20

// ReadAllAndReplaceBody reads all of r.Body (at most MaxBodyBytes) and replaces it with a new byte buffer.
func ReadAllAndReplaceBody(r *http.Request) ([]byte, error) {
	b, err := io.ReadAll(http.MaxBytesReader(nil, r.Body, MaxBodyBytes))
	if err != nil {
		return b, err
	}
	defer r.Body.Close()
	r.Body = io.NopCloser(bytes.NewBuffer(b))
	return b, nil
}

// ReadErrorStatus is the HTTP status for an error from ReadAllAndReplaceBody: 413 when the body was too large, else 400 (the client stopped or was too slow).
func ReadErrorStatus(err error) int {
	var tooBig *http.MaxBytesError
	if errors.As(err, &tooBig) {
		return http.StatusRequestEntityTooLarge
	}
	return http.StatusBadRequest
}
