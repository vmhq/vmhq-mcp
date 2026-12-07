// Package httpguards enforces request and response body size caps.
package httpguards

import (
	"errors"
	"io"
	"net/http"
	"strconv"
)

// MaxRequestBodyBytes is the maximum accepted request body size (1 MiB) for JSON/form endpoints.
const MaxRequestBodyBytes = 1_048_576

// ErrRequestBodyTooLarge is returned by ReadBodyCapped when a streamed body exceeds the cap.
var ErrRequestBodyTooLarge = errors.New("Request body exceeded the maximum accepted size.")

// RequestBodyTooLarge performs a fast pre-parse check based on Content-Length.
// Chunked bodies without a Content-Length header slip past this gate; ReadBodyCapped
// enforces the same limit while consuming the body.
func RequestBodyTooLarge(req *http.Request, maxBytes int64) bool {
	if maxBytes <= 0 {
		maxBytes = MaxRequestBodyBytes
	}
	if req.ContentLength > maxBytes {
		return true
	}
	if cl := req.Header.Get("Content-Length"); cl != "" {
		if n, err := strconv.ParseInt(cl, 10, 64); err == nil && n > maxBytes {
			return true
		}
	}
	return false
}

// ReadStreamCapped reads r up to maxBytes, stopping immediately if maxBytes+1
// bytes arrive and returning onOverflow(). Returns nil, nil when r is nil.
func ReadStreamCapped(r io.Reader, maxBytes int64, onOverflow func() error) ([]byte, error) {
	if r == nil {
		return nil, nil
	}
	limited := io.LimitReader(r, maxBytes+1)
	data, err := io.ReadAll(limited)
	if err != nil {
		return nil, err
	}
	if int64(len(data)) > maxBytes {
		if onOverflow != nil {
			return nil, onOverflow()
		}
		return nil, ErrRequestBodyTooLarge
	}
	return data, nil
}

// ReadBodyTextCapped reads a request body as UTF-8 text while enforcing a hard byte cap.
func ReadBodyTextCapped(req *http.Request, maxBytes int64) (string, error) {
	if maxBytes <= 0 {
		maxBytes = MaxRequestBodyBytes
	}
	if req.Body == nil {
		return "", nil
	}
	data, err := ReadStreamCapped(req.Body, maxBytes, func() error { return ErrRequestBodyTooLarge })
	if err != nil {
		return "", err
	}
	return string(data), nil
}
