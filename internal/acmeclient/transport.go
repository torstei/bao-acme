// SPDX-License-Identifier: MPL-2.0

package acmeclient

import (
	"bytes"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"strconv"
	"time"
)

const (
	// maxRetryAfter is the longest lego is told to wait between two looks at
	// an order or a challenge. It polls an order for 30 seconds, so this
	// leaves room for more than one look.
	maxRetryAfter = 10 * time.Second
	// maxProblemSize bounds how much of an error response is read.
	maxProblemSize = 1 << 20
)

// acmeHTTPClient returns the client for talking to a's CA through lego.
func acmeHTTPClient(a *Account) *http.Client {
	c := a.Network.HTTPClient(a.CABundle)
	c.Transport = &promptTransport{next: c.Transport}
	return c
}

// promptTransport keeps lego from waiting on the CA for long. An issuance
// holds dnsMu, so a wait holds up every other one, and the engine has its own
// schedule for trying again.
//
// lego sends a signed request up to 20 times while the answer is 429 or 5xx,
// waiting as long as Retry-After says, and has no option against it. It goes
// by the HTTP status, so such an answer is passed on as 400 with the real
// status in the problem document, which is the one lego reports.
//
// Retry-After on a successful answer is capped: after finalizing an order,
// lego sleeps that long regardless of the context.
//
// Only POST requests are affected. Renewal information is read with GET, and
// its Retry-After is for the engine.
type promptTransport struct {
	next http.RoundTripper
}

func (t *promptTransport) RoundTrip(req *http.Request) (*http.Response, error) {
	resp, err := t.next.RoundTrip(req)
	if err != nil || req.Method != http.MethodPost {
		return resp, err
	}
	switch {
	case resp.StatusCode == http.StatusTooManyRequests || resp.StatusCode >= http.StatusInternalServerError:
		return withoutRetry(resp)
	case resp.StatusCode < http.StatusBadRequest:
		capRetryAfter(resp.Header, time.Now())
	}
	return resp, nil
}

// withoutRetry turns resp into one lego does not retry, carrying the same
// problem.
func withoutRetry(resp *http.Response) (*http.Response, error) {
	body, err := io.ReadAll(io.LimitReader(resp.Body, maxProblemSize))
	_ = resp.Body.Close()
	if err != nil {
		return nil, fmt.Errorf("reading the CA's %s response: %w", resp.Status, err)
	}
	var problem map[string]any
	if json.Unmarshal(body, &problem) != nil || problem == nil {
		// Not from the CA itself, such as a proxy's error page.
		problem = map[string]any{"type": "about:blank", "detail": string(body)}
	}
	problem["status"] = resp.StatusCode
	if body, err = json.Marshal(problem); err != nil {
		return nil, err
	}

	resp.StatusCode = http.StatusBadRequest
	resp.Status = "400 " + http.StatusText(http.StatusBadRequest)
	resp.Body = io.NopCloser(bytes.NewReader(body))
	resp.ContentLength = int64(len(body))
	resp.Header.Set("Content-Length", strconv.Itoa(len(body)))
	return resp, nil
}

// capRetryAfter limits a Retry-After header, in seconds or as a date, to
// maxRetryAfter.
func capRetryAfter(h http.Header, now time.Time) {
	const limit = int64(maxRetryAfter / time.Second)
	v := h.Get("Retry-After")
	seconds, err := strconv.ParseInt(v, 10, 64)
	if err != nil {
		at, err := http.ParseTime(v)
		if err != nil || at.Sub(now) <= maxRetryAfter {
			return
		}
		seconds = limit + 1
	}
	if seconds > limit {
		h.Set("Retry-After", strconv.FormatInt(limit, 10))
	}
}
