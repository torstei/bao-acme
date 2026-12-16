// SPDX-License-Identifier: MPL-2.0

package acmeclient

import (
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"
)

func TestPromptTransport(t *testing.T) {
	const problem = `{"type":"urn:ietf:params:acme:error:rateLimited","detail":"slow down"}`
	for _, c := range []struct {
		name, method string
		status       int
		body         string
		wantStatus   int
		wantProblem  float64
		wantDetail   string
	}{
		{"rate limit", "POST", 429, problem, 400, 429, "slow down"},
		{"server error", "POST", 503, problem, 400, 503, "slow down"},
		{"not a problem document", "POST", 502, "<html>bad gateway", 400, 502, "<html>bad gateway"},
		{"JSON null", "POST", 500, "null", 400, 500, "null"},
		{"other refusal", "POST", 403, problem, 403, 0, ""},
		{"GET", "GET", 503, problem, 503, 0, ""},
	} {
		t.Run(c.name, func(t *testing.T) {
			srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
				w.Header().Set("Retry-After", "3600")
				w.Header().Set("Replay-Nonce", "n")
				w.WriteHeader(c.status)
				_, _ = io.WriteString(w, c.body)
			}))
			defer srv.Close()
			req, _ := http.NewRequest(c.method, srv.URL, nil)
			resp, err := (&promptTransport{next: http.DefaultTransport}).RoundTrip(req)
			if err != nil {
				t.Fatal(err)
			}
			defer resp.Body.Close()
			body, _ := io.ReadAll(resp.Body)

			if resp.StatusCode != c.wantStatus {
				t.Errorf("status = %d, want %d", resp.StatusCode, c.wantStatus)
			}
			if resp.Header.Get("Retry-After") != "3600" || resp.Header.Get("Replay-Nonce") != "n" {
				t.Errorf("headers = %v, want Retry-After and Replay-Nonce kept", resp.Header)
			}
			if c.wantProblem == 0 {
				if string(body) != c.body {
					t.Errorf("body = %s, want it unchanged", body)
				}
				return
			}
			var got map[string]any
			if err := json.Unmarshal(body, &got); err != nil {
				t.Fatal(err)
			}
			if got["status"] != c.wantProblem || got["detail"] != c.wantDetail {
				t.Errorf("problem = %v, want status %v and detail %q", got, c.wantProblem, c.wantDetail)
			}
		})
	}
}

func TestRetryAfterIsCapped(t *testing.T) {
	now := time.Now()
	soon := now.Add(5 * time.Second).UTC().Format(http.TimeFormat)
	for _, c := range []struct{ method, in, want string }{
		{"POST", "3", "3"},
		{"POST", "10", "10"},
		{"POST", "3600", "10"},
		{"POST", now.Add(time.Hour).UTC().Format(http.TimeFormat), "10"},
		{"POST", soon, soon},
		{"POST", "nonsense", "nonsense"},
		{"POST", "", ""},
		{"GET", "21600", "21600"}, // renewal information
	} {
		t.Run(strings.TrimSpace(c.method+" "+c.in), func(t *testing.T) {
			srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
				if c.in != "" {
					w.Header().Set("Retry-After", c.in)
				}
			}))
			defer srv.Close()
			req, _ := http.NewRequest(c.method, srv.URL, nil)
			resp, err := (&promptTransport{next: http.DefaultTransport}).RoundTrip(req)
			if err != nil {
				t.Fatal(err)
			}
			defer resp.Body.Close()
			if got := resp.Header.Get("Retry-After"); got != c.want {
				t.Errorf("Retry-After = %q, want %q", got, c.want)
			}
		})
	}
}
