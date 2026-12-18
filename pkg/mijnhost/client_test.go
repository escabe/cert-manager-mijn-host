package mijnhost

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
	"time"
)

func intPtr(v int) *int { return &v }

func TestNewClientValidation(t *testing.T) {
	tests := []struct {
		name    string
		cred    string
		opts    []Option
		wantErr bool
	}{
		{name: "empty credential", cred: "", wantErr: true},
		{name: "whitespace credential", cred: "   \n\t ", wantErr: true},
		{name: "valid legacy key", cred: "legacy-key"},
		{name: "valid PAT", cred: "mh_pat_secret"},
		{name: "empty base URL", cred: "mh_pat_secret", opts: []Option{WithBaseURL("")}, wantErr: true},
		{name: "non-http base URL", cred: "mh_pat_secret", opts: []Option{WithBaseURL("ftp://mijn.host/api")}, wantErr: true},
		{name: "missing host base URL", cred: "mh_pat_secret", opts: []Option{WithBaseURL("https://")}, wantErr: true},
		{name: "nil http client", cred: "mh_pat_secret", opts: []Option{WithHTTPClient(nil)}, wantErr: true},
		{name: "empty user agent", cred: "mh_pat_secret", opts: []Option{WithUserAgent("  ")}, wantErr: true},
		{name: "negative max retries", cred: "mh_pat_secret", opts: []Option{WithMaxRetries(-1)}, wantErr: true},
		{name: "negative max retry delay", cred: "mh_pat_secret", opts: []Option{WithMaxRetryDelay(-time.Second)}, wantErr: true},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			_, err := NewClient(tc.cred, tc.opts...)
			if (err != nil) != tc.wantErr {
				t.Fatalf("NewClient() error = %v, wantErr %v", err, tc.wantErr)
			}
		})
	}
}

func TestAuthHeaderSelection(t *testing.T) {
	tests := []struct {
		name         string
		credential   string
		wantAuth     string
		wantAPIKey   string
		wantExactOne bool
	}{
		{
			name:         "personal access token uses Bearer only",
			credential:   "  mh_pat_abc123\n",
			wantAuth:     "Bearer mh_pat_abc123",
			wantAPIKey:   "",
			wantExactOne: true,
		},
		{
			name:         "legacy key uses API-key only",
			credential:   "legacy_secret_key\n",
			wantAuth:     "",
			wantAPIKey:   "legacy_secret_key",
			wantExactOne: true,
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			var gotAuth, gotAPIKey string
			srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				gotAuth = r.Header.Get("Authorization")
				gotAPIKey = r.Header.Get("API-key")
				w.Header().Set("Content-Type", "application/json")
				_, _ = io.WriteString(w, `{"status":200,"status_description":"DNS record successfully added"}`)
			}))
			defer srv.Close()

			c, err := NewClient(tc.credential, WithBaseURL(srv.URL))
			if err != nil {
				t.Fatalf("NewClient() unexpected error: %v", err)
			}

			err = c.AddDNSRecord(context.Background(), "example.com.", Record{
				Type:  "TXT",
				Name:  "_acme-challenge.example.com.",
				Value: "token123",
			})
			if err != nil {
				t.Fatalf("AddDNSRecord() unexpected error: %v", err)
			}

			if gotAuth != tc.wantAuth {
				t.Errorf("Authorization header = %q, want %q", gotAuth, tc.wantAuth)
			}
			if gotAPIKey != tc.wantAPIKey {
				t.Errorf("API-key header = %q, want %q", gotAPIKey, tc.wantAPIKey)
			}
		})
	}
}

func TestAddDNSRecord(t *testing.T) {
	var gotMethod, gotPath, gotAccept, gotContentType, gotUA string
	var gotBody map[string]any

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		gotMethod = r.Method
		gotPath = r.URL.RawPath
		if gotPath == "" {
			gotPath = r.URL.Path
		}
		gotAccept = r.Header.Get("Accept")
		gotContentType = r.Header.Get("Content-Type")
		gotUA = r.Header.Get("User-Agent")

		if err := json.NewDecoder(r.Body).Decode(&gotBody); err != nil {
			t.Errorf("decode request body: %v", err)
		}

		w.Header().Set("Content-Type", "application/json")
		_, _ = io.WriteString(w, `{"status":200,"status_description":"DNS record successfully added"}`)
	}))
	defer srv.Close()

	c, err := NewClient("mh_pat_test", WithBaseURL(srv.URL+"/api/v2/"), WithUserAgent("test-agent/1.0"))
	if err != nil {
		t.Fatalf("NewClient: %v", err)
	}

	err = c.AddDNSRecord(context.Background(), "Example.COM.", Record{
		Type:  "txt",
		Name:  "_acme-challenge.example.com",
		Value: "plain-unquoted-token",
		TTL:   intPtr(60),
	})
	if err != nil {
		t.Fatalf("AddDNSRecord: %v", err)
	}

	if gotMethod != http.MethodPost {
		t.Errorf("method = %q, want POST", gotMethod)
	}
	if gotPath != "/api/v2/domains/example.com/dns" {
		t.Errorf("path = %q, want /api/v2/domains/example.com/dns", gotPath)
	}
	if gotAccept != "application/json" || gotContentType != "application/json" {
		t.Errorf("headers Accept=%q Content-Type=%q", gotAccept, gotContentType)
	}
	if gotUA != "test-agent/1.0" {
		t.Errorf("User-Agent = %q, want test-agent/1.0", gotUA)
	}

	rec, ok := gotBody["record"].(map[string]any)
	if !ok {
		t.Fatalf("missing record object in body: %#v", gotBody)
	}
	if rec["type"] != "TXT" {
		t.Errorf("record.type = %v, want TXT", rec["type"])
	}
	if rec["name"] != "_acme-challenge.example.com." {
		t.Errorf("record.name = %v, want _acme-challenge.example.com.", rec["name"])
	}
	if rec["value"] != "plain-unquoted-token" {
		t.Errorf("record.value = %v, want plain-unquoted-token", rec["value"])
	}
	if rec["ttl"] != float64(60) {
		t.Errorf("record.ttl = %v, want 60", rec["ttl"])
	}
}

func TestAddDNSRecordOmitsTTLAndHandlesDuplicate(t *testing.T) {
	var gotBody map[string]any
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_ = json.NewDecoder(r.Body).Decode(&gotBody)
		w.Header().Set("Content-Type", "application/json")
		_, _ = io.WriteString(w, `{"status":200,"status_description":"DNS record already exists"}`)
	}))
	defer srv.Close()

	c, err := NewClient("mh_pat_test", WithBaseURL(srv.URL))
	if err != nil {
		t.Fatalf("NewClient: %v", err)
	}

	err = c.AddDNSRecord(context.Background(), "example.com", Record{
		Type:  "TXT",
		Name:  "_acme-challenge.example.com.",
		Value: "dup-token",
	})
	if err != nil {
		t.Fatalf("AddDNSRecord duplicate should succeed: %v", err)
	}

	rec := gotBody["record"].(map[string]any)
	if _, hasTTL := rec["ttl"]; hasTTL {
		t.Errorf("expected ttl to be omitted when nil, got %v", rec["ttl"])
	}
}

func TestAddDNSRecordValidation(t *testing.T) {
	c, err := NewClient("mh_pat_test", WithBaseURL("https://mijn.host/api/v2"))
	if err != nil {
		t.Fatalf("NewClient: %v", err)
	}

	tests := []struct {
		name   string
		zone   string
		record Record
	}{
		{name: "empty zone", zone: ".", record: Record{Type: "TXT", Name: "a.example.com.", Value: "v"}},
		{name: "empty type", zone: "example.com", record: Record{Name: "a.example.com.", Value: "v"}},
		{name: "empty name", zone: "example.com", record: Record{Type: "TXT", Value: "v"}},
		{name: "empty value", zone: "example.com", record: Record{Type: "TXT", Name: "a.example.com."}},
		{name: "zero TTL", zone: "example.com", record: Record{Type: "TXT", Name: "a.example.com.", Value: "v", TTL: intPtr(0)}},
		{name: "negative TTL", zone: "example.com", record: Record{Type: "TXT", Name: "a.example.com.", Value: "v", TTL: intPtr(-10)}},
		{name: "overflow TTL", zone: "example.com", record: Record{Type: "TXT", Name: "a.example.com.", Value: "v", TTL: intPtr(MaxTTL + 1)}},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			if err := c.AddDNSRecord(context.Background(), tc.zone, tc.record); err == nil {
				t.Fatalf("expected validation error, got nil")
			}
		})
	}
}

func TestDeleteDNSRecord(t *testing.T) {
	t.Run("success omits ttl", func(t *testing.T) {
		var gotMethod string
		var gotBody map[string]any
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			gotMethod = r.Method
			_ = json.NewDecoder(r.Body).Decode(&gotBody)
			w.Header().Set("Content-Type", "application/json")
			_, _ = io.WriteString(w, `{"status":200,"status_description":"DNS record successfully deleted"}`)
		}))
		defer srv.Close()

		c, err := NewClient("mh_pat_test", WithBaseURL(srv.URL))
		if err != nil {
			t.Fatalf("NewClient: %v", err)
		}

		err = c.DeleteDNSRecord(context.Background(), "example.com.", Record{
			Type:  "TXT",
			Name:  "_acme-challenge.example.com",
			Value: "val",
			TTL:   intPtr(60),
		})
		if err != nil {
			t.Fatalf("DeleteDNSRecord: %v", err)
		}

		if gotMethod != http.MethodDelete {
			t.Errorf("method = %q, want DELETE", gotMethod)
		}
		rec := gotBody["record"].(map[string]any)
		if _, hasTTL := rec["ttl"]; hasTTL {
			t.Errorf("expected ttl to be omitted on DELETE, got %v", rec["ttl"])
		}
		if rec["name"] != "_acme-challenge.example.com." {
			t.Errorf("record.name = %v, want _acme-challenge.example.com.", rec["name"])
		}
	})

	t.Run("404 record not found is idempotent", func(t *testing.T) {
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			w.Header().Set("Content-Type", "application/json")
			w.WriteHeader(http.StatusNotFound)
			_, _ = io.WriteString(w, `{"status":404,"status_description":"Record not found"}`)
		}))
		defer srv.Close()

		c, _ := NewClient("mh_pat_test", WithBaseURL(srv.URL))
		if err := c.DeleteDNSRecord(context.Background(), "example.com", Record{
			Type: "TXT", Name: "_acme-challenge.example.com.", Value: "missing",
		}); err != nil {
			t.Fatalf("expected nil on Record not found, got %v", err)
		}
	})

	t.Run("404 unknown endpoint still errors", func(t *testing.T) {
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			w.Header().Set("Content-Type", "application/json")
			w.WriteHeader(http.StatusNotFound)
			_, _ = io.WriteString(w, `{"status":404,"status_description":"Endpoint not found"}`)
		}))
		defer srv.Close()

		c, _ := NewClient("mh_pat_test", WithBaseURL(srv.URL))
		err := c.DeleteDNSRecord(context.Background(), "example.com", Record{
			Type: "TXT", Name: "_acme-challenge.example.com.", Value: "missing",
		})
		if err == nil {
			t.Fatal("expected error on unknown endpoint 404, got nil")
		}
	})
}

func TestErrorHandlingAndSecretRedaction(t *testing.T) {
	const secret = "mh_pat_super_secret_do_not_leak"

	t.Run("JSON error with X-Request-Id", func(t *testing.T) {
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			w.Header().Set("Content-Type", "application/json")
			w.Header().Set("X-Request-Id", "req-abc-123")
			w.WriteHeader(http.StatusInternalServerError)
			_, _ = io.WriteString(w, `{"status":500,"status_description":"upstream failure"}`)
		}))
		defer srv.Close()

		c, _ := NewClient(secret, WithBaseURL(srv.URL))
		err := c.AddDNSRecord(context.Background(), "example.com", Record{
			Type: "TXT", Name: "_acme-challenge.example.com.", Value: "v",
		})
		if err == nil {
			t.Fatal("expected error, got nil")
		}
		var apiErr *APIError
		if !errors.As(err, &apiErr) {
			t.Fatalf("expected *APIError, got %T: %v", err, err)
		}
		if apiErr.StatusCode != 500 || apiErr.RequestID != "req-abc-123" || apiErr.Description != "upstream failure" {
			t.Fatalf("unexpected APIError: %+v", apiErr)
		}
		if strings.Contains(err.Error(), secret) {
			t.Fatalf("error leaked secret: %s", err.Error())
		}
	})

	t.Run("HTTP 200 envelope with error status", func(t *testing.T) {
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			w.Header().Set("Content-Type", "application/json")
			_, _ = io.WriteString(w, `{"status":401,"status_description":"No valid API key set"}`)
		}))
		defer srv.Close()

		c, _ := NewClient(secret, WithBaseURL(srv.URL))
		err := c.AddDNSRecord(context.Background(), "example.com", Record{
			Type: "TXT", Name: "_acme-challenge.example.com.", Value: "v",
		})
		var apiErr *APIError
		if !errors.As(err, &apiErr) || apiErr.APIStatus != 401 {
			t.Fatalf("expected APIError with APIStatus=401, got %v", err)
		}
	})

	t.Run("non-JSON error body", func(t *testing.T) {
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			w.WriteHeader(http.StatusForbidden)
			_, _ = io.WriteString(w, "forbidden by proxy")
		}))
		defer srv.Close()

		c, _ := NewClient(secret, WithBaseURL(srv.URL))
		err := c.AddDNSRecord(context.Background(), "example.com", Record{
			Type: "TXT", Name: "_acme-challenge.example.com.", Value: "v",
		})
		var apiErr *APIError
		if !errors.As(err, &apiErr) || apiErr.Description != "forbidden by proxy" {
			t.Fatalf("unexpected error: %v", err)
		}
	})
}

func TestRetriesTransientErrors(t *testing.T) {
	t.Run("429 recovers on retry", func(t *testing.T) {
		var calls atomic.Int32
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			n := calls.Add(1)
			if n == 1 {
				w.Header().Set("Retry-After", "0")
				w.Header().Set("Content-Type", "application/json")
				w.WriteHeader(http.StatusTooManyRequests)
				_, _ = io.WriteString(w, `{"status":429,"status_description":"Rate limit exceeded"}`)
				return
			}
			w.Header().Set("Content-Type", "application/json")
			_, _ = io.WriteString(w, `{"status":200,"status_description":"DNS record successfully added"}`)
		}))
		defer srv.Close()

		c, _ := NewClient("mh_pat_test", WithBaseURL(srv.URL), WithMaxRetries(2), WithMaxRetryDelay(10*time.Millisecond))
		if err := c.AddDNSRecord(context.Background(), "example.com", Record{
			Type: "TXT", Name: "_acme-challenge.example.com.", Value: "v",
		}); err != nil {
			t.Fatalf("expected retry to succeed, got %v", err)
		}
		if calls.Load() != 2 {
			t.Fatalf("calls = %d, want 2", calls.Load())
		}
	})

	t.Run("persistent 503 fails after max retries", func(t *testing.T) {
		var calls atomic.Int32
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			calls.Add(1)
			w.WriteHeader(http.StatusServiceUnavailable)
			_, _ = io.WriteString(w, `{"status":503,"status_description":"unavailable"}`)
		}))
		defer srv.Close()

		c, _ := NewClient("mh_pat_test", WithBaseURL(srv.URL), WithMaxRetries(2), WithMaxRetryDelay(time.Millisecond))
		err := c.AddDNSRecord(context.Background(), "example.com", Record{
			Type: "TXT", Name: "_acme-challenge.example.com.", Value: "v",
		})
		if err == nil {
			t.Fatal("expected error after exhausting retries")
		}
		if calls.Load() != 3 {
			t.Fatalf("calls = %d, want 3 (1 initial + 2 retries)", calls.Load())
		}
	})

	t.Run("context cancellation aborts retry sleep", func(t *testing.T) {
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			w.Header().Set("Retry-After", "60")
			w.WriteHeader(http.StatusTooManyRequests)
		}))
		defer srv.Close()

		ctx, cancel := context.WithTimeout(context.Background(), 20*time.Millisecond)
		defer cancel()

		c, _ := NewClient("mh_pat_test", WithBaseURL(srv.URL), WithMaxRetries(2), WithMaxRetryDelay(5*time.Second))
		err := c.AddDNSRecord(ctx, "example.com", Record{
			Type: "TXT", Name: "_acme-challenge.example.com.", Value: "v",
		})
		if !errors.Is(err, context.DeadlineExceeded) {
			t.Fatalf("expected DeadlineExceeded, got %v", err)
		}
	})
}

func TestZoneWithPathEscaping(t *testing.T) {
	var gotRawPath string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		gotRawPath = r.URL.EscapedPath()
		w.Header().Set("Content-Type", "application/json")
		_, _ = io.WriteString(w, `{"status":200,"status_description":"DNS record successfully added"}`)
	}))
	defer srv.Close()

	c, _ := NewClient("mh_pat_test", WithBaseURL(srv.URL))
	if err := c.AddDNSRecord(context.Background(), "xn--bcher-kva.example.", Record{
		Type: "TXT", Name: "_acme-challenge.xn--bcher-kva.example.", Value: "v",
	}); err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if gotRawPath != "/domains/xn--bcher-kva.example/dns" {
		t.Errorf("escaped path = %q, want /domains/xn--bcher-kva.example/dns", gotRawPath)
	}
}
