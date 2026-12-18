package solver

import (
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"

	corev1 "k8s.io/api/core/v1"
	apiextensionsv1 "k8s.io/apiextensions-apiserver/pkg/apis/apiextensions/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/client-go/kubernetes/fake"

	"github.com/cert-manager/cert-manager/pkg/acme/webhook/apis/acme/v1alpha1"
)

type capturedRequest struct {
	method  string
	path    string
	auth    string
	apiKey  string
	payload map[string]any
}

func newTestServer(t *testing.T, handler func(w http.ResponseWriter, r *http.Request, body map[string]any)) *httptest.Server {
	t.Helper()
	return httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		var body map[string]any
		_ = json.NewDecoder(r.Body).Decode(&body)
		handler(w, r, body)
	}))
}

func newTestSolver(secret *corev1.Secret) *Solver {
	s := New()
	if secret != nil {
		s.client = fake.NewClientset(secret)
	} else {
		s.client = fake.NewClientset()
	}
	return s
}

func mustConfigJSON(t *testing.T, cfg Config) *apiextensionsv1.JSON {
	t.Helper()
	raw, err := json.Marshal(cfg)
	if err != nil {
		t.Fatalf("marshal config: %v", err)
	}
	return &apiextensionsv1.JSON{Raw: raw}
}

func TestSolverName(t *testing.T) {
	if got := New().Name(); got != "mijn-host" {
		t.Fatalf("Name() = %q, want mijn-host", got)
	}
}

func TestPresentAndCleanUpRoundTrip(t *testing.T) {
	var mu sync.Mutex
	var reqs []capturedRequest

	srv := newTestServer(t, func(w http.ResponseWriter, r *http.Request, body map[string]any) {
		mu.Lock()
		reqs = append(reqs, capturedRequest{
			method:  r.Method,
			path:    r.URL.Path,
			auth:    r.Header.Get("Authorization"),
			apiKey:  r.Header.Get("API-key"),
			payload: body,
		})
		mu.Unlock()

		w.Header().Set("Content-Type", "application/json")
		switch r.Method {
		case http.MethodPost:
			_, _ = io.WriteString(w, `{"status":200,"status_description":"DNS record successfully added"}`)
		case http.MethodDelete:
			_, _ = io.WriteString(w, `{"status":200,"status_description":"DNS record successfully deleted"}`)
		}
	})
	defer srv.Close()

	secret := &corev1.Secret{
		ObjectMeta: metav1.ObjectMeta{
			Name:      "mijn-host-creds",
			Namespace: "cert-manager",
		},
		Data: map[string][]byte{
			"token": []byte("mh_pat_testtoken\n"),
		},
	}

	s := newTestSolver(secret)
	ch := &v1alpha1.ChallengeRequest{
		ResourceNamespace: "cert-manager",
		DNSName:           "app.example.com",
		ResolvedZone:      "example.com.",
		ResolvedFQDN:      "_acme-challenge.app.example.com.",
		Key:               "challenge-key-1",
		Config: mustConfigJSON(t, Config{
			APIKeySecretRef: corev1.SecretKeySelector{
				LocalObjectReference: corev1.LocalObjectReference{Name: "mijn-host-creds"},
				Key:                  "token",
			},
			APIURL: srv.URL,
		}),
	}

	if err := s.Present(ch); err != nil {
		t.Fatalf("Present() unexpected error: %v", err)
	}
	if err := s.CleanUp(ch); err != nil {
		t.Fatalf("CleanUp() unexpected error: %v", err)
	}

	if len(reqs) != 2 {
		t.Fatalf("got %d requests, want 2", len(reqs))
	}

	addReq := reqs[0]
	if addReq.method != http.MethodPost || addReq.path != "/domains/example.com/dns" {
		t.Errorf("Present request = %s %s, want POST /domains/example.com/dns", addReq.method, addReq.path)
	}
	if addReq.auth != "Bearer mh_pat_testtoken" || addReq.apiKey != "" {
		t.Errorf("Present auth headers = (Auth=%q, API-key=%q)", addReq.auth, addReq.apiKey)
	}
	addRec := addReq.payload["record"].(map[string]any)
	if addRec["type"] != "TXT" || addRec["name"] != "_acme-challenge.app.example.com." || addRec["value"] != "challenge-key-1" {
		t.Errorf("unexpected Present record: %#v", addRec)
	}
	if addRec["ttl"] != float64(60) {
		t.Errorf("default ttl = %v, want 60", addRec["ttl"])
	}

	delReq := reqs[1]
	if delReq.method != http.MethodDelete || delReq.path != "/domains/example.com/dns" {
		t.Errorf("CleanUp request = %s %s, want DELETE /domains/example.com/dns", delReq.method, delReq.path)
	}
	delRec := delReq.payload["record"].(map[string]any)
	if _, hasTTL := delRec["ttl"]; hasTTL {
		t.Errorf("CleanUp record should omit ttl, got %v", delRec["ttl"])
	}
}

func TestPresentCustomTTLAndCNAMEDelegation(t *testing.T) {
	var gotPath string
	var gotRec map[string]any

	srv := newTestServer(t, func(w http.ResponseWriter, r *http.Request, body map[string]any) {
		gotPath = r.URL.Path
		gotRec = body["record"].(map[string]any)
		w.Header().Set("Content-Type", "application/json")
		_, _ = io.WriteString(w, `{"status":200,"status_description":"DNS record successfully added"}`)
	})
	defer srv.Close()

	secret := &corev1.Secret{
		ObjectMeta: metav1.ObjectMeta{Name: "mijn-host-key", Namespace: "app-ns"},
		Data:       map[string][]byte{"api-key": []byte("legacy-api-key")},
	}
	ttl := 120

	s := newTestSolver(secret)
	ch := &v1alpha1.ChallengeRequest{
		ResourceNamespace: "app-ns",
		DNSName:           "service.customer.example",
		ResolvedZone:      "delegated.example.",
		ResolvedFQDN:      "_acme-challenge.target.delegated.example.",
		Key:               "delegated-key",
		Config: mustConfigJSON(t, Config{
			APIKeySecretRef: corev1.SecretKeySelector{
				LocalObjectReference: corev1.LocalObjectReference{Name: "mijn-host-key"},
				Key:                  "api-key",
			},
			TTL:    &ttl,
			APIURL: srv.URL,
		}),
	}

	if err := s.Present(ch); err != nil {
		t.Fatalf("Present() error: %v", err)
	}
	if gotPath != "/domains/delegated.example/dns" {
		t.Errorf("path = %q, want /domains/delegated.example/dns", gotPath)
	}
	if gotRec["name"] != "_acme-challenge.target.delegated.example." {
		t.Errorf("record.name = %v, want _acme-challenge.target.delegated.example.", gotRec["name"])
	}
	if gotRec["ttl"] != float64(120) {
		t.Errorf("record.ttl = %v, want 120", gotRec["ttl"])
	}
}

func TestCleanUpIdempotentOnRecordNotFound(t *testing.T) {
	srv := newTestServer(t, func(w http.ResponseWriter, r *http.Request, _ map[string]any) {
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(http.StatusNotFound)
		_, _ = io.WriteString(w, `{"status":404,"status_description":"Record not found"}`)
	})
	defer srv.Close()

	secret := &corev1.Secret{
		ObjectMeta: metav1.ObjectMeta{Name: "mijn-host-key", Namespace: "cert-manager"},
		Data:       map[string][]byte{"token": []byte("mh_pat_test")},
	}
	s := newTestSolver(secret)
	ch := &v1alpha1.ChallengeRequest{
		ResourceNamespace: "cert-manager",
		ResolvedZone:      "example.com.",
		ResolvedFQDN:      "_acme-challenge.example.com.",
		Key:               "already-gone",
		Config: mustConfigJSON(t, Config{
			APIKeySecretRef: corev1.SecretKeySelector{
				LocalObjectReference: corev1.LocalObjectReference{Name: "mijn-host-key"},
				Key:                  "token",
			},
			APIURL: srv.URL,
		}),
	}

	if err := s.CleanUp(ch); err != nil {
		t.Fatalf("CleanUp() should succeed on Record not found, got %v", err)
	}
}

func TestConcurrentPresentRequests(t *testing.T) {
	var mu sync.Mutex
	seen := map[string]bool{}

	srv := newTestServer(t, func(w http.ResponseWriter, r *http.Request, body map[string]any) {
		rec := body["record"].(map[string]any)
		mu.Lock()
		seen[rec["value"].(string)] = true
		mu.Unlock()
		w.Header().Set("Content-Type", "application/json")
		_, _ = io.WriteString(w, `{"status":200,"status_description":"DNS record successfully added"}`)
	})
	defer srv.Close()

	secret := &corev1.Secret{
		ObjectMeta: metav1.ObjectMeta{Name: "mijn-host-key", Namespace: "cert-manager"},
		Data:       map[string][]byte{"token": []byte("mh_pat_test")},
	}
	s := newTestSolver(secret)
	cfg := mustConfigJSON(t, Config{
		APIKeySecretRef: corev1.SecretKeySelector{
			LocalObjectReference: corev1.LocalObjectReference{Name: "mijn-host-key"},
			Key:                  "token",
		},
		APIURL: srv.URL,
	})

	keys := []string{"apex-key", "wildcard-key"}
	errs := make(chan error, len(keys))
	var wg sync.WaitGroup
	for _, k := range keys {
		wg.Add(1)
		go func(key string) {
			defer wg.Done()
			errs <- s.Present(&v1alpha1.ChallengeRequest{
				ResourceNamespace: "cert-manager",
				ResolvedZone:      "example.com.",
				ResolvedFQDN:      "_acme-challenge.example.com.",
				Key:               key,
				Config:            cfg,
			})
		}(k)
	}
	wg.Wait()
	close(errs)

	for err := range errs {
		if err != nil {
			t.Fatalf("concurrent Present() error: %v", err)
		}
	}
	for _, k := range keys {
		if !seen[k] {
			t.Errorf("server did not receive key %q", k)
		}
	}
}

func TestPrepareValidationErrors(t *testing.T) {
	validSecret := &corev1.Secret{
		ObjectMeta: metav1.ObjectMeta{Name: "creds", Namespace: "cert-manager"},
		Data: map[string][]byte{
			"token": []byte("mh_pat_valid"),
			"empty": []byte("   \n"),
		},
	}

	tests := []struct {
		name    string
		solver  *Solver
		ch      *v1alpha1.ChallengeRequest
		wantErr string
	}{
		{
			name:    "uninitialized solver",
			solver:  New(),
			ch:      &v1alpha1.ChallengeRequest{},
			wantErr: "not initialized",
		},
		{
			name:    "nil config",
			solver:  newTestSolver(validSecret),
			ch:      &v1alpha1.ChallengeRequest{ResourceNamespace: "cert-manager"},
			wantErr: "config is required",
		},
		{
			name:   "invalid JSON config",
			solver: newTestSolver(validSecret),
			ch: &v1alpha1.ChallengeRequest{
				ResourceNamespace: "cert-manager",
				Config:            &apiextensionsv1.JSON{Raw: []byte(`{invalid}`)},
			},
			wantErr: "decode webhook config",
		},
		{
			name:   "missing secret name",
			solver: newTestSolver(validSecret),
			ch: &v1alpha1.ChallengeRequest{
				ResourceNamespace: "cert-manager",
				Config:            &apiextensionsv1.JSON{Raw: []byte(`{"apiKeySecretRef":{"key":"token"}}`)},
			},
			wantErr: "apiKeySecretRef.name",
		},
		{
			name:   "missing secret key",
			solver: newTestSolver(validSecret),
			ch: &v1alpha1.ChallengeRequest{
				ResourceNamespace: "cert-manager",
				Config:            &apiextensionsv1.JSON{Raw: []byte(`{"apiKeySecretRef":{"name":"creds"}}`)},
			},
			wantErr: "apiKeySecretRef.key",
		},
		{
			name:   "invalid ttl zero",
			solver: newTestSolver(validSecret),
			ch: &v1alpha1.ChallengeRequest{
				ResourceNamespace: "cert-manager",
				Config:            &apiextensionsv1.JSON{Raw: []byte(`{"apiKeySecretRef":{"name":"creds","key":"token"},"ttl":0}`)},
			},
			wantErr: "ttl must be between",
		},
		{
			name:   "empty namespace",
			solver: newTestSolver(validSecret),
			ch: &v1alpha1.ChallengeRequest{
				Config: &apiextensionsv1.JSON{Raw: []byte(`{"apiKeySecretRef":{"name":"creds","key":"token"}}`)},
			},
			wantErr: "namespace",
		},
		{
			name:   "missing secret",
			solver: newTestSolver(nil),
			ch: &v1alpha1.ChallengeRequest{
				ResourceNamespace: "cert-manager",
				Config:            &apiextensionsv1.JSON{Raw: []byte(`{"apiKeySecretRef":{"name":"creds","key":"token"}}`)},
			},
			wantErr: "get secret cert-manager/creds",
		},
		{
			name:   "missing key in secret",
			solver: newTestSolver(validSecret),
			ch: &v1alpha1.ChallengeRequest{
				ResourceNamespace: "cert-manager",
				Config:            &apiextensionsv1.JSON{Raw: []byte(`{"apiKeySecretRef":{"name":"creds","key":"nope"}}`)},
			},
			wantErr: `key "nope" not found`,
		},
		{
			name:   "empty value in secret",
			solver: newTestSolver(validSecret),
			ch: &v1alpha1.ChallengeRequest{
				ResourceNamespace: "cert-manager",
				Config:            &apiextensionsv1.JSON{Raw: []byte(`{"apiKeySecretRef":{"name":"creds","key":"empty"}}`)},
			},
			wantErr: "is empty",
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			err := tc.solver.Present(tc.ch)
			if err == nil {
				t.Fatalf("expected error containing %q, got nil", tc.wantErr)
			}
			if !strings.Contains(err.Error(), tc.wantErr) {
				t.Fatalf("error = %q, want substring %q", err.Error(), tc.wantErr)
			}
		})
	}
}
