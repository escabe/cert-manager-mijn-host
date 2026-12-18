package mijnhost

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"time"
)

const (
	// DefaultBaseURL is the production mijn.host v2 API base URL.
	DefaultBaseURL = "https://mijn.host/api/v2"

	// DefaultTTL is the default DNS record TTL in seconds when not specified in Issuer config.
	DefaultTTL = 60

	// MaxTTL is the maximum TTL accepted by the mijn.host API.
	MaxTTL = 2147483647

	// patPrefix identifies a mijn.host Personal Access Token.
	patPrefix = "mh_pat_"

	defaultTimeout       = 30 * time.Second
	defaultMaxRetries    = 2
	defaultMaxRetryDelay = 5 * time.Second
	defaultBaseBackoff   = 250 * time.Millisecond
	maxResponseBodyBytes = 1 << 20 // 1 MiB
	maxErrorBodyBytes    = 512
)

// Version is set at build time via -ldflags.
var Version = "dev"

// DefaultUserAgent returns the default User-Agent header value.
func DefaultUserAgent() string {
	return "cert-manager-mijn-host/" + Version
}

// Record represents a DNS record payload for the mijn.host v2 API.
type Record struct {
	Type  string `json:"type"`
	Name  string `json:"name"`
	Value string `json:"value"`
	TTL   *int   `json:"ttl,omitempty"`
}

type recordRequest struct {
	Record Record `json:"record"`
}

type apiResponse struct {
	Status            int    `json:"status"`
	StatusDescription string `json:"status_description"`
}

// APIError represents an error response returned by the mijn.host API.
type APIError struct {
	StatusCode  int
	APIStatus   int
	Description string
	RequestID   string
}

func (e *APIError) Error() string {
	status := e.StatusCode
	if e.APIStatus != 0 && e.APIStatus != e.StatusCode {
		if e.RequestID != "" {
			return fmt.Sprintf("mijn.host API error (http %d, api %d, request_id %s): %s", status, e.APIStatus, e.RequestID, e.Description)
		}
		return fmt.Sprintf("mijn.host API error (http %d, api %d): %s", status, e.APIStatus, e.Description)
	}
	if e.RequestID != "" {
		return fmt.Sprintf("mijn.host API error (status %d, request_id %s): %s", status, e.RequestID, e.Description)
	}
	return fmt.Sprintf("mijn.host API error (status %d): %s", status, e.Description)
}

// Option configures a Client.
type Option func(*Client) error

// WithBaseURL overrides the mijn.host API base URL.
func WithBaseURL(rawURL string) Option {
	return func(c *Client) error {
		trimmed := strings.TrimRight(strings.TrimSpace(rawURL), "/")
		if trimmed == "" {
			return errors.New("base URL must not be empty")
		}
		parsed, err := url.Parse(trimmed)
		if err != nil {
			return fmt.Errorf("invalid base URL: %w", err)
		}
		if (parsed.Scheme != "https" && parsed.Scheme != "http") || parsed.Host == "" {
			return fmt.Errorf("base URL must be an absolute http or https URL")
		}
		c.baseURL = trimmed
		return nil
	}
}

// WithHTTPClient sets a custom HTTP client.
func WithHTTPClient(hc *http.Client) Option {
	return func(c *Client) error {
		if hc == nil {
			return errors.New("http client must not be nil")
		}
		c.httpClient = hc
		return nil
	}
}

// WithUserAgent sets the User-Agent header value sent on API requests.
func WithUserAgent(ua string) Option {
	return func(c *Client) error {
		trimmed := strings.TrimSpace(ua)
		if trimmed == "" {
			return errors.New("user agent must not be empty")
		}
		c.userAgent = trimmed
		return nil
	}
}

// WithMaxRetries sets the maximum number of retry attempts for transient responses (429, 502, 503).
func WithMaxRetries(n int) Option {
	return func(c *Client) error {
		if n < 0 {
			return errors.New("max retries must not be negative")
		}
		c.maxRetries = n
		return nil
	}
}

// WithMaxRetryDelay caps the delay waited between retries.
func WithMaxRetryDelay(d time.Duration) Option {
	return func(c *Client) error {
		if d < 0 {
			return errors.New("max retry delay must not be negative")
		}
		c.maxRetryDelay = d
		return nil
	}
}

// Client interacts with the mijn.host v2 DNS API.
type Client struct {
	baseURL       string
	credential    string
	userAgent     string
	httpClient    *http.Client
	maxRetries    int
	maxRetryDelay time.Duration
}

// NewClient creates a mijn.host API client.
// credential may be either a Personal Access Token ("mh_pat_...") or a legacy API key.
func NewClient(credential string, opts ...Option) (*Client, error) {
	trimmed := strings.TrimSpace(credential)
	if trimmed == "" {
		return nil, errors.New("mijn.host API credential must not be empty")
	}

	c := &Client{
		baseURL:       DefaultBaseURL,
		credential:    trimmed,
		userAgent:     DefaultUserAgent(),
		httpClient:    &http.Client{Timeout: defaultTimeout},
		maxRetries:    defaultMaxRetries,
		maxRetryDelay: defaultMaxRetryDelay,
	}

	for _, opt := range opts {
		if err := opt(c); err != nil {
			return nil, err
		}
	}

	return c, nil
}

// AddDNSRecord adds a single DNS record value to an RRset via POST /domains/{domain}/dns.
// Existing values in the RRset are preserved, and adding an already-existing value is a no-op.
func (c *Client) AddDNSRecord(ctx context.Context, zone string, record Record) error {
	normZone, err := normalizeZone(zone)
	if err != nil {
		return err
	}
	normRecord, err := normalizeRecord(record, true)
	if err != nil {
		return err
	}

	return c.do(ctx, http.MethodPost, normZone, recordRequest{Record: normRecord})
}

// DeleteDNSRecord deletes a single DNS record value via DELETE /domains/{domain}/dns.
// If the matching record does not exist (HTTP 404 "Record not found"), it returns nil.
func (c *Client) DeleteDNSRecord(ctx context.Context, zone string, record Record) error {
	normZone, err := normalizeZone(zone)
	if err != nil {
		return err
	}
	normRecord, err := normalizeRecord(record, false)
	if err != nil {
		return err
	}

	err = c.do(ctx, http.MethodDelete, normZone, recordRequest{Record: normRecord})
	if err != nil {
		var apiErr *APIError
		if errors.As(err, &apiErr) &&
			apiErr.StatusCode == http.StatusNotFound &&
			strings.Contains(strings.ToLower(apiErr.Description), "record not found") {
			return nil
		}
		return err
	}
	return nil
}

func (c *Client) do(ctx context.Context, method, zone string, payload recordRequest) error {
	bodyBytes, err := json.Marshal(payload)
	if err != nil {
		return fmt.Errorf("marshal DNS record request: %w", err)
	}

	endpoint := c.baseURL + "/domains/" + url.PathEscape(zone) + "/dns"

	for attempt := 0; ; attempt++ {
		req, err := http.NewRequestWithContext(ctx, method, endpoint, bytes.NewReader(bodyBytes))
		if err != nil {
			return fmt.Errorf("build request: %w", err)
		}

		req.Header.Set("Accept", "application/json")
		req.Header.Set("Content-Type", "application/json")
		req.Header.Set("User-Agent", c.userAgent)
		setAuthHeader(req, c.credential)

		resp, err := c.httpClient.Do(req)
		if err != nil {
			return fmt.Errorf("send %s request to mijn.host: %w", method, err)
		}

		respBody, readErr := io.ReadAll(io.LimitReader(resp.Body, maxResponseBodyBytes))
		_ = resp.Body.Close()
		if readErr != nil {
			return fmt.Errorf("read response body: %w", readErr)
		}

		if shouldRetry(resp.StatusCode) && attempt < c.maxRetries {
			delay := retryDelay(resp.Header.Get("Retry-After"), attempt, c.maxRetryDelay)
			if err := sleepWithContext(ctx, delay); err != nil {
				return err
			}
			continue
		}

		var apiResp apiResponse
		_ = json.Unmarshal(respBody, &apiResp)

		if resp.StatusCode >= 200 && resp.StatusCode < 300 && apiResp.Status < 400 {
			return nil
		}

		desc := strings.TrimSpace(apiResp.StatusDescription)
		if desc == "" {
			raw := strings.TrimSpace(string(respBody))
			if len(raw) > maxErrorBodyBytes {
				raw = raw[:maxErrorBodyBytes] + "..."
			}
			if raw == "" {
				raw = http.StatusText(resp.StatusCode)
			}
			desc = raw
		}

		return &APIError{
			StatusCode:  resp.StatusCode,
			APIStatus:   apiResp.Status,
			Description: desc,
			RequestID:   strings.TrimSpace(resp.Header.Get("X-Request-Id")),
		}
	}
}

func setAuthHeader(req *http.Request, credential string) {
	if strings.HasPrefix(credential, patPrefix) {
		req.Header.Set("Authorization", "Bearer "+credential)
		return
	}
	req.Header.Set("API-key", credential)
}

func normalizeZone(zone string) (string, error) {
	z := strings.TrimRight(strings.TrimSpace(zone), ".")
	if z == "" {
		return "", errors.New("DNS zone must not be empty")
	}
	return strings.ToLower(z), nil
}

func normalizeRecord(record Record, includeTTL bool) (Record, error) {
	recType := strings.ToUpper(strings.TrimSpace(record.Type))
	if recType == "" {
		return Record{}, errors.New("DNS record type must not be empty")
	}

	name := strings.TrimSpace(record.Name)
	if name == "" {
		return Record{}, errors.New("DNS record name must not be empty")
	}
	name = strings.TrimRight(name, ".") + "."

	if record.Value == "" {
		return Record{}, errors.New("DNS record value must not be empty")
	}

	out := Record{
		Type:  recType,
		Name:  name,
		Value: record.Value,
	}

	if includeTTL && record.TTL != nil {
		ttl := *record.TTL
		if ttl < 1 || ttl > MaxTTL {
			return Record{}, fmt.Errorf("DNS record TTL must be between 1 and %d, got %d", MaxTTL, ttl)
		}
		out.TTL = &ttl
	}

	return out, nil
}

func shouldRetry(statusCode int) bool {
	return statusCode == http.StatusTooManyRequests ||
		statusCode == http.StatusBadGateway ||
		statusCode == http.StatusServiceUnavailable
}

func retryDelay(retryAfterHeader string, attempt int, maxDelay time.Duration) time.Duration {
	delay := defaultBaseBackoff << attempt
	if retryAfterHeader = strings.TrimSpace(retryAfterHeader); retryAfterHeader != "" {
		if secs, err := strconv.Atoi(retryAfterHeader); err == nil && secs >= 0 {
			delay = time.Duration(secs) * time.Second
		} else if t, err := http.ParseTime(retryAfterHeader); err == nil {
			if d := time.Until(t); d >= 0 {
				delay = d
			} else {
				delay = 0
			}
		}
	}
	if delay > maxDelay {
		return maxDelay
	}
	return delay
}

func sleepWithContext(ctx context.Context, d time.Duration) error {
	if d <= 0 {
		return ctx.Err()
	}
	timer := time.NewTimer(d)
	defer timer.Stop()
	select {
	case <-ctx.Done():
		return ctx.Err()
	case <-timer.C:
		return nil
	}
}
