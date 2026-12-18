package solver

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"time"

	corev1 "k8s.io/api/core/v1"
	apiextensionsv1 "k8s.io/apiextensions-apiserver/pkg/apis/apiextensions/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/client-go/kubernetes"
	"k8s.io/client-go/rest"

	"github.com/cert-manager/cert-manager/pkg/acme/webhook"
	"github.com/cert-manager/cert-manager/pkg/acme/webhook/apis/acme/v1alpha1"

	"github.com/escabe/cert-manager-mijn-host/pkg/mijnhost"
)

const (
	// SolverName is the name registered with cert-manager webhook Issuers.
	SolverName = "mijn-host"

	defaultRequestTimeout = 30 * time.Second
)

// Config holds the provider-specific configuration decoded from a cert-manager
// Issuer or ClusterIssuer webhook config.
type Config struct {
	// APIKeySecretRef references a Kubernetes Secret containing either a
	// mijn.host Personal Access Token ("mh_pat_...") or a legacy API key.
	APIKeySecretRef corev1.SecretKeySelector `json:"apiKeySecretRef"`

	// TTL is the DNS record TTL in seconds for created TXT records.
	// Defaults to mijnhost.DefaultTTL (60) when unset.
	TTL *int `json:"ttl,omitempty"`

	// APIURL optionally overrides https://mijn.host/api/v2.
	APIURL string `json:"apiURL,omitempty"`
}

type dnsClient interface {
	AddDNSRecord(ctx context.Context, zone string, record mijnhost.Record) error
	DeleteDNSRecord(ctx context.Context, zone string, record mijnhost.Record) error
}

// Solver implements cert-manager's webhook.Solver interface for mijn.host.
type Solver struct {
	client         kubernetes.Interface
	requestTimeout time.Duration
	newClient      func(credential, apiURL string) (dnsClient, error)
}

var _ webhook.Solver = (*Solver)(nil)

// New returns a new mijn.host cert-manager webhook solver.
func New() *Solver {
	return &Solver{
		requestTimeout: defaultRequestTimeout,
		newClient:      defaultClientFactory,
	}
}

func defaultClientFactory(credential, apiURL string) (dnsClient, error) {
	var opts []mijnhost.Option
	if strings.TrimSpace(apiURL) != "" {
		opts = append(opts, mijnhost.WithBaseURL(apiURL))
	}
	return mijnhost.NewClient(credential, opts...)
}

// Name returns the solver name used in Issuer/ClusterIssuer webhook configuration.
func (s *Solver) Name() string {
	return SolverName
}

// Initialize initializes the Kubernetes client used to fetch mijn.host API credentials from Secrets.
func (s *Solver) Initialize(kubeClientConfig *rest.Config, _ <-chan struct{}) error {
	cl, err := kubernetes.NewForConfig(kubeClientConfig)
	if err != nil {
		return fmt.Errorf("create kubernetes client: %w", err)
	}
	s.client = cl
	return nil
}

// Present creates the ACME DNS-01 TXT record via the mijn.host API.
func (s *Solver) Present(ch *v1alpha1.ChallengeRequest) error {
	cfg, client, err := s.prepare(ch)
	if err != nil {
		return err
	}

	ttl := mijnhost.DefaultTTL
	if cfg.TTL != nil {
		ttl = *cfg.TTL
	}

	ctx, cancel := context.WithTimeout(context.Background(), s.requestTimeout)
	defer cancel()

	if err := client.AddDNSRecord(ctx, ch.ResolvedZone, mijnhost.Record{
		Type:  "TXT",
		Name:  ch.ResolvedFQDN,
		Value: ch.Key,
		TTL:   &ttl,
	}); err != nil {
		return fmt.Errorf("add DNS-01 TXT record for %s: %w", ch.ResolvedFQDN, err)
	}
	return nil
}

// CleanUp deletes the ACME DNS-01 TXT record via the mijn.host API.
func (s *Solver) CleanUp(ch *v1alpha1.ChallengeRequest) error {
	_, client, err := s.prepare(ch)
	if err != nil {
		return err
	}

	ctx, cancel := context.WithTimeout(context.Background(), s.requestTimeout)
	defer cancel()

	if err := client.DeleteDNSRecord(ctx, ch.ResolvedZone, mijnhost.Record{
		Type:  "TXT",
		Name:  ch.ResolvedFQDN,
		Value: ch.Key,
	}); err != nil {
		return fmt.Errorf("delete DNS-01 TXT record for %s: %w", ch.ResolvedFQDN, err)
	}
	return nil
}

func (s *Solver) prepare(ch *v1alpha1.ChallengeRequest) (*Config, dnsClient, error) {
	if s.client == nil {
		return nil, nil, errors.New("solver is not initialized: kubernetes client is nil")
	}

	cfg, err := loadConfig(ch.Config)
	if err != nil {
		return nil, nil, err
	}

	credential, err := s.readCredential(ch.ResourceNamespace, cfg.APIKeySecretRef)
	if err != nil {
		return nil, nil, err
	}

	client, err := s.newClient(credential, cfg.APIURL)
	if err != nil {
		return nil, nil, fmt.Errorf("create mijn.host client: %w", err)
	}

	return cfg, client, nil
}

func loadConfig(cfgJSON *apiextensionsv1.JSON) (*Config, error) {
	if cfgJSON == nil || len(cfgJSON.Raw) == 0 {
		return nil, errors.New("webhook config is required")
	}

	cfg := &Config{}
	if err := json.Unmarshal(cfgJSON.Raw, cfg); err != nil {
		return nil, fmt.Errorf("decode webhook config: %w", err)
	}

	if strings.TrimSpace(cfg.APIKeySecretRef.Name) == "" {
		return nil, errors.New("apiKeySecretRef.name must be specified")
	}
	if strings.TrimSpace(cfg.APIKeySecretRef.Key) == "" {
		return nil, errors.New("apiKeySecretRef.key must be specified")
	}
	if cfg.TTL != nil && (*cfg.TTL < 1 || *cfg.TTL > mijnhost.MaxTTL) {
		return nil, fmt.Errorf("ttl must be between 1 and %d, got %d", mijnhost.MaxTTL, *cfg.TTL)
	}

	return cfg, nil
}

func (s *Solver) readCredential(namespace string, selector corev1.SecretKeySelector) (string, error) {
	if strings.TrimSpace(namespace) == "" {
		return "", errors.New("challenge resource namespace must not be empty")
	}

	ctx, cancel := context.WithTimeout(context.Background(), s.requestTimeout)
	defer cancel()

	secret, err := s.client.CoreV1().Secrets(namespace).Get(ctx, selector.Name, metav1.GetOptions{})
	if err != nil {
		return "", fmt.Errorf("get secret %s/%s: %w", namespace, selector.Name, err)
	}

	raw, ok := secret.Data[selector.Key]
	if !ok {
		return "", fmt.Errorf("key %q not found in secret %s/%s", selector.Key, namespace, selector.Name)
	}

	credential := strings.TrimSpace(string(raw))
	if credential == "" {
		return "", fmt.Errorf("key %q in secret %s/%s is empty", selector.Key, namespace, selector.Name)
	}

	return credential, nil
}
