package main

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"text/template"
	"time"
)

const (
	callerSub      = "caller@probe.test"
	callerKeyID    = "caller-key-1"
	attackerSub    = "attacker@probe.test"
	attackerKeyID  = "attacker-key-1"
	victimSub      = "victim@probe.test"
	victimKeyID    = "victim-key-1"
	malformedSub   = "malformed@probe.test"
	malformedKeyID = "bad-key-1"
	bppSub         = "probe-bpp@probe.test"

	receiverPath = "/bpp/receiver/search"
	callerPath   = "/bap/caller/select"

	fixtureMaxBodyBytes         int64 = 65536
	fixtureMaxResponseBodyBytes int64 = 65536
	oversizedResponseBytes            = 131072
)

type Profile string

const (
	ProfileFixed    Profile = "fixed"
	ProfileBaseline Profile = "baseline"
)

type Subscription struct {
	SubscriberID     string `json:"subscriber_id"`
	KeyID            string `json:"key_id,omitempty"`
	SigningPublicKey string `json:"signing_public_key,omitempty"`
	EncrPublicKey    string `json:"encr_public_key,omitempty"`
	ValidFrom        string `json:"valid_from,omitempty"`
	ValidUntil       string `json:"valid_until,omitempty"`
	Status           string `json:"status,omitempty"`
}

type lookupEvent struct {
	SubscriberID string `json:"subscriber_id"`
	KeyID        string `json:"key_id"`
}

type RegistryMock struct {
	mu       sync.Mutex
	policy   func(subscriberID, keyID string) []Subscription
	requests []lookupEvent
}

func newRegistryMock() *RegistryMock {
	return &RegistryMock{}
}

func (m *RegistryMock) Begin(policy func(subscriberID, keyID string) []Subscription) {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.policy = policy
	m.requests = nil
}

func (m *RegistryMock) Events() []lookupEvent {
	m.mu.Lock()
	defer m.mu.Unlock()
	return append([]lookupEvent(nil), m.requests...)
}

func (m *RegistryMock) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	body, err := io.ReadAll(io.LimitReader(r.Body, 1<<20))
	if err != nil {
		http.Error(w, "bad request", http.StatusBadRequest)
		return
	}
	var req lookupEvent
	if err := json.Unmarshal(body, &req); err != nil {
		http.Error(w, "bad json", http.StatusBadRequest)
		return
	}

	m.mu.Lock()
	policy := m.policy
	m.requests = append(m.requests, req)
	m.mu.Unlock()

	var records []Subscription
	if policy != nil {
		records = policy(req.SubscriberID, req.KeyID)
	}
	if records == nil {
		records = []Subscription{}
	}
	w.Header().Set("Content-Type", "application/json")
	_ = json.NewEncoder(w).Encode(records)
}

type DownstreamMock struct {
	mu   sync.Mutex
	mode string
	hits []string
}

func newDownstreamMock() *DownstreamMock {
	return &DownstreamMock{mode: "normal"}
}

func (d *DownstreamMock) Begin(mode string) {
	d.mu.Lock()
	defer d.mu.Unlock()
	d.mode = mode
	d.hits = nil
}

func (d *DownstreamMock) Hits() []string {
	d.mu.Lock()
	defer d.mu.Unlock()
	return append([]string(nil), d.hits...)
}

func (d *DownstreamMock) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	_, _ = io.Copy(io.Discard, io.LimitReader(r.Body, 2<<20))

	d.mu.Lock()
	d.hits = append(d.hits, r.URL.Path)
	mode := d.mode
	d.mu.Unlock()

	if mode == "oversized" {
		w.Header().Set("Content-Type", "application/json")
		w.Header().Set("Content-Length", strconv.Itoa(oversizedResponseBytes))
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write(bytes.Repeat([]byte("A"), oversizedResponseBytes))
		return
	}

	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(http.StatusOK)
	_, _ = io.WriteString(w, `{"status":"ok","source":"onixprobe-downstream"}`)
}

type Observation struct {
	HTTPStatus      int           `json:"http_status"`
	BodyLength      int           `json:"body_length"`
	BodySnippet     string        `json:"body_snippet,omitempty"`
	TransportError  string        `json:"transport_error,omitempty"`
	DownstreamHits  []string      `json:"downstream_hits"`
	RegistryLookups []lookupEvent `json:"registry_lookups,omitempty"`
	AdapterAlive    bool          `json:"adapter_alive"`
	ElapsedMs       int64         `json:"elapsed_ms"`
}

func (o Observation) Summary() string {
	parts := []string{fmt.Sprintf("http=%d", o.HTTPStatus)}
	if o.HTTPStatus == 0 && o.TransportError != "" {
		parts = append(parts, "err="+shortText(o.TransportError, 120))
	}
	parts = append(parts, fmt.Sprintf("downstream_hits=%d", len(o.DownstreamHits)))
	if o.HTTPStatus == 200 {
		parts = append(parts, fmt.Sprintf("body=%d", o.BodyLength))
	}
	if o.HTTPStatus != 0 && !o.AdapterAlive {
		parts = append(parts, "adapter_dead=true")
	}
	return strings.Join(parts, " ")
}

func shortText(s string, max int) string {
	s = strings.TrimSpace(strings.ReplaceAll(s, "\n", " "))
	if len(s) <= max {
		return s
	}
	return s[:max] + "..."
}

type Sandbox struct {
	Profile    Profile
	Image      string
	Dir        string
	Container  string
	Port       int
	AdapterURL string

	registryServer   *httptest.Server
	downstreamServer *httptest.Server
	Registry         *RegistryMock
	Downstream       *DownstreamMock

	CallerKey   keyPair
	AttackerKey keyPair
	VictimKey   keyPair

	client *http.Client
	keep   bool
}

type adapterConfigData struct {
	Port                 int
	RegistryURL          string
	DownstreamURL        string
	MaxBodyBytes         int64
	MaxResponseBodyBytes int64
}

const adapterConfigTemplate = `appName: "onixprobe-fixture"
log:
  level: info
  destinations:
    - type: stdout
  contextKeys:
    - transaction_id
    - message_id
    - subscriber_id
    - module_id
http:
  port: "{{.Port}}"
  timeout:
    read: 30
    write: 30
    idle: 30
  maxBodyBytes: {{.MaxBodyBytes}}
pluginManager:
  root: /app/plugins
modules:
  - name: probeReceiver
    path: /bpp/receiver/
    handler:
      type: std
      role: bpp
      subscriberId: "probe-bpp@probe.test"
      httpClientConfig:
        maxIdleConns: 10
        maxIdleConnsPerHost: 10
        idleConnTimeout: 30s
        responseHeaderTimeout: 5s
        allowPrivateDestinations: false
        maxResponseBodyBytes: {{.MaxResponseBodyBytes}}
      plugins:
        registry:
          id: registry
          config:
            url: "{{.RegistryURL}}"
            cacheTTL: 5s
            retry_max: 1
            retry_wait_min: 50ms
            retry_wait_max: 100ms
        keyManager:
          id: simplekeymanager
          config: {}
        signValidator:
          id: signvalidator
        router:
          id: router
          config:
            routingConfig: /config/routing.yaml
        middleware:
          - id: reqpreprocessor
            config:
              contextKeys: transaction_id,message_id
              role: bpp
      steps:
        - validateSign
        - addRoute
  - name: probeCaller
    path: /bap/caller/
    handler:
      type: std
      role: bap
      subscriberId: "caller@probe.test"
      httpClientConfig:
        allowPrivateDestinations: false
        maxResponseBodyBytes: {{.MaxResponseBodyBytes}}
      plugins:
        router:
          id: router
          config:
            routingConfig: /config/routing.yaml
        middleware:
          - id: reqpreprocessor
            config:
              contextKeys: transaction_id,message_id
              role: bap
      steps:
        - addRoute
`

const routingConfigTemplate = `routingRules:
  - version: "2.0.0"
    targetType: "url"
    target:
      url: "{{.DownstreamURL}}"
    endpoints:
      - search
  - version: "2.0.0"
    targetType: "bpp"
    endpoints:
      - select
  - version: "2.0.0"
    targetType: "bap"
    endpoints:
      - on_search
`

func freeTCPPort() (int, error) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		return 0, err
	}
	defer ln.Close()
	return ln.Addr().(*net.TCPAddr).Port, nil
}

func NewSandbox(profile Profile, image string, keep bool) (*Sandbox, error) {
	callerKey, err := newKeyPair()
	if err != nil {
		return nil, err
	}
	attackerKey, err := newKeyPair()
	if err != nil {
		return nil, err
	}
	victimKey, err := newKeyPair()
	if err != nil {
		return nil, err
	}

	s := &Sandbox{
		Profile:     profile,
		Image:       image,
		CallerKey:   callerKey,
		AttackerKey: attackerKey,
		VictimKey:   victimKey,
		keep:        keep,
		client: &http.Client{
			Timeout: 10 * time.Second,
			Transport: &http.Transport{
				Proxy:             nil,
				DisableKeepAlives: true,
			},
		},
	}
	ok := false
	defer func() {
		if !ok {
			s.Close()
		}
	}()

	s.Registry = newRegistryMock()
	s.Downstream = newDownstreamMock()
	s.registryServer = httptest.NewServer(s.Registry)
	s.downstreamServer = httptest.NewServer(s.Downstream)

	port, err := freeTCPPort()
	if err != nil {
		return nil, fmt.Errorf("pick adapter port: %w", err)
	}
	s.Port = port
	s.AdapterURL = fmt.Sprintf("http://127.0.0.1:%d", port)

	dir, err := os.MkdirTemp("", "onixprobe-"+string(profile)+"-*")
	if err != nil {
		return nil, fmt.Errorf("create temp dir: %w", err)
	}
	s.Dir = dir

	data := adapterConfigData{
		Port:                 port,
		RegistryURL:          s.registryServer.URL + "/subscribers",
		DownstreamURL:        s.downstreamServer.URL,
		MaxBodyBytes:         fixtureMaxBodyBytes,
		MaxResponseBodyBytes: fixtureMaxResponseBodyBytes,
	}
	if err := renderTemplate(filepath.Join(dir, "adapter.yaml"), adapterConfigTemplate, data); err != nil {
		return nil, err
	}
	if err := renderTemplate(filepath.Join(dir, "routing.yaml"), routingConfigTemplate, data); err != nil {
		return nil, err
	}

	s.Container = fmt.Sprintf("onixprobe-%s-%d", profile, time.Now().UnixNano())
	runArgs := []string{
		"run", "-d",
		"--name", s.Container,
		"--network", "host",
		"-e", "CONFIG_FILE=/config/adapter.yaml",
		"-v", s.Dir + ":/config:ro",
		s.Image,
	}
	if out, err := dockerOutput(30*time.Second, runArgs...); err != nil {
		return nil, fmt.Errorf("docker run %s: %w: %s", s.Image, err, strings.TrimSpace(out))
	}

	if err := s.waitReady(30 * time.Second); err != nil {
		return nil, fmt.Errorf("adapter did not become healthy: %w\n--- adapter logs ---\n%s", err, tailText(s.Logs(), 5000))
	}
	ok = true
	return s, nil
}

func renderTemplate(path, tpl string, data any) error {
	t, err := template.New(filepath.Base(path)).Parse(tpl)
	if err != nil {
		return fmt.Errorf("parse %s template: %w", filepath.Base(path), err)
	}
	var buf bytes.Buffer
	if err := t.Execute(&buf, data); err != nil {
		return fmt.Errorf("render %s: %w", filepath.Base(path), err)
	}
	if err := os.WriteFile(path, buf.Bytes(), 0o644); err != nil {
		return fmt.Errorf("write %s: %w", path, err)
	}
	return nil
}

func (s *Sandbox) waitReady(timeout time.Duration) error {
	deadline := time.Now().Add(timeout)
	for time.Now().Before(deadline) {
		running, state := s.containerState()
		if !running {
			return fmt.Errorf("container stopped early (%s)", state)
		}
		if s.healthy() {
			return nil
		}
		time.Sleep(150 * time.Millisecond)
	}
	return fmt.Errorf("timed out after %s", timeout)
}

func (s *Sandbox) healthy() bool {
	c := &http.Client{Timeout: 700 * time.Millisecond, Transport: &http.Transport{Proxy: nil, DisableKeepAlives: true}}
	resp, err := c.Get(s.AdapterURL + "/health")
	if err != nil {
		return false
	}
	defer resp.Body.Close()
	_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, 4096))
	return resp.StatusCode == http.StatusOK
}

func (s *Sandbox) containerState() (bool, string) {
	out, err := dockerOutput(10*time.Second, "inspect", "-f", "{{.State.Running}} {{.State.ExitCode}} {{.State.Status}}", s.Container)
	if err != nil {
		return false, strings.TrimSpace(err.Error())
	}
	fields := strings.Fields(strings.TrimSpace(out))
	if len(fields) == 0 {
		return false, "inspect returned empty state"
	}
	return fields[0] == "true", strings.Join(fields, " ")
}

func (s *Sandbox) Logs() string {
	out, err := dockerOutput(10*time.Second, "logs", "--tail", "250", s.Container)
	if err != nil {
		return fmt.Sprintf("(could not read logs: %v)", err)
	}
	return out
}

func (s *Sandbox) Close() {
	if s.Container != "" && !s.keep {
		_, _ = dockerOutput(15*time.Second, "rm", "-f", s.Container)
		s.Container = ""
	}
	if s.registryServer != nil {
		s.registryServer.Close()
	}
	if s.downstreamServer != nil {
		s.downstreamServer.Close()
	}
	if s.Dir != "" && !s.keep {
		_ = os.RemoveAll(s.Dir)
		s.Dir = ""
	}
	if s.keep {
		fmt.Fprintf(os.Stderr, "kept sandbox container=%s dir=%s\n", s.Container, s.Dir)
	}
}

func (s *Sandbox) Do(path string, body []byte, headers http.Header) Observation {
	start := time.Now()
	obs := Observation{}
	req, err := http.NewRequest(http.MethodPost, s.AdapterURL+path, bytes.NewReader(body))
	if err != nil {
		obs.TransportError = err.Error()
		obs.AdapterAlive = s.healthy()
		obs.ElapsedMs = time.Since(start).Milliseconds()
		return obs
	}
	req.Header.Set("Content-Type", "application/json")
	for k, vals := range headers {
		for _, v := range vals {
			req.Header.Add(k, v)
		}
	}

	resp, err := s.client.Do(req)
	if err != nil {
		obs.TransportError = err.Error()
	} else {
		obs.HTTPStatus = resp.StatusCode
		respBody, readErr := io.ReadAll(io.LimitReader(resp.Body, 2<<20))
		_ = resp.Body.Close()
		if readErr != nil && obs.TransportError == "" {
			obs.TransportError = "read response: " + readErr.Error()
		}
		obs.BodyLength = len(respBody)
		obs.BodySnippet = shortText(string(respBody), 280)
	}

	obs.DownstreamHits = s.Downstream.Hits()
	obs.RegistryLookups = s.Registry.Events()
	obs.AdapterAlive = s.healthy()
	obs.ElapsedMs = time.Since(start).Milliseconds()
	return obs
}

func dockerOutput(timeout time.Duration, args ...string) (string, error) {
	ctx, cancel := context.WithTimeout(context.Background(), timeout)
	defer cancel()
	cmd := exec.CommandContext(ctx, "docker", args...)
	out, err := cmd.CombinedOutput()
	if ctx.Err() == context.DeadlineExceeded {
		return string(out), fmt.Errorf("docker %s timed out", strings.Join(args, " "))
	}
	return string(out), err
}

func tailText(s string, max int) string {
	s = strings.TrimSpace(s)
	if len(s) <= max {
		return s
	}
	return "..." + s[len(s)-max:]
}

func checkDocker() error {
	out, err := dockerOutput(15*time.Second, "version", "--format", "{{.Server.Version}}")
	if err != nil {
		return fmt.Errorf("docker daemon not reachable: %w: %s", err, strings.TrimSpace(out))
	}
	return nil
}

// normalWindow returns an RFC3339 validity window that is valid for both the
// old status-only lookup and the newer status + validity-window lookup.
func normalWindow(now time.Time) (string, string) {
	return now.Add(-time.Hour).UTC().Format(time.RFC3339), now.Add(24 * time.Hour).UTC().Format(time.RFC3339)
}

func recordFor(sub, keyID, pubB64 string, now time.Time) Subscription {
	from, until := normalWindow(now)
	return Subscription{
		SubscriberID:     sub,
		KeyID:            keyID,
		SigningPublicKey: pubB64,
		EncrPublicKey:    pubB64,
		ValidFrom:        from,
		ValidUntil:       until,
		Status:           "SUBSCRIBED",
	}
}
