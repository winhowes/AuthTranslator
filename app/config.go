package main

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"time"

	"github.com/winhowes/AuthTranslator/app/auth"
	"github.com/winhowes/AuthTranslator/app/internal/credentials"
	"github.com/winhowes/AuthTranslator/app/metrics"
	"github.com/winhowes/AuthTranslator/app/secrets"
	"github.com/winhowes/AuthTranslator/internal/configfile"
)

type AllowlistEntry struct {
	Integration string         `json:"integration" yaml:"integration"`
	Callers     []CallerConfig `json:"callers" yaml:"callers"`
}

type DenylistEntry struct {
	Integration string           `json:"integration" yaml:"integration"`
	Callers     []DenylistCaller `json:"callers" yaml:"callers"`
}

type DenylistCaller struct {
	ID      string             `json:"id,omitempty" yaml:"id,omitempty"`
	IDRegex configfile.Pattern `json:"id_regex,omitempty" yaml:"id_regex,omitempty"`
	Rules   []CallRule         `json:"rules" yaml:"rules,omitempty"`
}

type Config struct {
	Integrations []Integration `json:"integrations" yaml:"integrations"`
}

func decodeDocument(filename string, dest any) error {
	f, err := openSource(filename)
	if err != nil {
		return err
	}
	defer f.Close()

	return configfile.Decode(f, dest)
}

func loadEntries[T any](filename string) ([]T, error) {
	var entries []T
	if err := decodeDocument(filename, &entries); err != nil {
		return nil, err
	}
	return entries, nil
}

func loadAllowlists(filename string) ([]AllowlistEntry, error) {
	return loadEntries[AllowlistEntry](filename)
}

func loadDenylists(filename string) ([]DenylistEntry, error) {
	return loadEntries[DenylistEntry](filename)
}

func isRemote(path string) bool {
	return strings.Contains(path, "://")
}

func openSource(path string) (io.ReadCloser, error) {
	if !isRemote(path) {
		return os.Open(path)
	}
	if strings.HasPrefix(path, "file://") {
		u, err := url.Parse(path)
		if err != nil || u.Host != "" || !filepath.IsAbs(u.Path) || u.User != nil || u.RawQuery != "" || u.Fragment != "" {
			return nil, errors.New("expected an absolute file URL without credentials, query or fragment")
		}
		return os.Open(u.Path)
	}
	src := redactConfigSource(path)
	req, err := http.NewRequestWithContext(context.Background(), http.MethodGet, path, nil)
	if err != nil {
		return nil, &sourceError{"invalid configuration URL", err}
	}
	if !credentials.ValidEndpoint(req.URL) {
		return nil, errors.New("configuration URLs require HTTPS outside loopback and cannot include userinfo or fragments")
	}
	resp, err := credentials.Do(httpClient, req)
	if err != nil {
		return nil, &sourceError{fmt.Sprintf("fetch %s: request failed", src), err}
	}
	if resp.StatusCode != http.StatusOK {
		resp.Body.Close()
		return nil, fmt.Errorf("remote fetch %s failed: HTTP %d", src, resp.StatusCode)
	}
	return resp.Body, nil
}

func applyRemoteFetchTimeout() {
	httpClient.Timeout = *remoteFetchTimeout
}

type sourceFlags struct {
	name, file, url string
}

func configuredSources() []sourceFlags {
	return []sourceFlags{
		{"config", *configFile, *configURL},
		{"allowlist", *allowlistFile, *allowlistURL},
		{"denylist", *denylistFile, *denylistURL},
	}
}

func watchPaths() []string {
	var files []string
	for _, source := range configuredSources() {
		if source.url == "" && source.file != "" && !isRemote(source.file) {
			files = append(files, source.file)
		}
	}
	return files
}

func explicitFlag(name string) bool {
	explicit := false
	flag.Visit(func(f *flag.Flag) {
		if f.Name == name {
			explicit = true
		}
	})
	return explicit
}

func configSource() string {
	if *configURL != "" {
		return *configURL
	}
	return *configFile
}

// URL paths and query parameters may both contain access tokens. Report
// only the origin and keep the error chain available to errors.Is/As.
func redactConfigSource(source string) string {
	if !isRemote(source) {
		return source
	}
	u, err := url.Parse(source)
	if err != nil || u.Hostname() == "" {
		return "[redacted source]"
	}
	return u.Scheme + "://" + u.Host
}

type sourceError struct {
	msg   string
	cause error
}

func (e *sourceError) Error() string { return e.msg }
func (e *sourceError) Unwrap() error { return e.cause }

func loadConfig(filename string) (*Config, error) {
	var config Config
	if err := decodeDocument(filename, &config); err != nil {
		return nil, err
	}
	if config.Integrations == nil {
		return nil, errors.New("missing integrations, use integrations: [] to clear routes")
	}
	if err := validateConfig(&config); err != nil {
		return nil, err
	}

	return &config, nil
}

type policyFiles struct {
	allowLoaded, denyLoaded bool
}

// Only an implicit default file that has never been loaded is optional.
// Once observed, its disappearance (including during a rename) aborts reload.
func loadPolicy[T any](name, file, remote string, loaded bool, load func(string) ([]T, error)) ([]T, error) {
	if remote != "" {
		return load(remote)
	}
	if file == "" {
		return nil, nil
	}
	entries, err := load(file)
	if !loaded && os.IsNotExist(err) && file == flag.Lookup(name).DefValue {
		// A dangling symlink is configured but unreadable.
		if _, statErr := os.Lstat(file); !explicitFlag(name) && os.IsNotExist(statErr) {
			return nil, nil
		}
	}
	return entries, err
}

// A prepared configuration owns its transports until either publication
// or cleanup. Validation and reload build exactly the same routing snapshot.
type preparedConfig struct {
	routes map[string]*Integration
	allow  policies
	deny   policies
	files  policyFiles
}

func (c *preparedConfig) close() {
	for _, integration := range c.routes {
		integration.stop()
	}
}

func prepareConfig(previous policyFiles) (*preparedConfig, error) {
	for _, source := range configuredSources() {
		if source.url != "" && !isRemote(source.url) {
			return nil, fmt.Errorf("-%s-url requires a URL", source.name)
		}
	}
	src := configSource()
	cfg, err := loadConfig(src)
	if err != nil {
		return nil, fmt.Errorf("configuration %s: %w", redactConfigSource(src), err)
	}

	routes := make(map[string]*Integration, len(cfg.Integrations))
	for idx := range cfg.Integrations {
		integration := &cfg.Integrations[idx]
		routes[strings.ToLower(integration.Name)] = integration
	}

	entries, err := loadPolicy("allowlist", *allowlistFile, *allowlistURL, previous.allowLoaded, loadAllowlists)
	if err != nil {
		return nil, fmt.Errorf("failed to load allowlist: %w", err)
	}
	newAllowlists, err := compileAllowlists(entries)
	if err != nil {
		return nil, fmt.Errorf("invalid allowlist: %w", err)
	}
	for _, entry := range entries {
		name := strings.ToLower(entry.Integration)
		if routes[name] == nil {
			return nil, fmt.Errorf("allowlist refers to unknown integration %q", name)
		}
	}

	drules, err := loadPolicy("denylist", *denylistFile, *denylistURL, previous.denyLoaded, loadDenylists)
	if err != nil {
		return nil, fmt.Errorf("failed to load denylist: %w", err)
	}
	newDenylists, err := compileDenylists(drules)
	if err != nil {
		return nil, fmt.Errorf("invalid denylist: %w", err)
	}
	for _, entry := range drules {
		name := strings.ToLower(entry.Integration)
		if routes[name] == nil {
			return nil, fmt.Errorf("denylist refers to unknown integration %q", name)
		}
	}

	next := &preparedConfig{
		routes: routes, allow: newAllowlists, deny: newDenylists,
		files: policyFiles{allowLoaded: entries != nil, denyLoaded: drules != nil},
	}
	// Report integration errors in document order.
	for idx := range cfg.Integrations {
		integration := &cfg.Integrations[idx]
		if err := prepareIntegration(integration); err != nil {
			next.close()
			return nil, fmt.Errorf("failed to load integration %s: %w", integration.Name, err)
		}
		if *clientCA == "" {
			for _, incoming := range integration.IncomingAuth {
				reader, ok := incoming.parsed.(authplugins.FieldReader)
				if ok && reader.IncomingFields().RequiresClientCertificate {
					next.close()
					return nil, fmt.Errorf("integration %s requires -client-ca for incoming %s", integration.Name, incoming.Type)
				}
			}
		}
	}
	return next, nil
}

// Serialize reloads independently of requests using the active configuration.
var reloadState struct {
	sync.Mutex
	policyFiles
}

func reload() error {
	reloadState.Lock()
	defer reloadState.Unlock()
	logger.Info("reloading configuration")
	next, err := prepareConfig(reloadState.policyFiles)
	if err != nil {
		return err
	}

	integrations.Lock()
	oldIntegrations := integrations.m
	for name, integ := range next.routes {
		integ.setLimiters(oldIntegrations[name])
	}
	// Save pairs while holding the registry lock. Additional updates can
	// mutate the published map while old connections are being closed.
	type replacement struct{ previous, next *Integration }
	retired := make([]replacement, 0, len(oldIntegrations))
	for name, old := range oldIntegrations {
		retired = append(retired, replacement{old, next.routes[name]})
	}
	integrations.m = next.routes

	allowlists.Lock()
	allowlists.m = next.allow
	allowlists.Unlock()
	denylists.Lock()
	denylists.m = next.deny
	denylists.Unlock()
	reloadState.policyFiles = next.files

	// Publish new routing and policy maps together to configForRequest.
	secrets.ClearCache()
	integrations.Unlock()

	for _, pair := range retired {
		pair.previous.stopReplaced(pair.next)
	}

	metrics.LastReloadTime.Set(time.Now().Format(time.RFC3339))

	return nil
}
