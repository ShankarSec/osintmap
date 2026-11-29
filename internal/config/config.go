// Package config loads osintmap's JSON configuration. Every field has a
// default, so the tool works with no config file at all.
package config

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"

	"osintmap/internal/brand"
	"osintmap/internal/product"
	"osintmap/internal/rbac"
)

type Config struct {
	DataDir     string            `json:"data_dir"`
	ReportsDir  string            `json:"reports_dir"`
	UserAgent   string            `json:"user_agent"`
	TimeoutSec  int               `json:"timeout_sec"`
	Workers     int               `json:"workers"`
	RateLimitMs int               `json:"rate_limit_ms"`
	CacheTTLMin int               `json:"cache_ttl_minutes"`
	Sources     []string          `json:"sources"`
	DNSServer   string            `json:"dns_server"`
	APIKeys     map[string]string `json:"api_keys"`

	// Stage 6: leak correlation
	LeakProviders []string `json:"leak_providers"` // hudsonrock, proxynova, local, hibp
	LeaksFile     string   `json:"leaks_file"`     // optional offline breach list
	// Stage 7: e-mail analysis
	MaxAttachmentMB  int      `json:"max_attachment_mb"`
	ProtectedDomains []string `json:"protected_domains"` // domains whose look-alikes / impersonation to flag
	ProtectedBrands  []string `json:"protected_brands"`  // names to look for in display names
	// BrandProfiles are optional, validated identity profiles used by the
	// e-mail detector. They extend, never replace, the built-in brand list.
	BrandProfiles []brand.Profile `json:"brand_profiles,omitempty"`
	// Stage 8: local UI
	UIPort int `json:"ui_port"`
	// UIRole is the server-side local access profile. It is read from this
	// configuration file only; browser headers and selectors cannot change it.
	UIRole string `json:"ui_role"`
}

func Default() Config {
	return Config{
		DataDir:     "data",
		ReportsDir:  "reports",
		UserAgent:   "osintmap/" + product.Version + " (+passive OSINT research tool)",
		TimeoutSec:  15,
		Workers:     20,
		RateLimitMs: 500,
		CacheTTLMin: 360,
		Sources:     []string{"crtsh", "certspotter", "otx"},
		DNSServer:   "",
		APIKeys:     map[string]string{},

		LeakProviders:   []string{"hudsonrock", "proxynova", "local", "hibp"},
		MaxAttachmentMB: 25,
		UIPort:          8787,
		UIRole:          string(rbac.RoleAdmin),
	}
}

// DataBaseDir is the stable, persistent root for OSINTMap's data and reports.
//
// It is derived from the operating system's user home directory, never from
// the current working directory. This is deliberate: scans started from the
// repository, from the home directory or from /tmp must all reach the same
// installation data location. The user home is also where earlier OSINTMap
// versions wrote their "data" and "reports" folders, so anchoring here keeps
// existing investigations visible instead of silently switching to a new
// directory. No installation- or developer-specific path is hardcoded.
func DataBaseDir() (string, error) {
	home, err := os.UserHomeDir()
	if err != nil || home == "" {
		return "", errors.New("cannot resolve the persistent OSINTMap data directory: no user home directory is available")
	}
	return home, nil
}

// AbsPath resolves p to an absolute path. Relative paths are interpreted
// relative to DataBaseDir, never to the process working directory. Absolute
// paths are kept (cleaned) so an explicit configuration is always honoured.
func AbsPath(p string) (string, error) {
	if filepath.IsAbs(p) {
		return filepath.Clean(p), nil
	}
	base, err := DataBaseDir()
	if err != nil {
		return "", err
	}
	return filepath.Join(base, p), nil
}

// resolvePaths makes the data and reports locations independent of the
// directory the command was launched from. Failure is reported rather than
// falling back to a CWD-relative path.
func resolvePaths(c *Config) error {
	var err error
	if c.DataDir, err = AbsPath(c.DataDir); err != nil {
		return err
	}
	if c.ReportsDir, err = AbsPath(c.ReportsDir); err != nil {
		return err
	}
	return nil
}

// Load reads the config. explicit may be empty: then ./osintmap.json and the
// per-user config dir are tried. It returns the path used ("" = defaults).
// Data and report paths in the returned config are always absolute and stable
// across working directories.
func Load(explicit string) (Config, string, error) {
	cfg := Default()
	path := explicit
	if path == "" {
		cands := []string{"osintmap.json"}
		if d, err := os.UserConfigDir(); err == nil {
			cands = append(cands, filepath.Join(d, "osintmap", "config.json"))
		}
		for _, c := range cands {
			if _, err := os.Stat(c); err == nil {
				path = c
				break
			}
		}
	}
	if path == "" {
		// No config file: still resolve the defaults to their persistent,
		// CWD-independent locations before handing the config to any command.
		cfg.Clamp()
		if err := resolvePaths(&cfg); err != nil {
			return cfg, "", err
		}
		return cfg, "", nil
	}
	b, err := os.ReadFile(path)
	if err != nil {
		return cfg, "", fmt.Errorf("read config: %w", err)
	}
	dec := json.NewDecoder(bytes.NewReader(b))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&cfg); err != nil {
		return cfg, path, fmt.Errorf("config %s: %w", path, err)
	}
	// Reject trailing JSON values instead of silently ignoring them: a second
	// object could otherwise hide a different configuration from the analyst.
	if err := dec.Decode(&struct{}{}); err != io.EOF {
		return cfg, path, fmt.Errorf("config %s: unexpected trailing JSON data", path)
	}
	if err := brand.Validate(cfg.BrandProfiles); err != nil {
		return cfg, path, fmt.Errorf("config %s: %w", path, err)
	}
	cfg.Clamp()
	if err := resolvePaths(&cfg); err != nil {
		return cfg, path, err
	}
	return cfg, path, nil
}

// Clamp applies sanity limits and fills empty fields with defaults.
func (c *Config) Clamp() {
	d := Default()
	if c.Workers < 1 {
		c.Workers = d.Workers
	}
	if c.Workers > 200 {
		c.Workers = 200
	}
	if c.TimeoutSec < 1 {
		c.TimeoutSec = d.TimeoutSec
	}
	if c.RateLimitMs < 0 {
		c.RateLimitMs = 0
	}
	if c.CacheTTLMin < 0 {
		c.CacheTTLMin = 0
	}
	if c.DataDir == "" {
		c.DataDir = d.DataDir
	}
	if c.ReportsDir == "" {
		c.ReportsDir = d.ReportsDir
	}
	if len(c.Sources) == 0 {
		c.Sources = d.Sources
	}
	if len(c.LeakProviders) == 0 {
		c.LeakProviders = d.LeakProviders
	}
	if c.MaxAttachmentMB < 1 {
		c.MaxAttachmentMB = d.MaxAttachmentMB
	}
	if c.MaxAttachmentMB > 1024 {
		c.MaxAttachmentMB = 1024
	}
	if c.UIPort < 1 || c.UIPort > 65535 {
		c.UIPort = d.UIPort
	}
	if c.APIKeys == nil {
		c.APIKeys = map[string]string{}
	}
	// Unknown role names fail closed to Viewer; an omitted value keeps the
	// local single-user default (Admin).
	c.UIRole = string(rbac.NormalizeRole(c.UIRole))
	if c.UserAgent == "" {
		c.UserAgent = d.UserAgent
	}
}

// WriteSample writes a default config file for the user to edit.
func WriteSample(path string) error {
	if _, err := os.Stat(path); err == nil {
		return fmt.Errorf("%s already exists", path)
	}
	b, _ := json.MarshalIndent(Default(), "", "  ")
	// the file is where API keys get pasted: keep it private to the user
	return os.WriteFile(path, append(b, '\n'), 0o600)
}
