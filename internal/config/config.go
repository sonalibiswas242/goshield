package config

import (
	"fmt"
	"os"
	"time"

	"gopkg.in/yaml.v3"
)

// Config is the root configuration for GoShield.
type Config struct {
	Server    ServerConfig    `yaml:"server"`
	TLS       TLSConfig       `yaml:"tls"`
	Routes    []RouteConfig   `yaml:"routes"`
	Auth      AuthConfig      `yaml:"auth"`
	RateLimit RateLimitConfig `yaml:"rate_limit"`
	Telemetry TelemetryConfig `yaml:"telemetry"`
}

// ServerConfig controls listener settings.
type ServerConfig struct {
	HTTPAddr  string        `yaml:"http_addr"`  // e.g. ":8080"
	HTTPSAddr string        `yaml:"https_addr"` // e.g. ":8443"
	Timeout   time.Duration `yaml:"timeout"`
}

// TLSConfig points to cert/key files for TLS termination.
type TLSConfig struct {
	CertFile     string `yaml:"cert_file"`
	KeyFile      string `yaml:"key_file"`
	// mTLS settings — leave ClientCAFile empty to disable mutual TLS.
	MTLSEnabled  bool   `yaml:"mtls_enabled"`
	ClientCAFile string `yaml:"client_ca_file"`
}

// RouteConfig maps a path prefix to a backend upstream.
type RouteConfig struct {
	PathPrefix string `yaml:"path_prefix"`
	Upstream   string `yaml:"upstream"` // e.g. "http://localhost:9001"
	StripPath  bool   `yaml:"strip_path"`
}

// RateLimitConfig controls per-IP token bucket rate limiting.
type RateLimitConfig struct {
	Enabled           bool    `yaml:"enabled"`
	RequestsPerSecond float64 `yaml:"requests_per_second"`
	Burst             int     `yaml:"burst"`
}

// AuthConfig controls JWT/OAuth2 middleware.
type AuthConfig struct {
	Enabled    bool     `yaml:"enabled"`
	JWTSecret  string   `yaml:"jwt_secret"`
	Issuer     string   `yaml:"issuer"`
	Audience   string   `yaml:"audience"`
	SkipPaths  []string `yaml:"skip_paths"` // paths that bypass auth
}

// TelemetryConfig controls logging and metrics.
type TelemetryConfig struct {
	LogLevel       string `yaml:"log_level"`        // debug, info, warn, error
	MetricsAddr    string `yaml:"metrics_addr"`     // e.g. ":9090"
	TracingEnabled bool   `yaml:"tracing_enabled"`
}

// Load reads a YAML config file and returns a validated Config.
func Load(path string) (*Config, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, fmt.Errorf("reading config file %q: %w", path, err)
	}

	var cfg Config
	if err := yaml.Unmarshal(data, &cfg); err != nil {
		return nil, fmt.Errorf("parsing config: %w", err)
	}

	if err := cfg.validate(); err != nil {
		return nil, fmt.Errorf("invalid config: %w", err)
	}

	return &cfg, nil
}

func (c *Config) validate() error {
	if c.Server.HTTPAddr == "" && c.Server.HTTPSAddr == "" {
		return fmt.Errorf("at least one of server.http_addr or server.https_addr must be set")
	}
	if c.Server.HTTPSAddr != "" && (c.TLS.CertFile == "" || c.TLS.KeyFile == "") {
		return fmt.Errorf("tls.cert_file and tls.key_file required when https_addr is set")
	}
	if len(c.Routes) == 0 {
		return fmt.Errorf("at least one route must be defined")
	}
	for i, r := range c.Routes {
		if r.PathPrefix == "" {
			return fmt.Errorf("route[%d]: path_prefix is required", i)
		}
		if r.Upstream == "" {
			return fmt.Errorf("route[%d]: upstream is required", i)
		}
	}
	if c.Server.Timeout == 0 {
		c.Server.Timeout = 30 * time.Second
	}
	return nil
}
