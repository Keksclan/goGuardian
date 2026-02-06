package config

import (
	"bufio"
	"os"
	"strconv"
	"strings"
	"time"

	"gopkg.in/yaml.v3"
)

// Loader loads configuration from YAML and environment variables.
type Loader struct {
	schema Schema
}

// NewLoader creates a new Loader with defaults.
func NewLoader() *Loader {
	return &Loader{schema: DefaultSchema()}
}

// LoadFromFile loads configuration from a YAML file.
func (l *Loader) LoadFromFile(path string) error {
	data, err := os.ReadFile(path)
	if err != nil {
		return err
	}
	return l.LoadFromYAML(data)
}

// LoadFromYAML loads configuration from YAML bytes.
func (l *Loader) LoadFromYAML(data []byte) error {
	return yaml.Unmarshal(data, &l.schema)
}

// LoadFromEnv loads configuration from environment variables.
func (l *Loader) LoadFromEnv() {
	// Mode
	if v := os.Getenv("GOGUARDIAN_MODE"); v != "" {
		l.schema.Mode = v
	}
	if v := os.Getenv("GOGUARDIAN_KIND"); v != "" {
		l.schema.Kind = v
	}

	// JWT
	if v := os.Getenv("GOGUARDIAN_JWT_JWKS_URL"); v != "" {
		l.schema.JWT.JWKSURL = v
	}
	if v := os.Getenv("GOGUARDIAN_JWT_ISSUER"); v != "" {
		l.schema.JWT.Issuer = v
	}
	if v := os.Getenv("GOGUARDIAN_JWT_AUDIENCES"); v != "" {
		l.schema.JWT.Audiences = strings.Split(v, ",")
	}
	if v := os.Getenv("GOGUARDIAN_JWT_ALLOWED_ALGS"); v != "" {
		l.schema.JWT.AllowedAlgs = strings.Split(v, ",")
	}
	if v := os.Getenv("GOGUARDIAN_JWT_CLOCK_SKEW"); v != "" {
		if d, err := time.ParseDuration(v); err == nil {
			l.schema.JWT.ClockSkew = d
		}
	}
	if v := os.Getenv("GOGUARDIAN_JWT_REFRESH_TTL"); v != "" {
		if d, err := time.ParseDuration(v); err == nil {
			l.schema.JWT.RefreshTTL = d
		}
	}
	if v := os.Getenv("GOGUARDIAN_JWT_REQUIRE_EXPIRES_AT"); v != "" {
		b := v == "true" || v == "1"
		l.schema.JWT.RequireExpiresAt = &b
	}

	// Opaque
	if v := os.Getenv("GOGUARDIAN_OPAQUE_INTROSPECTION_URL"); v != "" {
		l.schema.Opaque.IntrospectionURL = v
	}
	if v := os.Getenv("GOGUARDIAN_OPAQUE_CLIENT_ID"); v != "" {
		l.schema.Opaque.ClientID = v
	}
	if v := os.Getenv("GOGUARDIAN_OPAQUE_CLIENT_SECRET"); v != "" {
		l.schema.Opaque.ClientSecret = v
	}
	if v := os.Getenv("GOGUARDIAN_OPAQUE_AUTH_METHOD"); v != "" {
		l.schema.Opaque.AuthMethod = v
	}
	if v := os.Getenv("GOGUARDIAN_OPAQUE_FALLBACK_TTL"); v != "" {
		if d, err := time.ParseDuration(v); err == nil {
			l.schema.Opaque.FallbackTTL = d
		}
	}

	// Cache
	if v := os.Getenv("GOGUARDIAN_CACHE_ENABLED"); v != "" {
		l.schema.Cache.Enabled = v == "true" || v == "1"
	}
	if v := os.Getenv("GOGUARDIAN_CACHE_MAX_SIZE"); v != "" {
		if n, err := strconv.Atoi(v); err == nil {
			l.schema.Cache.MaxSize = n
		}
	}
	if v := os.Getenv("GOGUARDIAN_CACHE_TTL"); v != "" {
		if d, err := time.ParseDuration(v); err == nil {
			l.schema.Cache.TTL = d
		}
	}

	// Timeouts
	if v := os.Getenv("GOGUARDIAN_TIMEOUT_JWKS_FETCH"); v != "" {
		if d, err := time.ParseDuration(v); err == nil {
			l.schema.Timeouts.JWKSFetch = d
		}
	}
	if v := os.Getenv("GOGUARDIAN_TIMEOUT_INTROSPECTION"); v != "" {
		if d, err := time.ParseDuration(v); err == nil {
			l.schema.Timeouts.Introspection = d
		}
	}

	// Metrics
	if v := os.Getenv("GOGUARDIAN_METRICS_ENABLED"); v != "" {
		l.schema.Metrics.Enabled = v == "true" || v == "1"
	}
	if v := os.Getenv("GOGUARDIAN_METRICS_NAMESPACE"); v != "" {
		l.schema.Metrics.Namespace = v
	}
	if v := os.Getenv("GOGUARDIAN_METRICS_SUBSYSTEM"); v != "" {
		l.schema.Metrics.Subsystem = v
	}
}

// LoadFromEnvFile loads environment variables from a .env file.
func (l *Loader) LoadFromEnvFile(path string) error {
	file, err := os.Open(path)
	if err != nil {
		return err
	}
	defer file.Close()

	scanner := bufio.NewScanner(file)
	for scanner.Scan() {
		line := strings.TrimSpace(scanner.Text())
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}

		parts := strings.SplitN(line, "=", 2)
		if len(parts) != 2 {
			continue
		}

		key := strings.TrimSpace(parts[0])
		value := strings.TrimSpace(parts[1])
		value = strings.Trim(value, `"'`)

		os.Setenv(key, value)
	}

	return scanner.Err()
}

// Schema returns the loaded schema.
func (l *Loader) Schema() Schema {
	return l.schema
}

// Load loads config from YAML file and ENV (ENV overrides YAML).
func Load(yamlPath string) (Schema, error) {
	loader := NewLoader()

	if yamlPath != "" {
		if err := loader.LoadFromFile(yamlPath); err != nil {
			return Schema{}, err
		}
	}

	loader.LoadFromEnv()

	return loader.Schema(), nil
}

// LoadWithEnvFile loads config from YAML, .env file, and ENV.
func LoadWithEnvFile(yamlPath, envPath string) (Schema, error) {
	loader := NewLoader()

	if yamlPath != "" {
		if err := loader.LoadFromFile(yamlPath); err != nil {
			return Schema{}, err
		}
	}

	if envPath != "" {
		if err := loader.LoadFromEnvFile(envPath); err != nil {
			return Schema{}, err
		}
	}

	loader.LoadFromEnv()

	return loader.Schema(), nil
}
