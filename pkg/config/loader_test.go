package config

import (
	"os"
	"testing"
	"time"
)

func TestDefaultSchema(t *testing.T) {
	schema := DefaultSchema()

	if schema.Mode != "jwt_only" {
		t.Errorf("Mode = %q, want jwt_only", schema.Mode)
	}
	if schema.Kind != "user_or_client" {
		t.Errorf("Kind = %q, want user_or_client", schema.Kind)
	}
	if !schema.Cache.Enabled {
		t.Error("Cache.Enabled should be true by default")
	}
	if schema.Cache.MaxSize != 10000 {
		t.Errorf("Cache.MaxSize = %d, want 10000", schema.Cache.MaxSize)
	}
}

func TestLoader_LoadFromEnv(t *testing.T) {
	// Set environment variables
	os.Setenv("GOGUARDIAN_MODE", "opaque_only")
	os.Setenv("GOGUARDIAN_JWT_ISSUER", "https://test.example.com")
	os.Setenv("GOGUARDIAN_JWT_AUDIENCES", "api1,api2")
	os.Setenv("GOGUARDIAN_CACHE_ENABLED", "false")
	os.Setenv("GOGUARDIAN_CACHE_MAX_SIZE", "5000")
	os.Setenv("GOGUARDIAN_CACHE_TTL", "10m")
	defer func() {
		os.Unsetenv("GOGUARDIAN_MODE")
		os.Unsetenv("GOGUARDIAN_JWT_ISSUER")
		os.Unsetenv("GOGUARDIAN_JWT_AUDIENCES")
		os.Unsetenv("GOGUARDIAN_CACHE_ENABLED")
		os.Unsetenv("GOGUARDIAN_CACHE_MAX_SIZE")
		os.Unsetenv("GOGUARDIAN_CACHE_TTL")
	}()

	loader := NewLoader()
	loader.LoadFromEnv()
	schema := loader.Schema()

	if schema.Mode != "opaque_only" {
		t.Errorf("Mode = %q, want opaque_only", schema.Mode)
	}
	if schema.JWT.Issuer != "https://test.example.com" {
		t.Errorf("JWT.Issuer = %q, want https://test.example.com", schema.JWT.Issuer)
	}
	if len(schema.JWT.Audiences) != 2 || schema.JWT.Audiences[0] != "api1" {
		t.Errorf("JWT.Audiences = %v, want [api1 api2]", schema.JWT.Audiences)
	}
	if schema.Cache.Enabled {
		t.Error("Cache.Enabled should be false")
	}
	if schema.Cache.MaxSize != 5000 {
		t.Errorf("Cache.MaxSize = %d, want 5000", schema.Cache.MaxSize)
	}
	if schema.Cache.TTL != 10*time.Minute {
		t.Errorf("Cache.TTL = %v, want 10m", schema.Cache.TTL)
	}
}

func TestLoader_LoadFromYAML(t *testing.T) {
	yamlData := []byte(`
mode: jwt_or_opaque
kind: client_token
jwt:
  jwks_url: https://example.com/.well-known/jwks.json
  issuer: https://example.com/
  audiences:
    - my-api
cache:
  enabled: true
  max_size: 2000
`)

	loader := NewLoader()
	err := loader.LoadFromYAML(yamlData)
	if err != nil {
		t.Fatalf("LoadFromYAML error: %v", err)
	}

	schema := loader.Schema()

	if schema.Mode != "jwt_or_opaque" {
		t.Errorf("Mode = %q, want jwt_or_opaque", schema.Mode)
	}
	if schema.Kind != "client_token" {
		t.Errorf("Kind = %q, want client_token", schema.Kind)
	}
	if schema.JWT.JWKSURL != "https://example.com/.well-known/jwks.json" {
		t.Errorf("JWT.JWKSURL = %q", schema.JWT.JWKSURL)
	}
	if schema.Cache.MaxSize != 2000 {
		t.Errorf("Cache.MaxSize = %d, want 2000", schema.Cache.MaxSize)
	}
}

func TestLoad_EnvOverridesYAML(t *testing.T) {
	// Create a temp YAML file
	yamlContent := []byte(`
mode: jwt_only
cache:
  max_size: 1000
`)
	tmpFile, err := os.CreateTemp("", "config-*.yml")
	if err != nil {
		t.Fatal(err)
	}
	defer os.Remove(tmpFile.Name())

	if _, err := tmpFile.Write(yamlContent); err != nil {
		t.Fatal(err)
	}
	tmpFile.Close()

	// Set env to override
	os.Setenv("GOGUARDIAN_CACHE_MAX_SIZE", "9999")
	defer os.Unsetenv("GOGUARDIAN_CACHE_MAX_SIZE")

	schema, err := Load(tmpFile.Name())
	if err != nil {
		t.Fatalf("Load error: %v", err)
	}

	// ENV should override YAML
	if schema.Cache.MaxSize != 9999 {
		t.Errorf("Cache.MaxSize = %d, want 9999 (env override)", schema.Cache.MaxSize)
	}
}
