package jwt

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"time"

	"github.com/golang-jwt/jwt/v5"

	"github.com/keksclan/goGuardian/pkg/log"
)

// Validator validates JWT tokens.
type Validator struct {
	provider    *Provider
	config      Config
	allowedAlgs map[string]bool
}

// NewValidator creates a new JWT validator.
func NewValidator(provider *Provider, cfg Config) *Validator {
	algs := make(map[string]bool, len(cfg.AllowedAlgs))
	for _, alg := range cfg.AllowedAlgs {
		algs[alg] = true
	}
	return &Validator{
		provider:    provider,
		config:      cfg,
		allowedAlgs: algs,
	}
}

// devLog logs a message if DevMode is enabled
func (v *Validator) devLog(msg string, fields ...log.Field) {
	if v.config.DevMode && v.config.Logger != nil {
		v.config.Logger.Debug(msg, fields...)
	}
}

// decodeJWTPayload decodes the payload part of a JWT for logging
func decodeJWTPayload(tokenStr string) map[string]any {
	parts := strings.Split(tokenStr, ".")
	if len(parts) != 3 {
		return nil
	}
	payload, err := base64.RawURLEncoding.DecodeString(parts[1])
	if err != nil {
		return nil
	}
	var claims map[string]any
	if err := json.Unmarshal(payload, &claims); err != nil {
		return nil
	}
	return claims
}

// ValidationResult holds the result of JWT validation.
type ValidationResult struct {
	Subject   string
	Issuer    string
	Audience  []string
	Scopes    []string
	ExpiresAt int64
	Claims    map[string]any
}

// Validate validates a JWT token.
func (v *Validator) Validate(ctx context.Context, tokenStr string) (*ValidationResult, error) {
	v.devLog("[DevMode][JWT] Starting JWT validation")

	// DevMode: Log decoded payload before validation
	if v.config.DevMode {
		if payload := decodeJWTPayload(tokenStr); payload != nil {
			v.devLog("[DevMode][JWT] Token payload (decoded)", log.Any("claims", payload))
		}
	}

	// Parse the token without validation first to get the header
	parser := jwt.NewParser(jwt.WithoutClaimsValidation())
	token, _, err := parser.ParseUnverified(tokenStr, &Claims{})
	if err != nil {
		v.devLog("[DevMode][JWT] FAILED: Token parsing error", log.String("error", err.Error()))
		return nil, errors.New("failed to parse token")
	}

	// Check algorithm
	alg := token.Method.Alg()
	v.devLog("[DevMode][JWT] Token algorithm", log.String("alg", alg), log.Any("allowed_algs", v.config.AllowedAlgs))
	if !v.allowedAlgs[alg] {
		v.devLog("[DevMode][JWT] FAILED: Algorithm not allowed", log.String("alg", alg))
		return nil, errors.New("algorithm not allowed: " + alg)
	}
	v.devLog("[DevMode][JWT] ✓ Algorithm check passed")

	// Get kid from header
	kid, ok := token.Header["kid"].(string)
	if !ok {
		v.devLog("[DevMode][JWT] FAILED: Missing kid in token header", log.Any("header", token.Header))
		return nil, errors.New("missing kid in token header")
	}
	v.devLog("[DevMode][JWT] Token header", log.String("kid", kid), log.Any("header", token.Header))

	// Get the key
	v.devLog("[DevMode][JWT] Fetching public key for kid", log.String("kid", kid))
	key, err := v.provider.Key(ctx, kid)
	if err != nil {
		v.devLog("[DevMode][JWT] FAILED: Could not get key", log.String("kid", kid), log.String("error", err.Error()))
		return nil, err
	}
	v.devLog("[DevMode][JWT] ✓ Public key found for kid", log.String("kid", kid))

	// Parse and validate the token with the key
	claims := &Claims{}
	token, err = jwt.ParseWithClaims(tokenStr, claims, func(t *jwt.Token) (any, error) {
		return key, nil
	}, jwt.WithValidMethods(v.config.AllowedAlgs))
	if err != nil {
		v.devLog("[DevMode][JWT] FAILED: Signature verification failed", log.String("error", err.Error()))
		return nil, err
	}
	v.devLog("[DevMode][JWT] ✓ Signature verification passed")

	if !token.Valid {
		v.devLog("[DevMode][JWT] FAILED: Token marked as invalid")
		return nil, errors.New("invalid token")
	}

	// Validate issuer
	v.devLog("[DevMode][JWT] Checking issuer",
		log.String("token_issuer", claims.Issuer),
		log.String("expected_issuer", v.config.Issuer))
	if !claims.ValidateIssuer(v.config.Issuer) {
		v.devLog("[DevMode][JWT] FAILED: Invalid issuer",
			log.String("got", claims.Issuer),
			log.String("expected", v.config.Issuer))
		return nil, errors.New("invalid issuer")
	}
	v.devLog("[DevMode][JWT] ✓ Issuer check passed")

	// Validate audience
	v.devLog("[DevMode][JWT] Checking audience",
		log.Any("token_audiences", claims.Audience),
		log.Any("expected_audiences", v.config.Audiences))
	if !claims.ValidateAudience(v.config.Audiences) {
		v.devLog("[DevMode][JWT] FAILED: Invalid audience",
			log.Any("got", claims.Audience),
			log.Any("expected", v.config.Audiences))
		return nil, errors.New("invalid audience")
	}
	v.devLog("[DevMode][JWT] ✓ Audience check passed")

	// Validate expiration with clock skew
	var expTime string
	if claims.ExpiresAt != nil {
		expTime = claims.ExpiresAt.Time.Format(time.RFC3339)
	}
	v.devLog("[DevMode][JWT] Checking expiration",
		log.String("expires_at", expTime),
		log.String("now", time.Now().Format(time.RFC3339)),
		log.Duration("clock_skew", v.config.ClockSkew))
	// Security: reject tokens without expiration if configured (default: true)
	if claims.ExpiresAt == nil && v.config.RequireExpiresAt {
		v.devLog("[DevMode][JWT] FAILED: Token missing expiration claim (exp)")
		return nil, errors.New("token missing expiration claim")
	}
	if claims.IsExpired(v.config.ClockSkew) {
		v.devLog("[DevMode][JWT] FAILED: Token expired", log.String("expires_at", expTime))
		return nil, errors.New("token expired")
	}
	v.devLog("[DevMode][JWT] ✓ Expiration check passed")

	// Validate not before with clock skew
	var nbfTime string
	if claims.NotBefore != nil {
		nbfTime = claims.NotBefore.Time.Format(time.RFC3339)
	}
	if claims.IsNotYetValid(v.config.ClockSkew) {
		v.devLog("[DevMode][JWT] FAILED: Token not yet valid", log.String("not_before", nbfTime))
		return nil, errors.New("token not yet valid")
	}
	if nbfTime != "" {
		v.devLog("[DevMode][JWT] ✓ Not-before check passed")
	}

	// Check required claims
	for _, required := range v.config.RequiredClaims {
		if !hasRequiredClaim(claims, required) {
			v.devLog("[DevMode][JWT] FAILED: Missing required claim", log.String("claim", required))
			return nil, errors.New("missing required claim: " + required)
		}
	}
	if len(v.config.RequiredClaims) > 0 {
		v.devLog("[DevMode][JWT] ✓ Required claims check passed", log.Any("required", v.config.RequiredClaims))
	}

	var expiresAt int64
	if claims.ExpiresAt != nil {
		expiresAt = claims.ExpiresAt.Time.Unix()
	}

	result := &ValidationResult{
		Subject:   claims.Subject,
		Issuer:    claims.Issuer,
		Audience:  claims.Audience,
		Scopes:    claims.GetScopes(),
		ExpiresAt: expiresAt,
		Claims:    getAllClaims(token),
	}

	v.devLog("[DevMode][JWT] ✓ ALL CHECKS PASSED - Token is valid",
		log.String("subject", result.Subject),
		log.String("issuer", result.Issuer),
		log.Any("audience", result.Audience),
		log.Any("scopes", result.Scopes))

	return result, nil
}

// formatAllowedAlgs formats allowed algorithms for logging
func formatAllowedAlgs(algs map[string]bool) string {
	var result []string
	for alg := range algs {
		result = append(result, alg)
	}
	return fmt.Sprintf("%v", result)
}

func hasRequiredClaim(claims *Claims, name string) bool {
	switch name {
	case "sub":
		return claims.Subject != ""
	case "iss":
		return claims.Issuer != ""
	case "aud":
		return len(claims.Audience) > 0
	case "exp":
		return claims.ExpiresAt != nil
	case "nbf":
		return claims.NotBefore != nil
	case "iat":
		return claims.IssuedAt != nil
	case "jti":
		return claims.ID != ""
	default:
		return false
	}
}

func getAllClaims(token *jwt.Token) map[string]any {
	if mapClaims, ok := token.Claims.(jwt.MapClaims); ok {
		result := make(map[string]any, len(mapClaims))
		for k, v := range mapClaims {
			result[k] = v
		}
		return result
	}
	// Fallback 1: decode raw token payload (works when using custom Claims type)
	if token != nil && token.Raw != "" {
		parts := strings.Split(token.Raw, ".")
		if len(parts) == 3 {
			if payload, err := base64.RawURLEncoding.DecodeString(parts[1]); err == nil {
				var claims map[string]any
				if err := json.Unmarshal(payload, &claims); err == nil {
					return claims
				}
			}
		}
	}
	// Fallback 2: best‑effort map from our custom Claims struct
	if c, ok := token.Claims.(*Claims); ok && c != nil {
		m := map[string]any{}
		if c.Subject != "" {
			m["sub"] = c.Subject
		}
		if c.Issuer != "" {
			m["iss"] = c.Issuer
		}
		if len(c.Audience) > 0 {
			m["aud"] = c.Audience
		}
		if len(c.Scopes) > 0 {
			m["scopes"] = c.Scopes
		}
		if strings.TrimSpace(c.Scope) != "" {
			m["scope"] = c.Scope
		}
		return m
	}
	return nil
}

// ValidateWithClock validates with a custom time source (for testing).
func (v *Validator) ValidateWithClock(ctx context.Context, tokenStr string, now time.Time) (*ValidationResult, error) {
	// For testing purposes - implementation would need jwt library support
	return v.Validate(ctx, tokenStr)
}
