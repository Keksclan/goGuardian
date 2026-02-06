// Example: Claims Management System
//
// This example demonstrates how to use the pkg/claims package for flexible
// JWT claims management. It covers:
//
//   1. Loading standard JWT claims (RFC 7519) using BaseClaims
//   2. Creating custom claims structs with embedded BaseClaims
//   3. Using the Registry for automatic token type detection
//   4. Building custom discriminators for token routing
//
// Run this example:
//
//	go run examples/claims/main.go
package main

import (
	"encoding/json"
	"fmt"
	"log"
	"time"

	"github.com/keksclan/goGuardian/pkg/claims"
)

// =============================================================================
// CUSTOM CLAIMS STRUCT DEFINITION
// =============================================================================

// CustomUserClaims demonstrates how to create custom claims structs
// by embedding BaseClaims and adding your own fields.
//
// Steps to create your own claims struct:
//  1. Embed claims.BaseClaims to get all standard JWT claims
//  2. Add your custom fields with json tags
//  3. Optionally add helper methods for common operations
type CustomUserClaims struct {
	// BaseClaims provides: Subject, Issuer, Audience, ExpiresAt, NotBefore, IssuedAt, JWTID, Extra
	claims.BaseClaims

	// Standard OIDC claims (OpenID Connect)
	Email string `json:"email,omitempty"`
	Name  string `json:"name,omitempty"`

	// Custom application-specific claims
	// These are claims your application adds to tokens
	Department  string   `json:"department,omitempty"`
	Roles       []string `json:"roles,omitempty"`
	Permissions []string `json:"permissions,omitempty"`
}

// HasPermission checks if user has a specific permission.
// This is a helper method that makes permission checks easy and readable.
//
// Usage:
//
//	if user.HasPermission("write:users") {
//	    // allow write access
//	}
func (c *CustomUserClaims) HasPermission(perm string) bool {
	for _, p := range c.Permissions {
		if p == perm {
			return true
		}
	}
	return false
}

// HasRole checks if user has a specific role.
//
// Usage:
//
//	if user.HasRole("admin") {
//	    // show admin dashboard
//	}
func (c *CustomUserClaims) HasRole(role string) bool {
	for _, r := range c.Roles {
		if r == role {
			return true
		}
	}
	return false
}

// GetDisplayName returns the best available display name.
func (c *CustomUserClaims) GetDisplayName() string {
	if c.Name != "" {
		return c.Name
	}
	if c.Email != "" {
		return c.Email
	}
	return c.Subject
}

func main() {
	fmt.Println("=== Claims Management System Examples ===")
	fmt.Println()

	// Example 1: Basic usage with standard claims
	fmt.Println("━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━")
	fmt.Println("Example 1: Loading BaseClaims with generic Loader")
	fmt.Println("━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━")
	example1()

	// Example 2: Custom claims struct
	fmt.Println()
	fmt.Println("━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━")
	fmt.Println("Example 2: Loading custom claims struct")
	fmt.Println("━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━")
	example2()

	// Example 3: Automatic token type detection with Registry
	fmt.Println()
	fmt.Println("━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━")
	fmt.Println("Example 3: Using Registry for automatic token type detection")
	fmt.Println("━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━")
	example3()

	// Example 4: Custom discriminators
	fmt.Println()
	fmt.Println("━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━")
	fmt.Println("Example 4: Custom discriminator based on claims")
	fmt.Println("━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━")
	example4()

	// Example 5: Validation helpers
	fmt.Println()
	fmt.Println("━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━")
	fmt.Println("Example 5: Using validation helpers")
	fmt.Println("━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━")
	example5()
}

// =============================================================================
// EXAMPLE 1: Basic BaseClaims Loading
// =============================================================================
//
// This example shows the simplest way to load JWT claims.
// Use this when you only need standard JWT claims (sub, iss, aud, exp, etc.)
func example1() {
	// Simulated raw claims from a decoded JWT
	// In real usage, this would come from goguardian.FromContext(ctx).Claims
	rawClaims := map[string]any{
		"sub":          "user-123",                        // Subject (required)
		"iss":          "https://auth.example.com",        // Issuer
		"aud":          []any{"api-server", "web-client"}, // Audience (can be string or array)
		"exp":          1738857600,                        // Expiration (Unix timestamp)
		"iat":          1738854000,                        // Issued at
		"jti":          "unique-token-id-abc",             // JWT ID
		"custom_claim": "some_value",                      // Non-standard claim
	}

	// Step 1: Create a Loader for BaseClaims
	// The Loader is a generic type that can load any claims struct
	loader := claims.NewLoader[claims.BaseClaims]()

	// Step 2: Load the claims
	result, err := loader.Load(rawClaims)
	if err != nil {
		log.Fatal(err)
	}

	// Step 3: Access the claims
	fmt.Println()
	fmt.Println("Standard claims (via getters):")
	fmt.Printf("  GetSubject():   %s\n", result.Claims.GetSubject())
	fmt.Printf("  GetIssuer():    %s\n", result.Claims.GetIssuer())
	fmt.Printf("  GetAudience():  %v\n", result.Claims.GetAudience())
	fmt.Printf("  GetJWTID():     %s\n", result.Claims.GetJWTID())

	// Access time-based claims
	if exp := result.Claims.GetExpiresAt(); exp != nil {
		fmt.Printf("  GetExpiresAt(): %s\n", exp.Format(time.RFC3339))
	}

	// Access non-standard claims via Extra
	fmt.Println()
	fmt.Println("Extra claims (non-standard):")
	fmt.Printf("  Extra map: %v\n", result.Claims.Extra)
	if val, ok := result.Claims.GetExtraString("custom_claim"); ok {
		fmt.Printf("  custom_claim: %s\n", val)
	}

	// The result also contains:
	fmt.Println()
	fmt.Printf("TokenType: %s\n", result.TokenType) // TokenTypeUnknown (no discriminator set)
	fmt.Printf("Raw claims preserved: %v\n", result.Raw != nil)
}

// =============================================================================
// EXAMPLE 2: Custom Claims Struct
// =============================================================================
//
// This example shows how to load claims into your own struct.
// Use this when your JWT contains custom claims specific to your application.
func example2() {
	// Simulated raw claims with custom fields
	rawClaims := map[string]any{
		"sub":         "user-456",
		"iss":         "https://auth.example.com",
		"exp":         time.Now().Add(1 * time.Hour).Unix(),
		"email":       "john.doe@example.com",
		"name":        "John Doe",
		"department":  "Engineering",
		"roles":       []any{"admin", "developer"},
		"permissions": []any{"read:users", "write:users", "delete:users"},
	}

	// Create a Loader for your custom claims struct
	loader := claims.NewLoader[CustomUserClaims]()

	// Load the claims - the loader will:
	// 1. Unmarshal all known fields into the struct
	// 2. Put unknown fields into Extra
	result, err := loader.Load(rawClaims)
	if err != nil {
		log.Fatal(err)
	}

	// Access both inherited (BaseClaims) and custom fields
	fmt.Println()
	fmt.Println("Inherited BaseClaims fields:")
	fmt.Printf("  Subject:   %s\n", result.Claims.Subject)
	fmt.Printf("  Issuer:    %s\n", result.Claims.Issuer)

	fmt.Println()
	fmt.Println("Custom fields:")
	fmt.Printf("  Email:      %s\n", result.Claims.Email)
	fmt.Printf("  Name:       %s\n", result.Claims.Name)
	fmt.Printf("  Department: %s\n", result.Claims.Department)
	fmt.Printf("  Roles:      %v\n", result.Claims.Roles)
	fmt.Printf("  Permissions: %v\n", result.Claims.Permissions)

	// Use helper methods
	fmt.Println()
	fmt.Println("Using helper methods:")
	fmt.Printf("  HasPermission('write:users'): %v\n", result.Claims.HasPermission("write:users"))
	fmt.Printf("  HasPermission('delete:all'):  %v\n", result.Claims.HasPermission("delete:all"))
	fmt.Printf("  HasRole('admin'):             %v\n", result.Claims.HasRole("admin"))
	fmt.Printf("  GetDisplayName():             %s\n", result.Claims.GetDisplayName())
}

// =============================================================================
// EXAMPLE 3: Registry with Automatic Type Detection
// =============================================================================
//
// This example shows how to automatically detect token types (User vs Client)
// and load them into the appropriate claims struct.
//
// Use this when your API accepts multiple token types:
// - User tokens from authorization code flow (have email, name, etc.)
// - Client tokens from client credentials flow (have client_id, no user info)
func example3() {
	// Create default registry - it comes pre-configured with:
	// - UserClaims (priority 50): for tokens with email/name claims
	// - ClientClaims (priority 100): for tokens with client_id and no user claims
	// - BaseClaims (priority 0): fallback for any token
	registry := claims.DefaultRegistry()

	fmt.Println()
	fmt.Println("Registered types:", registry.GetRegisteredTypes())

	// -------------------------------------------------------------------------
	// User Token - from authorization code flow
	// -------------------------------------------------------------------------
	userToken := map[string]any{
		"sub":                "user-789",
		"iss":                "https://auth.example.com",
		"exp":                time.Now().Add(1 * time.Hour).Unix(),
		"email":              "jane@example.com",
		"name":               "Jane Smith",
		"preferred_username": "janesmith",
		"scope":              "openid profile email",
		"roles":              []any{"user", "premium"},
	}

	fmt.Println()
	fmt.Println("Loading user token...")
	userResult, err := registry.Load(userToken)
	if err != nil {
		log.Fatal(err)
	}

	fmt.Printf("  Detected TypeName: %s\n", userResult.TypeName)
	fmt.Printf("  TokenType: %s\n", userResult.TokenType)

	// Type-assert to access UserClaims specific fields
	if user, ok := userResult.Claims.(*claims.UserClaims); ok {
		fmt.Println()
		fmt.Println("  UserClaims fields:")
		fmt.Printf("    GetDisplayName(): %s\n", user.GetDisplayName())
		fmt.Printf("    Email:            %s\n", user.Email)
		fmt.Printf("    PreferredName:    %s\n", user.PreferredName)
		fmt.Printf("    GetScopes():      %v\n", user.GetScopes())
		fmt.Printf("    HasScope('email'): %v\n", user.HasScope("email"))
		fmt.Printf("    Roles:            %v\n", user.Roles)
		fmt.Printf("    HasRole('premium'): %v\n", user.HasRole("premium"))
	}

	// -------------------------------------------------------------------------
	// Client Token - from client credentials flow
	// -------------------------------------------------------------------------
	clientToken := map[string]any{
		"sub":       "service-account-backend",
		"iss":       "https://auth.example.com",
		"exp":       time.Now().Add(1 * time.Hour).Unix(),
		"client_id": "backend-service",
		"scope":     "api:read api:write",
	}

	fmt.Println()
	fmt.Println("Loading client token...")
	clientResult, err := registry.Load(clientToken)
	if err != nil {
		log.Fatal(err)
	}

	fmt.Printf("  Detected TypeName: %s\n", clientResult.TypeName)
	fmt.Printf("  TokenType: %s\n", clientResult.TokenType)

	// Type-assert to access ClientClaims specific fields
	if client, ok := clientResult.Claims.(*claims.ClientClaims); ok {
		fmt.Println()
		fmt.Println("  ClientClaims fields:")
		fmt.Printf("    GetClientID():    %s\n", client.GetClientID())
		fmt.Printf("    GetScopes():      %v\n", client.GetScopes())
		fmt.Printf("    HasScope('api:read'): %v\n", client.HasScope("api:read"))
	}
}

// =============================================================================
// EXAMPLE 4: Custom Discriminators
// =============================================================================
//
// This example shows how to build a custom registry with your own
// discriminator logic for routing tokens to different claims types.
//
// Use this when you have multiple token types with custom detection logic,
// e.g., distinguishing between service tokens, admin tokens, user tokens.
func example4() {
	// Create a new empty registry
	registry := claims.NewRegistry()

	// -------------------------------------------------------------------------
	// Define custom claims types
	// -------------------------------------------------------------------------

	// ServiceClaims for service-to-service tokens
	type ServiceClaims struct {
		claims.BaseClaims
		ServiceName string   `json:"service_name"`
		Permissions []string `json:"permissions"`
	}

	// AdminClaims for administrator tokens
	type AdminClaims struct {
		claims.BaseClaims
		AdminLevel int      `json:"admin_level"`
		Regions    []string `json:"regions"`
	}

	// -------------------------------------------------------------------------
	// Register service token type
	// -------------------------------------------------------------------------
	registry.Register(
		"service",                   // Name for this type
		claims.TokenType("service"), // Custom token type
		func(raw map[string]any) (any, error) { // Factory function
			data, _ := json.Marshal(raw)
			var c ServiceClaims
			if err := json.Unmarshal(data, &c); err != nil {
				return nil, err
			}
			return &c, nil
		},
		claims.HasClaimValue("token_type", "service"), // Discriminator: token_type == "service"
		100,                                           // Priority (higher = checked first)
	)

	// -------------------------------------------------------------------------
	// Register admin token type
	// -------------------------------------------------------------------------
	registry.Register(
		"admin",
		claims.TokenType("admin"),
		func(raw map[string]any) (any, error) {
			data, _ := json.Marshal(raw)
			var c AdminClaims
			if err := json.Unmarshal(data, &c); err != nil {
				return nil, err
			}
			return &c, nil
		},
		// Complex discriminator: token_type == "admin" AND admin_level exists
		claims.And(
			claims.HasClaimValue("token_type", "admin"),
			claims.HasClaim("admin_level"),
		),
		100,
	)

	// -------------------------------------------------------------------------
	// Register fallback (no discriminator)
	// -------------------------------------------------------------------------
	registry.Register(
		"base",
		claims.TokenTypeUnknown,
		claims.NewBaseClaimsFactory(),
		nil, // No discriminator = fallback
		0,   // Lowest priority
	)

	fmt.Println()
	fmt.Println("Registered types:", registry.GetRegisteredTypes())

	// -------------------------------------------------------------------------
	// Test with service token
	// -------------------------------------------------------------------------
	serviceToken := map[string]any{
		"sub":          "svc-123",
		"iss":          "https://auth.example.com",
		"token_type":   "service",
		"service_name": "payment-service",
		"permissions":  []any{"process_payments", "refund", "view_transactions"},
	}

	fmt.Println()
	fmt.Println("Loading service token...")
	result, _ := registry.Load(serviceToken)
	fmt.Printf("  Detected type: %s (name: %s)\n", result.TokenType, result.TypeName)
	if svc, ok := result.Claims.(*ServiceClaims); ok {
		fmt.Printf("  ServiceName:  %s\n", svc.ServiceName)
		fmt.Printf("  Permissions:  %v\n", svc.Permissions)
	}

	// -------------------------------------------------------------------------
	// Test with admin token
	// -------------------------------------------------------------------------
	adminToken := map[string]any{
		"sub":         "admin-456",
		"iss":         "https://auth.example.com",
		"token_type":  "admin",
		"admin_level": 3,
		"regions":     []any{"EU", "US", "APAC"},
	}

	fmt.Println()
	fmt.Println("Loading admin token...")
	result2, _ := registry.Load(adminToken)
	fmt.Printf("  Detected type: %s (name: %s)\n", result2.TokenType, result2.TypeName)
	if admin, ok := result2.Claims.(*AdminClaims); ok {
		fmt.Printf("  AdminLevel:   %d\n", admin.AdminLevel)
		fmt.Printf("  Regions:      %v\n", admin.Regions)
	}

	// -------------------------------------------------------------------------
	// Test with unknown token (falls back to base)
	// -------------------------------------------------------------------------
	unknownToken := map[string]any{
		"sub": "unknown-789",
		"iss": "https://auth.example.com",
	}

	fmt.Println()
	fmt.Println("Loading unknown token...")
	result3, _ := registry.Load(unknownToken)
	fmt.Printf("  Detected type: %s (name: %s)\n", result3.TokenType, result3.TypeName)
}

// =============================================================================
// EXAMPLE 5: Validation Helpers
// =============================================================================
//
// This example demonstrates the validation helper methods available on BaseClaims.
func example5() {
	loader := claims.NewLoader[claims.BaseClaims]()

	// -------------------------------------------------------------------------
	// Valid token (not expired, not-before passed)
	// -------------------------------------------------------------------------
	validClaims := map[string]any{
		"sub": "user-123",
		"exp": time.Now().Add(1 * time.Hour).Unix(),    // Expires in 1 hour
		"nbf": time.Now().Add(-1 * time.Minute).Unix(), // Valid since 1 minute ago
		"iat": time.Now().Add(-5 * time.Minute).Unix(), // Issued 5 minutes ago
	}

	result, _ := loader.Load(validClaims)

	fmt.Println()
	fmt.Println("Valid token:")
	fmt.Printf("  IsExpired(0):        %v\n", result.Claims.IsExpired(0))
	fmt.Printf("  IsExpired(1h):       %v\n", result.Claims.IsExpired(time.Hour)) // Still valid with skew
	fmt.Printf("  IsNotYetValid(0):    %v\n", result.Claims.IsNotYetValid(0))

	// -------------------------------------------------------------------------
	// Expired token
	// -------------------------------------------------------------------------
	expiredClaims := map[string]any{
		"sub": "user-456",
		"exp": time.Now().Add(-1 * time.Hour).Unix(), // Expired 1 hour ago
	}

	result2, _ := loader.Load(expiredClaims)

	fmt.Println()
	fmt.Println("Expired token:")
	fmt.Printf("  IsExpired(0):        %v\n", result2.Claims.IsExpired(0))
	fmt.Printf("  IsExpired(30m):      %v\n", result2.Claims.IsExpired(30*time.Minute)) // Still expired
	fmt.Printf("  IsExpired(2h):       %v\n", result2.Claims.IsExpired(2*time.Hour))    // Within clock skew

	// -------------------------------------------------------------------------
	// Not-yet-valid token
	// -------------------------------------------------------------------------
	futureClaims := map[string]any{
		"sub": "user-789",
		"nbf": time.Now().Add(30 * time.Minute).Unix(), // Valid in 30 minutes
		"exp": time.Now().Add(2 * time.Hour).Unix(),
	}

	result3, _ := loader.Load(futureClaims)

	fmt.Println()
	fmt.Println("Not-yet-valid token:")
	fmt.Printf("  IsNotYetValid(0):    %v\n", result3.Claims.IsNotYetValid(0))
	fmt.Printf("  IsNotYetValid(1h):   %v\n", result3.Claims.IsNotYetValid(time.Hour)) // Within skew, valid
}
