package claims

import (
	"encoding/json"
	"errors"
	"reflect"
)

// TokenType represents the type of token (user, client, etc.)
type TokenType string

const (
	// TokenTypeUser represents a user token (e.g., from authorization code flow)
	TokenTypeUser TokenType = "user"

	// TokenTypeClient represents a client token (e.g., from client credentials flow)
	TokenTypeClient TokenType = "client"

	// TokenTypeUnknown represents an unknown token type
	TokenTypeUnknown TokenType = "unknown"
)

// Loader loads claims from a raw claims map into a typed struct.
type Loader[T any] struct {
	// discriminatorClaim is the claim used to identify token type
	discriminatorClaim string
	// discriminatorValues maps claim values to token types
	discriminatorValues map[string]TokenType
	// defaultType is used when no discriminator matches
	defaultType TokenType
}

// NewLoader creates a new claims loader for type T.
// T must embed BaseClaims or implement the Claims interface.
func NewLoader[T any]() *Loader[T] {
	return &Loader[T]{
		discriminatorValues: make(map[string]TokenType),
		defaultType:         TokenTypeUnknown,
	}
}

// WithDiscriminator sets the claim used to distinguish token types.
// For example: WithDiscriminator("token_type", map[string]TokenType{"user": TokenTypeUser, "client": TokenTypeClient})
func (l *Loader[T]) WithDiscriminator(claim string, values map[string]TokenType) *Loader[T] {
	l.discriminatorClaim = claim
	l.discriminatorValues = values
	return l
}

// WithDefaultType sets the default token type when no discriminator matches.
func (l *Loader[T]) WithDefaultType(t TokenType) *Loader[T] {
	l.defaultType = t
	return l
}

// LoadResult contains the loaded claims and detected token type.
type LoadResult[T any] struct {
	// Claims contains the typed claims struct
	Claims T
	// TokenType is the detected type of the token
	TokenType TokenType
	// Raw contains the original raw claims map
	Raw map[string]any
}

// Load parses raw claims into the typed struct T.
func (l *Loader[T]) Load(rawClaims map[string]any) (*LoadResult[T], error) {
	if rawClaims == nil {
		return nil, errors.New("claims: raw claims is nil")
	}

	// Marshal back to JSON and unmarshal into T
	data, err := json.Marshal(rawClaims)
	if err != nil {
		return nil, err
	}

	var claims T
	if err := json.Unmarshal(data, &claims); err != nil {
		return nil, err
	}

	// Try to set Extra field if it exists
	l.setExtraField(&claims, rawClaims)

	// Detect token type
	tokenType := l.detectTokenType(rawClaims)

	return &LoadResult[T]{
		Claims:    claims,
		TokenType: tokenType,
		Raw:       rawClaims,
	}, nil
}

// LoadFromJSON parses JSON bytes directly into the typed struct T.
func (l *Loader[T]) LoadFromJSON(data []byte) (*LoadResult[T], error) {
	var rawClaims map[string]any
	if err := json.Unmarshal(data, &rawClaims); err != nil {
		return nil, err
	}
	return l.Load(rawClaims)
}

// detectTokenType determines the token type based on the discriminator claim.
func (l *Loader[T]) detectTokenType(rawClaims map[string]any) TokenType {
	if l.discriminatorClaim == "" {
		return l.defaultType
	}

	value, ok := rawClaims[l.discriminatorClaim]
	if !ok {
		return l.defaultType
	}

	strValue, ok := value.(string)
	if !ok {
		return l.defaultType
	}

	if tokenType, exists := l.discriminatorValues[strValue]; exists {
		return tokenType
	}

	return l.defaultType
}

// setExtraField attempts to populate the Extra field with non-standard claims.
func (l *Loader[T]) setExtraField(claims *T, rawClaims map[string]any) {
	val := reflect.ValueOf(claims).Elem()
	if val.Kind() != reflect.Struct {
		return
	}

	// Find Extra field
	extraField := val.FieldByName("Extra")
	if !extraField.IsValid() || !extraField.CanSet() {
		// Try to find it in embedded struct
		for i := 0; i < val.NumField(); i++ {
			field := val.Field(i)
			if field.Kind() == reflect.Struct {
				extraField = field.FieldByName("Extra")
				if extraField.IsValid() && extraField.CanSet() {
					break
				}
			}
		}
	}

	if !extraField.IsValid() || !extraField.CanSet() {
		return
	}

	// Get all field names from the struct to exclude standard claims
	standardClaims := getStructJSONTags(val.Type())

	// Build extra map
	extra := make(map[string]any)
	for key, value := range rawClaims {
		if _, isStandard := standardClaims[key]; !isStandard {
			extra[key] = value
		}
	}

	if len(extra) > 0 {
		extraField.Set(reflect.ValueOf(extra))
	}
}

// getStructJSONTags returns all JSON tags from a struct type.
func getStructJSONTags(t reflect.Type) map[string]bool {
	tags := make(map[string]bool)

	for i := 0; i < t.NumField(); i++ {
		field := t.Field(i)

		// Handle embedded structs
		if field.Anonymous && field.Type.Kind() == reflect.Struct {
			for k, v := range getStructJSONTags(field.Type) {
				tags[k] = v
			}
			continue
		}

		tag := field.Tag.Get("json")
		if tag == "" || tag == "-" {
			continue
		}

		// Extract the name part (before comma)
		name := tag
		if idx := len(tag); idx > 0 {
			for i, c := range tag {
				if c == ',' {
					name = tag[:i]
					break
				}
			}
		}
		if name != "" && name != "-" {
			tags[name] = true
		}
	}

	return tags
}

// MustLoad is like Load but panics on error.
func (l *Loader[T]) MustLoad(rawClaims map[string]any) *LoadResult[T] {
	result, err := l.Load(rawClaims)
	if err != nil {
		panic(err)
	}
	return result
}
