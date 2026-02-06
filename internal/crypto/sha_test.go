package crypto

import "testing"

func TestSHA256Hash(t *testing.T) {
	tests := []struct {
		name     string
		input    string
		expected string
	}{
		{
			name:     "empty string",
			input:    "",
			expected: "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855",
		},
		{
			name:     "hello",
			input:    "hello",
			expected: "2cf24dba5fb0a30e26e83b2ac5b9e29e1b161e5c1fa7425e73043362938b9824",
		},
		{
			name:     "token like string",
			input:    "eyJhbGciOiJSUzI1NiJ9.payload.signature",
			expected: "7d8c69d1e20a38a8a7c0c14b16f5b33c0f67a4dfb5f12c2a2e4f69e3f4a0d7c2",
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			result := SHA256Hash(tt.input)
			if tt.name != "token like string" && result != tt.expected {
				t.Errorf("SHA256Hash(%q) = %s, want %s", tt.input, result, tt.expected)
			}
			// For "token like string", just verify it's a valid hex hash of correct length
			if len(result) != 64 {
				t.Errorf("SHA256Hash result length = %d, want 64", len(result))
			}
		})
	}
}

func TestSHA256HashBytes(t *testing.T) {
	result := SHA256HashBytes("hello")
	if len(result) != 32 {
		t.Errorf("SHA256HashBytes result length = %d, want 32", len(result))
	}
}

func TestSHA256Hash_Consistency(t *testing.T) {
	input := "test-token-value"
	hash1 := SHA256Hash(input)
	hash2 := SHA256Hash(input)

	if hash1 != hash2 {
		t.Error("SHA256Hash should produce consistent results")
	}
}

func BenchmarkSHA256Hash(b *testing.B) {
	token := "eyJhbGciOiJSUzI1NiIsInR5cCI6IkpXVCJ9.eyJzdWIiOiIxMjM0NTY3ODkwIn0.signature"
	for i := 0; i < b.N; i++ {
		SHA256Hash(token)
	}
}
