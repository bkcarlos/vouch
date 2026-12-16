package security

import (
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/base64"
	"encoding/hex"
	"math/big"
)

// GenerateSessionToken generates a 256-bit cryptographically secure Base64URL token.
func GenerateSessionToken() (string, error) {
	b := make([]byte, 32)
	if _, err := rand.Read(b); err != nil {
		return "", err
	}
	return base64.RawURLEncoding.EncodeToString(b), nil
}

// GeneratePrefixedToken generates a cryptographically secure hex token with a fixed prefix.
func GeneratePrefixedToken(prefix string, numBytes int) (string, error) {
	if numBytes < 16 {
		numBytes = 16
	}
	b := make([]byte, numBytes)
	if _, err := rand.Read(b); err != nil {
		return "", err
	}
	return prefix + hex.EncodeToString(b), nil
}

// GenerateMCPToken generates a prefixed MCP Bearer token (`vmcp_<hex>`).
func GenerateMCPToken() (string, error) {
	return GeneratePrefixedToken("vmcp_", 24)
}

// HashToken returns the lowercase hex SHA-256 digest of a raw token.
func HashToken(token string) string {
	sum := sha256.Sum256([]byte(token))
	return hex.EncodeToString(sum[:])
}

// IsValidPKCEValue reports whether s is a syntactically valid PKCE code_verifier / S256 code_challenge
// (RFC 7636 Section 4.1/4.2: 43-128 characters from the unreserved set [A-Z] / [a-z] / [0-9] / "-" / "." / "_" / "~").
func IsValidPKCEValue(s string) bool {
	if len(s) < 43 || len(s) > 128 {
		return false
	}
	for i := 0; i < len(s); i++ {
		c := s[i]
		switch {
		case c >= 'A' && c <= 'Z', c >= 'a' && c <= 'z', c >= '0' && c <= '9', c == '-', c == '.', c == '_', c == '~':
		default:
			return false
		}
	}
	return true
}

// VerifyPKCES256 verifies a PKCE S256 code_verifier against code_challenge in constant time.
func VerifyPKCES256(codeVerifier, codeChallenge string) bool {
	if len(codeVerifier) < 43 || len(codeVerifier) > 128 || codeChallenge == "" {
		return false
	}
	sum := sha256.Sum256([]byte(codeVerifier))
	computed := base64.RawURLEncoding.EncodeToString(sum[:])
	if len(computed) != len(codeChallenge) {
		return false
	}
	return subtle.ConstantTimeCompare([]byte(computed), []byte(codeChallenge)) == 1
}

// GenerateRandomPassword creates a high-entropy ASCII password for initial admin bootstrap.
func GenerateRandomPassword(length int) (string, error) {
	const charset = "ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz23456789!@#$%^&*"
	if length < 16 {
		length = 16
	}
	out := make([]byte, length)
	max := big.NewInt(int64(len(charset)))
	for i := 0; i < length; i++ {
		n, err := rand.Int(rand.Reader, max)
		if err != nil {
			return "", err
		}
		out[i] = charset[n.Int64()]
	}
	return string(out), nil
}
