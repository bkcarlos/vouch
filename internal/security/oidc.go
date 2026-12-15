package security

import (
	"crypto"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/subtle"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"math/big"
	"strings"
	"time"
)

const (
	OIDCSigningAlgRS256 = "RS256"
	defaultRSAKeyBits   = 2048
)

var (
	ErrInvalidJWT          = errors.New("invalid JWT")
	ErrUnsupportedJWTAlg   = errors.New("unsupported JWT algorithm")
	ErrUnknownSigningKey   = errors.New("unknown signing key")
	ErrInvalidJWTSignature = errors.New("invalid JWT signature")
	ErrExpiredJWT          = errors.New("JWT has expired")
)

// OIDCKeyPair holds an RSA signing keypair along with its JWK metadata and PEM representations.
type OIDCKeyPair struct {
	KID           string
	Algorithm     string
	PrivateKey    *rsa.PrivateKey
	PublicKey     *rsa.PublicKey
	PrivateKeyPEM string
	PublicKeyPEM  string
}

// JWK represents an RFC 7517 RSA public JSON Web Key.
type JWK struct {
	Kty string `json:"kty"`
	Use string `json:"use"`
	Alg string `json:"alg"`
	Kid string `json:"kid"`
	N   string `json:"n"`
	E   string `json:"e"`
}

// GenerateRSASigningKey generates a new 2048-bit RSA keypair for OIDC RS256 signing.
func GenerateRSASigningKey() (*OIDCKeyPair, error) {
	priv, err := rsa.GenerateKey(rand.Reader, defaultRSAKeyBits)
	if err != nil {
		return nil, fmt.Errorf("generate RSA key: %w", err)
	}
	return BuildOIDCKeyPair(priv)
}

// ParseRSAPrivateKeyPEM parses a PKCS#8 or PKCS#1 RSA private key from PEM format.
func ParseRSAPrivateKeyPEM(pemData string) (*OIDCKeyPair, error) {
	block, _ := pem.Decode([]byte(strings.TrimSpace(pemData)))
	if block == nil {
		return nil, errors.New("failed to decode PEM block")
	}

	var priv *rsa.PrivateKey
	switch block.Type {
	case "PRIVATE KEY":
		parsed, err := x509.ParsePKCS8PrivateKey(block.Bytes)
		if err != nil {
			return nil, fmt.Errorf("parse PKCS#8 private key: %w", err)
		}
		var ok bool
		priv, ok = parsed.(*rsa.PrivateKey)
		if !ok {
			return nil, errors.New("PKCS#8 private key is not RSA")
		}
	case "RSA PRIVATE KEY":
		var err error
		priv, err = x509.ParsePKCS1PrivateKey(block.Bytes)
		if err != nil {
			return nil, fmt.Errorf("parse PKCS#1 private key: %w", err)
		}
	default:
		return nil, fmt.Errorf("unsupported PEM block type %q", block.Type)
	}

	return BuildOIDCKeyPair(priv)
}

// ParseRSAPublicKeyPEM parses a PKIX or PKCS#1 RSA public key from PEM format.
func ParseRSAPublicKeyPEM(pemData string) (*rsa.PublicKey, error) {
	block, _ := pem.Decode([]byte(strings.TrimSpace(pemData)))
	if block == nil {
		return nil, errors.New("failed to decode public key PEM block")
	}
	switch block.Type {
	case "PUBLIC KEY":
		parsed, err := x509.ParsePKIXPublicKey(block.Bytes)
		if err != nil {
			return nil, fmt.Errorf("parse PKIX public key: %w", err)
		}
		pub, ok := parsed.(*rsa.PublicKey)
		if !ok {
			return nil, errors.New("PKIX public key is not RSA")
		}
		return pub, nil
	case "RSA PUBLIC KEY":
		return x509.ParsePKCS1PublicKey(block.Bytes)
	default:
		return nil, fmt.Errorf("unsupported public key PEM block type %q", block.Type)
	}
}

// BuildOIDCKeyPair constructs an OIDCKeyPair with PEM encodings and deterministic RFC 7638 thumbprint KID.
func BuildOIDCKeyPair(priv *rsa.PrivateKey) (*OIDCKeyPair, error) {
	if priv == nil {
		return nil, errors.New("nil RSA private key")
	}
	privDER, err := x509.MarshalPKCS8PrivateKey(priv)
	if err != nil {
		return nil, fmt.Errorf("marshal PKCS#8 private key: %w", err)
	}
	pubDER, err := x509.MarshalPKIXPublicKey(&priv.PublicKey)
	if err != nil {
		return nil, fmt.Errorf("marshal PKIX public key: %w", err)
	}

	privPEM := string(pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: privDER}))
	pubPEM := string(pem.EncodeToMemory(&pem.Block{Type: "PUBLIC KEY", Bytes: pubDER}))
	kid := ComputeRSAJWKThumbprint(&priv.PublicKey)

	return &OIDCKeyPair{
		KID:           kid,
		Algorithm:     OIDCSigningAlgRS256,
		PrivateKey:    priv,
		PublicKey:     &priv.PublicKey,
		PrivateKeyPEM: privPEM,
		PublicKeyPEM:  pubPEM,
	}, nil
}

// ComputeRSAJWKThumbprint computes the RFC 7638 SHA-256 JWK Thumbprint (base64url, truncated to 32 chars).
func ComputeRSAJWKThumbprint(pub *rsa.PublicKey) string {
	n := base64.RawURLEncoding.EncodeToString(pub.N.Bytes())
	e := base64.RawURLEncoding.EncodeToString(big.NewInt(int64(pub.E)).Bytes())
	// Canonical JSON lexicographical key order per RFC 7638 Section 3.2: e, kty, n
	canonical := fmt.Sprintf(`{"e":%q,"kty":"RSA","n":%q}`, e, n)
	sum := sha256.Sum256([]byte(canonical))
	return base64.RawURLEncoding.EncodeToString(sum[:24])
}

// PublicJWK returns the RFC 7517 public JWK representation for an RSA public key.
func PublicJWK(kid string, pub *rsa.PublicKey) JWK {
	return JWK{
		Kty: "RSA",
		Use: "sig",
		Alg: OIDCSigningAlgRS256,
		Kid: kid,
		N:   base64.RawURLEncoding.EncodeToString(pub.N.Bytes()),
		E:   base64.RawURLEncoding.EncodeToString(big.NewInt(int64(pub.E)).Bytes()),
	}
}

// ComputeAtHash computes the OIDC Core Section 3.1.3.6 at_hash claim for RS256 (left-most 128 bits of SHA-256).
func ComputeAtHash(accessToken string) string {
	sum := sha256.Sum256([]byte(accessToken))
	return base64.RawURLEncoding.EncodeToString(sum[:len(sum)/2])
}

// SignJWT signs a claims map into a compact RS256 JWS token.
func SignJWT(kp *OIDCKeyPair, claims map[string]any) (string, error) {
	if kp == nil || kp.PrivateKey == nil {
		return "", errors.New("missing signing key")
	}
	header := map[string]string{
		"alg": OIDCSigningAlgRS256,
		"typ": "JWT",
		"kid": kp.KID,
	}
	headerJSON, err := json.Marshal(header)
	if err != nil {
		return "", fmt.Errorf("marshal JWT header: %w", err)
	}
	payloadJSON, err := json.Marshal(claims)
	if err != nil {
		return "", fmt.Errorf("marshal JWT payload: %w", err)
	}

	signingInput := base64.RawURLEncoding.EncodeToString(headerJSON) + "." + base64.RawURLEncoding.EncodeToString(payloadJSON)
	digest := sha256.Sum256([]byte(signingInput))
	sig, err := rsa.SignPKCS1v15(rand.Reader, kp.PrivateKey, crypto.SHA256, digest[:])
	if err != nil {
		return "", fmt.Errorf("sign JWT: %w", err)
	}
	return signingInput + "." + base64.RawURLEncoding.EncodeToString(sig), nil
}

type jwtHeader struct {
	Alg string `json:"alg"`
	Typ string `json:"typ"`
	Kid string `json:"kid"`
}

// VerifyJWT verifies an RS256 compact JWS token against a map of kid -> *rsa.PublicKey.
// If allowExpired is true (e.g. for id_token_hint on end_session_endpoint), expiration is not enforced.
func VerifyJWT(token string, keys map[string]*rsa.PublicKey, allowExpired bool) (map[string]any, error) {
	parts := strings.Split(token, ".")
	if len(parts) != 3 {
		return nil, ErrInvalidJWT
	}

	headerBytes, err := base64.RawURLEncoding.DecodeString(parts[0])
	if err != nil {
		return nil, ErrInvalidJWT
	}
	var hdr jwtHeader
	if err := json.Unmarshal(headerBytes, &hdr); err != nil {
		return nil, ErrInvalidJWT
	}
	if hdr.Alg != OIDCSigningAlgRS256 {
		return nil, ErrUnsupportedJWTAlg
	}

	sigBytes, err := base64.RawURLEncoding.DecodeString(parts[2])
	if err != nil {
		return nil, ErrInvalidJWT
	}

	signingInput := parts[0] + "." + parts[1]
	digest := sha256.Sum256([]byte(signingInput))

	verified := false
	if hdr.Kid != "" {
		pub, ok := keys[hdr.Kid]
		if !ok || pub == nil {
			return nil, ErrUnknownSigningKey
		}
		if err := rsa.VerifyPKCS1v15(pub, crypto.SHA256, digest[:], sigBytes); err != nil {
			return nil, ErrInvalidJWTSignature
		}
		verified = true
	} else {
		for _, pub := range keys {
			if pub != nil && rsa.VerifyPKCS1v15(pub, crypto.SHA256, digest[:], sigBytes) == nil {
				verified = true
				break
			}
		}
		if !verified {
			return nil, ErrInvalidJWTSignature
		}
	}

	payloadBytes, err := base64.RawURLEncoding.DecodeString(parts[1])
	if err != nil {
		return nil, ErrInvalidJWT
	}
	var claims map[string]any
	if err := json.Unmarshal(payloadBytes, &claims); err != nil {
		return nil, ErrInvalidJWT
	}

	if !allowExpired {
		exp, ok := numericClaim(claims, "exp")
		if !ok || time.Now().Unix() > exp+30 {
			return nil, ErrExpiredJWT
		}
	}

	return claims, nil
}

func numericClaim(claims map[string]any, key string) (int64, bool) {
	v, ok := claims[key]
	if !ok {
		return 0, false
	}
	switch n := v.(type) {
	case float64:
		return int64(n), true
	case int64:
		return n, true
	case json.Number:
		i, err := n.Int64()
		return i, err == nil
	default:
		return 0, false
	}
}

// ConstantTimeEqualHash compares two hex/ASCII hash strings in constant time.
func ConstantTimeEqualHash(a, b string) bool {
	if len(a) == 0 || len(a) != len(b) {
		return false
	}
	return subtle.ConstantTimeCompare([]byte(a), []byte(b)) == 1
}
