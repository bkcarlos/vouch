package security

import (
	"crypto/rsa"
	"errors"
	"strings"
	"testing"
	"time"
)

func TestOIDCKeyPairAndJWTRoundTrip(t *testing.T) {
	kp, err := GenerateRSASigningKey()
	if err != nil {
		t.Fatalf("GenerateRSASigningKey failed: %v", err)
	}
	if kp.KID == "" || kp.Algorithm != OIDCSigningAlgRS256 {
		t.Fatalf("unexpected key metadata: kid=%q alg=%q", kp.KID, kp.Algorithm)
	}

	// PEM round-trip must produce identical KID.
	parsed, err := ParseRSAPrivateKeyPEM(kp.PrivateKeyPEM)
	if err != nil {
		t.Fatalf("ParseRSAPrivateKeyPEM failed: %v", err)
	}
	if parsed.KID != kp.KID {
		t.Fatalf("KID mismatch after PEM round-trip: got %q, want %q", parsed.KID, kp.KID)
	}

	pub, err := ParseRSAPublicKeyPEM(kp.PublicKeyPEM)
	if err != nil {
		t.Fatalf("ParseRSAPublicKeyPEM failed: %v", err)
	}
	if ComputeRSAJWKThumbprint(pub) != kp.KID {
		t.Fatalf("public key thumbprint mismatch")
	}

	jwk := PublicJWK(kp.KID, pub)
	if jwk.Kty != "RSA" || jwk.Use != "sig" || jwk.Alg != "RS256" || jwk.Kid != kp.KID || jwk.N == "" || jwk.E == "" {
		t.Fatalf("unexpected JWK: %+v", jwk)
	}

	now := time.Now().Unix()
	token, err := SignJWT(kp, map[string]any{
		"iss":                "https://auth.example.com",
		"sub":                "user-123",
		"aud":                "grafana",
		"iat":                now,
		"exp":                now + 3600,
		"nonce":              "nonce-abc",
		"preferred_username": "alice",
	})
	if err != nil {
		t.Fatalf("SignJWT failed: %v", err)
	}

	keys := map[string]*rsa.PublicKey{kp.KID: kp.PublicKey}
	claims, err := VerifyJWT(token, keys, false)
	if err != nil {
		t.Fatalf("VerifyJWT failed: %v", err)
	}
	if claims["sub"] != "user-123" || claims["nonce"] != "nonce-abc" {
		t.Fatalf("unexpected verified claims: %+v", claims)
	}

	// Tampering payload must fail verification.
	parts := strings.Split(token, ".")
	tampered := parts[0] + "." + parts[1] + "x." + parts[2]
	if _, err := VerifyJWT(tampered, keys, false); err == nil {
		t.Fatalf("expected tampered JWT to fail verification")
	}

	// Unknown kid must return ErrUnknownSigningKey.
	if _, err := VerifyJWT(token, map[string]*rsa.PublicKey{"other": kp.PublicKey}, false); !errors.Is(err, ErrUnknownSigningKey) {
		t.Fatalf("expected ErrUnknownSigningKey, got %v", err)
	}

	// Expired token must fail unless allowExpired is true (e.g. id_token_hint on logout).
	expiredTok, err := SignJWT(kp, map[string]any{
		"iss": "https://auth.example.com",
		"sub": "user-123",
		"aud": "grafana",
		"iat": now - 7200,
		"exp": now - 3600,
	})
	if err != nil {
		t.Fatalf("SignJWT expired failed: %v", err)
	}
	if _, err := VerifyJWT(expiredTok, keys, false); !errors.Is(err, ErrExpiredJWT) {
		t.Fatalf("expected ErrExpiredJWT, got %v", err)
	}
	if _, err := VerifyJWT(expiredTok, keys, true); err != nil {
		t.Fatalf("expected allowExpired=true to accept expired id_token_hint, got %v", err)
	}
}

func TestComputeAtHash(t *testing.T) {
	// Well-known RS256 at_hash test vector (left-most 128 bits of SHA-256).
	h := ComputeAtHash("jHkWjgUXMU1jiynFed4G")
	if h == "" || len(h) != 22 { // 16 bytes base64url raw = 22 chars
		t.Fatalf("unexpected at_hash: %q (len=%d)", h, len(h))
	}
}

func TestAccessTokenTypeHeader(t *testing.T) {
	kp, err := GenerateRSASigningKey()
	if err != nil {
		t.Fatalf("GenerateRSASigningKey failed: %v", err)
	}
	keys := map[string]*rsa.PublicKey{kp.KID: kp.PublicKey}
	now := time.Now().Unix()
	tok, err := SignJWTWithType(kp, JWTTypeAccessToken, map[string]any{"sub": "u", "exp": now + 60})
	if err != nil {
		t.Fatalf("SignJWTWithType failed: %v", err)
	}
	_, typ, err := VerifyJWTWithType(tok, keys, false)
	if err != nil || typ != JWTTypeAccessToken {
		t.Fatalf("typ = %q err=%v, want at+jwt", typ, err)
	}
	if NormalizeJWTType("application/AT+JWT") != JWTTypeAccessToken {
		t.Fatalf("NormalizeJWTType must strip application/ and lower-case")
	}
}

func TestPKCEValueValidation(t *testing.T) {
	if !IsValidPKCEValue(strings.Repeat("a", 43)) || !IsValidPKCEValue(strings.Repeat("Z9-._~", 10)) {
		t.Fatalf("expected valid PKCE values")
	}
	if IsValidPKCEValue(strings.Repeat("a", 42)) || IsValidPKCEValue(strings.Repeat("a", 129)) || IsValidPKCEValue(strings.Repeat("a", 42)+"+") {
		t.Fatalf("expected invalid PKCE values to be rejected")
	}
}

func TestPrivateKeyPEMSealing(t *testing.T) {
	kek := DeriveKeyEncryptionKey("correct horse battery staple")
	sealed, err := SealPrivateKeyPEM("-----BEGIN PRIVATE KEY-----\nabc\n-----END PRIVATE KEY-----\n", kek)
	if err != nil || !IsEncryptedPEM(sealed) {
		t.Fatalf("SealPrivateKeyPEM failed: %v (%q)", err, sealed)
	}
	plain, err := OpenPrivateKeyPEM(sealed, kek)
	if err != nil || !strings.Contains(plain, "abc") {
		t.Fatalf("OpenPrivateKeyPEM failed: %v", err)
	}
	if _, err := OpenPrivateKeyPEM(sealed, DeriveKeyEncryptionKey("wrong")); err == nil {
		t.Fatalf("expected decryption with wrong KEK to fail")
	}
	if _, err := OpenPrivateKeyPEM(sealed, nil); !errors.Is(err, ErrKeyEncryptionKeyRequired) {
		t.Fatalf("expected ErrKeyEncryptionKeyRequired, got %v", err)
	}
	if same, _ := SealPrivateKeyPEM("plain", nil); same != "plain" {
		t.Fatalf("without KEK the PEM must be stored unchanged")
	}
}
