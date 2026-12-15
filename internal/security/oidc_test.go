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
