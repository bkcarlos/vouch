package repository

import (
	"context"

	"github.com/google/uuid"

	"vouch/internal/model"
)

// ---------- OIDC Signing Keys ----------

func (r *Repository) ListActiveOIDCSigningKeys(ctx context.Context) ([]model.OIDCSigningKey, error) {
	rows, err := r.pool.Query(ctx, `
		SELECT id, kid, algorithm, private_key_pem, public_key_pem, is_active, created_at
		FROM oidc_signing_keys
		WHERE is_active = TRUE
		ORDER BY created_at DESC`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()

	var keys []model.OIDCSigningKey
	for rows.Next() {
		var k model.OIDCSigningKey
		if err := rows.Scan(&k.ID, &k.KID, &k.Algorithm, &k.PrivateKeyPEM, &k.PublicKeyPEM, &k.IsActive, &k.CreatedAt); err != nil {
			return nil, err
		}
		keys = append(keys, k)
	}
	if keys == nil {
		keys = []model.OIDCSigningKey{}
	}
	return keys, rows.Err()
}

func (r *Repository) CreateOIDCSigningKey(ctx context.Context, k *model.OIDCSigningKey) error {
	return r.pool.QueryRow(ctx, `
		INSERT INTO oidc_signing_keys (kid, algorithm, private_key_pem, public_key_pem, is_active)
		VALUES ($1, $2, $3, $4, $5)
		RETURNING id, created_at`,
		k.KID, k.Algorithm, k.PrivateKeyPEM, k.PublicKeyPEM, k.IsActive,
	).Scan(&k.ID, &k.CreatedAt)
}

// RetireOIDCSigningKey removes a signing key from the published JWKS.
func (r *Repository) RetireOIDCSigningKey(ctx context.Context, kid string) error {
	tag, err := r.pool.Exec(ctx, `
		UPDATE oidc_signing_keys
		SET is_active = FALSE, retired_at = NOW()
		WHERE kid = $1 AND is_active = TRUE`, kid)
	if err != nil {
		return err
	}
	if tag.RowsAffected() == 0 {
		return ErrNotFound
	}
	return nil
}

// UpdateOIDCSigningKeyPrivatePEM replaces the stored private key material (e.g. after sealing it with a KEK).
func (r *Repository) UpdateOIDCSigningKeyPrivatePEM(ctx context.Context, kid, privateKeyPEM string) error {
	_, err := r.pool.Exec(ctx, `UPDATE oidc_signing_keys SET private_key_pem = $2 WHERE kid = $1`, kid, privateKeyPEM)
	return err
}

// ---------- OIDC Access Tokens ----------

func (r *Repository) CreateOIDCAccessToken(ctx context.Context, t *model.OIDCAccessToken) error {
	return r.pool.QueryRow(ctx, `
		INSERT INTO oidc_access_tokens (token_hash, client_id, user_id, grant_id, scope, resource, expires_at)
		VALUES ($1, $2, $3, $4, $5, $6, $7)
		RETURNING id, created_at`,
		t.TokenHash, t.ClientID, t.UserID, t.GrantID, t.Scope, t.Resource, t.ExpiresAt,
	).Scan(&t.ID, &t.CreatedAt)
}

func (r *Repository) GetActiveOIDCAccessTokenWithUser(ctx context.Context, tokenHash string) (*model.OIDCAccessTokenWithUser, error) {
	res := &model.OIDCAccessTokenWithUser{}
	var rawRoles []byte
	err := r.pool.QueryRow(ctx, `
		SELECT t.id, t.token_hash, t.client_id, t.user_id, t.grant_id, t.scope, t.resource, t.expires_at, t.created_at,
		       u.id, u.username, u.email, u.display_name, u.status,
		       `+userRolesSubquery+`,
		       u.last_login_at, u.created_at, u.updated_at
		FROM oidc_access_tokens t
		JOIN users u ON u.id = t.user_id
		WHERE t.token_hash = $1 AND t.revoked_at IS NULL AND t.expires_at > NOW()`, tokenHash,
	).Scan(
		&res.Token.ID, &res.Token.TokenHash, &res.Token.ClientID, &res.Token.UserID, &res.Token.GrantID, &res.Token.Scope, &res.Token.Resource, &res.Token.ExpiresAt, &res.Token.CreatedAt,
		&res.User.ID, &res.User.Username, &res.User.Email, &res.User.DisplayName, &res.User.Status,
		&rawRoles,
		&res.User.LastLoginAt, &res.User.CreatedAt, &res.User.UpdatedAt,
	)
	if err != nil {
		return nil, mapErr(err)
	}
	roles, err := decodeUserRoles(rawRoles)
	if err != nil {
		return nil, err
	}
	res.User.Roles = roles
	return res, nil
}

func (r *Repository) RevokeOIDCAccessTokenByHash(ctx context.Context, tokenHash, clientID string) error {
	if clientID != "" {
		_, err := r.pool.Exec(ctx, `
			UPDATE oidc_access_tokens
			SET revoked_at = NOW()
			WHERE token_hash = $1 AND client_id = $2 AND revoked_at IS NULL`,
			tokenHash, clientID,
		)
		return err
	}
	_, err := r.pool.Exec(ctx, `
		UPDATE oidc_access_tokens
		SET revoked_at = NOW()
		WHERE token_hash = $1 AND revoked_at IS NULL`,
		tokenHash,
	)
	return err
}

func (r *Repository) RevokeAllUserOIDCAccessTokens(ctx context.Context, userID uuid.UUID) error {
	_, err := r.pool.Exec(ctx, `UPDATE oidc_access_tokens SET revoked_at = NOW() WHERE user_id = $1 AND revoked_at IS NULL`, userID)
	return err
}
