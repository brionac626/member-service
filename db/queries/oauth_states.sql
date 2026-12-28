-- name: CreateOAuthState :one
INSERT INTO oauth_states (
    state, pkce_verifier, redirect_uri, expires_at
) VALUES (
    $1, $2, $3, $4
)
RETURNING *;

-- name: GetOAuthStateForUpdate :one
SELECT * FROM oauth_states
WHERE state = $1
FOR UPDATE;

-- name: SetOAuthExchangeCode :one
UPDATE oauth_states
SET exchange_code_hash = $2,
    exchanged_user_id  = $3,
    expires_at         = $4
WHERE state = $1
RETURNING *;

-- name: GetOAuthStateByExchangeHashForUpdate :one
SELECT * FROM oauth_states
WHERE exchange_code_hash = $1
FOR UPDATE;

-- name: ConsumeOAuthState :one
UPDATE oauth_states
SET consumed_at = NOW()
WHERE state = $1
RETURNING *;
