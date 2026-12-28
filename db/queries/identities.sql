-- name: GetIdentityByProviderSubject :one
SELECT * FROM user_identities
WHERE provider = $1 AND provider_subject = $2;

-- name: ListIdentitiesByUserID :many
SELECT * FROM user_identities
WHERE user_id = $1
ORDER BY created_at ASC;

-- name: CreateIdentity :one
INSERT INTO user_identities (
    id, user_id, provider, provider_subject, provider_email
) VALUES (
    $1, $2, $3, $4, LOWER($5)
)
RETURNING *;

-- name: DeleteIdentitiesByUserID :exec
DELETE FROM user_identities
WHERE user_id = $1;
