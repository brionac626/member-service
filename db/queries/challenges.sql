-- name: InvalidateActiveChallengesByEmail :exec
UPDATE auth_challenges
SET consumed_at = NOW()
WHERE LOWER(email) = LOWER($1) AND consumed_at IS NULL;

-- name: CreateAuthChallenge :one
INSERT INTO auth_challenges (
    id, email, code_hash, max_attempts, expires_at, request_ip
) VALUES (
    $1, LOWER($2), $3, $4, $5, $6
)
RETURNING *;

-- name: GetLatestActiveChallengeByEmailForUpdate :one
SELECT * FROM auth_challenges
WHERE LOWER(email) = LOWER($1) AND consumed_at IS NULL
ORDER BY created_at DESC
LIMIT 1
FOR UPDATE;

-- name: IncrementChallengeAttempts :one
UPDATE auth_challenges
SET attempts    = attempts + 1,
    consumed_at = CASE WHEN attempts + 1 >= max_attempts THEN NOW() ELSE consumed_at END
WHERE id = $1
RETURNING *;

-- name: ConsumeChallenge :one
UPDATE auth_challenges
SET consumed_at = NOW()
WHERE id = $1
RETURNING *;
