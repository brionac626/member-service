-- name: GetUserByID :one
SELECT * FROM users
WHERE id = $1;

-- name: GetUserByIDForUpdate :one
SELECT * FROM users
WHERE id = $1
FOR UPDATE;

-- name: GetUserByEmail :one
SELECT * FROM users
WHERE LOWER(email) = LOWER($1);

-- name: CreateUser :one
INSERT INTO users (
    id, email, email_verified, display_name, avatar_url, role, status
) VALUES (
    $1, LOWER($2), $3, $4, $5, $6, $7
)
RETURNING *;

-- name: UpdateUserSelf :one
UPDATE users
SET display_name = $2,
    avatar_url   = $3,
    updated_at   = NOW()
WHERE id = $1 AND status = 'active'
RETURNING *;

-- name: UpdateUserAdmin :one
UPDATE users
SET display_name = $2,
    avatar_url   = $3,
    role         = $4,
    status       = $5,
    updated_at   = NOW()
WHERE id = $1 AND status <> 'deleted'
RETURNING *;

-- name: MarkUserEmailVerified :one
UPDATE users
SET email_verified = TRUE,
    updated_at     = NOW()
WHERE id = $1
RETURNING *;

-- name: SoftDeleteUser :one
UPDATE users
SET status       = 'deleted',
    deleted_at   = NOW(),
    email        = 'deleted_' || id::text || '@deleted.invalid',
    display_name = 'Deleted User',
    avatar_url   = '',
    updated_at   = NOW()
WHERE id = $1 AND status <> 'deleted'
RETURNING *;

-- name: LockActiveAdmins :many
SELECT id FROM users
WHERE role = 'admin' AND status = 'active'
FOR UPDATE;

-- name: ListUsers :many
SELECT * FROM users
WHERE (sqlc.narg('q')::text IS NULL
       OR LOWER(email) LIKE '%' || LOWER(sqlc.narg('q')::text) || '%'
       OR LOWER(display_name) LIKE '%' || LOWER(sqlc.narg('q')::text) || '%')
  AND (sqlc.narg('role')::text IS NULL OR role = sqlc.narg('role')::text)
  AND (sqlc.narg('status')::text IS NULL OR status = sqlc.narg('status')::text)
ORDER BY created_at DESC, id DESC
LIMIT $1 OFFSET $2;

-- name: CountUsers :one
SELECT COUNT(*)::bigint FROM users
WHERE (sqlc.narg('q')::text IS NULL
       OR LOWER(email) LIKE '%' || LOWER(sqlc.narg('q')::text) || '%'
       OR LOWER(display_name) LIKE '%' || LOWER(sqlc.narg('q')::text) || '%')
  AND (sqlc.narg('role')::text IS NULL OR role = sqlc.narg('role')::text)
  AND (sqlc.narg('status')::text IS NULL OR status = sqlc.narg('status')::text);
