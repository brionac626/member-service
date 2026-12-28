package db

import (
	"context"
	"fmt"

	"github.com/brionac626/member-service/internal/store/sqlc"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"
)

// TxManager wraps pgxpool.Pool to execute business mutations and audit writes atomically.
type TxManager struct {
	pool *pgxpool.Pool
}

func NewTxManager(pool *pgxpool.Pool) *TxManager {
	return &TxManager{pool: pool}
}

func (m *TxManager) Queries() *sqlc.Queries {
	return sqlc.New(m.pool)
}

func (m *TxManager) Ping(ctx context.Context) error {
	return m.pool.Ping(ctx)
}

func (m *TxManager) WithTx(ctx context.Context, fn func(q *sqlc.Queries) error) error {
	tx, err := m.pool.BeginTx(ctx, pgx.TxOptions{})
	if err != nil {
		return fmt.Errorf("begin tx: %w", err)
	}

	q := sqlc.New(tx)
	if err := fn(q); err != nil {
		_ = tx.Rollback(ctx)
		return err
	}

	if err := tx.Commit(ctx); err != nil {
		return fmt.Errorf("commit tx: %w", err)
	}
	return nil
}
