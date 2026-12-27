package repository

import (
	"context"
	"errors"

	"raqimetry-auth/model/dto"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"
	"go.uber.org/fx"
)

var (
	ErrUserNotFound  = errors.New("user tidak ditemukan")
	ErrTokenNotFound = errors.New("refresh token tidak ditemukan")
)

type AuthRepository interface {
	CreateUser(ctx context.Context, u *dto.User) error
	GetUserByID(ctx context.Context, id string) (*dto.User, error)
	GetUserByIdentifier(ctx context.Context, identifier string) (*dto.User, error)

	CreateRefreshToken(ctx context.Context, rt *dto.RefreshToken) error
	GetRefreshTokenByHash(ctx context.Context, hash string) (*dto.RefreshToken, error)
	RevokeRefreshToken(ctx context.Context, hash string) error

	UpdatePassword(ctx context.Context, userID, passwordHash string) error
	RevokeAllUserRefreshTokens(ctx context.Context, userID string) error
}

type authRepository struct {
	pool *pgxpool.Pool
}

func NewAuthRepository(pool *pgxpool.Pool) AuthRepository {
	return &authRepository{pool: pool}
}

func (r *authRepository) CreateUser(ctx context.Context, u *dto.User) error {
	query := `
		INSERT INTO auth.users (id, email, username, password_hash, full_name, role, is_active)
		VALUES ($1, $2, $3, $4, $5, $6, $7)
		RETURNING created_at, updated_at
	`
	return r.pool.QueryRow(ctx, query,
		u.ID, u.Email, u.Username, u.PasswordHash, u.FullName, u.Role, u.IsActive,
	).Scan(&u.CreatedAt, &u.UpdatedAt)
}

func (r *authRepository) GetUserByID(ctx context.Context, id string) (*dto.User, error) {
	query := `
		SELECT id, email, username, password_hash, full_name, role, is_active, created_at, updated_at
		FROM auth.users
		WHERE id = $1
	`
	var u dto.User
	err := r.pool.QueryRow(ctx, query, id).Scan(
		&u.ID, &u.Email, &u.Username, &u.PasswordHash, &u.FullName, &u.Role, &u.IsActive, &u.CreatedAt, &u.UpdatedAt,
	)
	if err != nil {
		if errors.Is(err, pgx.ErrNoRows) {
			return nil, ErrUserNotFound
		}
		return nil, err
	}
	return &u, nil
}

func (r *authRepository) GetUserByIdentifier(ctx context.Context, identifier string) (*dto.User, error) {
	query := `
		SELECT id, email, username, password_hash, full_name, role, is_active, created_at, updated_at
		FROM auth.users
		WHERE email = $1 OR username = $1
		LIMIT 1
	`
	var u dto.User
	err := r.pool.QueryRow(ctx, query, identifier).Scan(
		&u.ID, &u.Email, &u.Username, &u.PasswordHash, &u.FullName, &u.Role, &u.IsActive, &u.CreatedAt, &u.UpdatedAt,
	)
	if err != nil {
		if errors.Is(err, pgx.ErrNoRows) {
			return nil, ErrUserNotFound
		}
		return nil, err
	}
	return &u, nil
}

func (r *authRepository) CreateRefreshToken(ctx context.Context, rt *dto.RefreshToken) error {
	query := `
		INSERT INTO auth.refresh_tokens (id, user_id, token_hash, expires_at)
		VALUES ($1, $2, $3, $4)
		RETURNING created_at
	`
	return r.pool.QueryRow(ctx, query, rt.ID, rt.UserID, rt.TokenHash, rt.ExpiresAt).Scan(&rt.CreatedAt)
}

func (r *authRepository) GetRefreshTokenByHash(ctx context.Context, hash string) (*dto.RefreshToken, error) {
	query := `
		SELECT id, user_id, token_hash, expires_at, revoked_at, created_at
		FROM auth.refresh_tokens
		WHERE token_hash = $1
	`
	var rt dto.RefreshToken
	err := r.pool.QueryRow(ctx, query, hash).Scan(
		&rt.ID, &rt.UserID, &rt.TokenHash, &rt.ExpiresAt, &rt.RevokedAt, &rt.CreatedAt,
	)
	if err != nil {
		if errors.Is(err, pgx.ErrNoRows) {
			return nil, ErrTokenNotFound
		}
		return nil, err
	}
	return &rt, nil
}

func (r *authRepository) RevokeRefreshToken(ctx context.Context, hash string) error {
	query := `
		UPDATE auth.refresh_tokens
		SET revoked_at = NOW()
		WHERE token_hash = $1 AND revoked_at IS NULL
	`
	cmd, err := r.pool.Exec(ctx, query, hash)
	if err != nil {
		return err
	}
	if cmd.RowsAffected() == 0 {
		return ErrTokenNotFound
	}
	return nil
}

func (r *authRepository) UpdatePassword(ctx context.Context, userID, passwordHash string) error {
	query := `
		UPDATE auth.users
		SET password_hash = $2,
		    updated_at = NOW()
		WHERE id = $1
	`
	cmd, err := r.pool.Exec(ctx, query, userID, passwordHash)
	if err != nil {
		return err
	}
	if cmd.RowsAffected() == 0 {
		return ErrUserNotFound
	}
	return nil
}

func (r *authRepository) RevokeAllUserRefreshTokens(ctx context.Context, userID string) error {
	query := `
		UPDATE auth.refresh_tokens
		SET revoked_at = NOW()
		WHERE user_id = $1 AND revoked_at IS NULL
	`
	_, err := r.pool.Exec(ctx, query, userID)
	return err
}

var Module = fx.Module("repository", fx.Provide(NewAuthRepository))