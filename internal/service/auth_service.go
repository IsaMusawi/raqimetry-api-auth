package service

import (
	"context"
	"errors"
	"fmt"
	"strings"
	"time"

	"raqimetry-auth/internal/repository"
	"raqimetry-auth/internal/security"
	"raqimetry-auth/model/constant"
	"raqimetry-auth/model/dto"

	"github.com/google/uuid"
	"go.uber.org/fx"
)

var (
	ErrInvalidCredentials = errors.New("email/username atau password salah")
	ErrInactiveUser       = errors.New("akun tidak aktif")
	ErrInvalidToken       = errors.New("token tidak valid atau sudah kedaluwarsa")
)

type AuthService interface {
	Register(ctx context.Context, email, username, password, fullName, role string) (*dto.User, error)
	Login(ctx context.Context, identifier, password string) (*dto.TokenPair, error)
	RefreshToken(ctx context.Context, rawRefreshToken string) (*dto.TokenPair, error)
	Logout(ctx context.Context, rawRefreshToken string) error
	ValidateToken(ctx context.Context, accessToken string) (*dto.User, string, error)
	GetUser(ctx context.Context, id string) (*dto.User, error)
	ChangePassword(ctx context.Context, userID, oldPassword, newPassword string) error
}

type authService struct {
	repo   repository.AuthRepository
	tokens *security.TokenHelper
}

func NewAuthService(repo repository.AuthRepository, tokens *security.TokenHelper) AuthService {
	return &authService{
		repo:   repo,
		tokens: tokens,
	}
}

func (s *authService) Register(ctx context.Context, email, username, password, fullName, role string) (*dto.User, error) {
	email = strings.TrimSpace(strings.ToLower(email))
	username = strings.TrimSpace(strings.ToLower(username))
	fullName = strings.TrimSpace(fullName)

	if email == "" || username == "" || len(password) < 8 {
		return nil, fmt.Errorf("email, username wajib diisi dan password minimal 8 karakter")
	}

	if role != constant.ROLE_ADMIN && role != constant.ROLE_EDITOR {
		role = constant.ROLE_EDITOR
	}

	pwHash, err := security.HashPassword(password)
	if err != nil {
		return nil, err
	}

	u := &dto.User{
		ID:           uuid.NewString(),
		Email:        email,
		Username:     username,
		PasswordHash: pwHash,
		FullName:     fullName,
		Role:         role,
		IsActive:     true,
	}

	if err := s.repo.CreateUser(ctx, u); err != nil {
		return nil, fmt.Errorf("gagal membuat user: %w", err)
	}
	return u, nil
}

func (s *authService) Login(ctx context.Context, identifier, password string) (*dto.TokenPair, error) {
	identifier = strings.TrimSpace(strings.ToLower(identifier))
	if identifier == "" || password == "" {
		return nil, ErrInvalidCredentials
	}

	u, err := s.repo.GetUserByIdentifier(ctx, identifier)
	if err != nil {
		if errors.Is(err, repository.ErrUserNotFound) {
			return nil, ErrInvalidCredentials
		}
		return nil, err
	}
	if !u.IsActive {
		return nil, ErrInactiveUser
	}
	if err := security.VerifyPassword(u.PasswordHash, password); err != nil {
		return nil, ErrInvalidCredentials
	}

	return s.issueTokenPair(ctx, u)
}

func (s *authService) RefreshToken(ctx context.Context, rawRefreshToken string) (*dto.TokenPair, error) {
	if rawRefreshToken == "" {
		return nil, ErrInvalidToken
	}

	hash := security.HashToken(rawRefreshToken)
	rt, err := s.repo.GetRefreshTokenByHash(ctx, hash)
	if err != nil {
		return nil, ErrInvalidToken
	}
	if rt.RevokedAt != nil || time.Now().After(rt.ExpiresAt) {
		return nil, ErrInvalidToken
	}

	u, err := s.repo.GetUserByID(ctx, rt.UserID)
	if err != nil || !u.IsActive {
		return nil, ErrInvalidToken
	}

	// Rotasi token: cabut token lama lalu terbitkan pasangan baru
	_ = s.repo.RevokeRefreshToken(ctx, hash)
	return s.issueTokenPair(ctx, u)
}

func (s *authService) Logout(ctx context.Context, rawRefreshToken string) error {
	if rawRefreshToken == "" {
		return ErrInvalidToken
	}
	hash := security.HashToken(rawRefreshToken)
	return s.repo.RevokeRefreshToken(ctx, hash)
}

func (s *authService) ValidateToken(ctx context.Context, accessToken string) (*dto.User, string, error) {
	if accessToken == "" {
		return nil, "", ErrInvalidToken
	}
	claims, err := s.tokens.ParseAccessToken(accessToken)
	if err != nil {
		return nil, "", ErrInvalidToken
	}
	u, err := s.repo.GetUserByID(ctx, claims.UserID)
	if err != nil || !u.IsActive {
		return nil, "", ErrInvalidToken
	}
	payloadKey := s.tokens.DerivePayloadKey(claims.UserID, claims.ID)
	return u, payloadKey, nil
}

func (s *authService) GetUser(ctx context.Context, id string) (*dto.User, error) {
	return s.repo.GetUserByID(ctx, id)
}

func (s *authService) issueTokenPair(ctx context.Context, u *dto.User) (*dto.TokenPair, error) {
	accessToken, jti, err := s.tokens.GenerateAccessToken(u)
	if err != nil {
		return nil, err
	}
	rawRefresh, hashRefresh, err := s.tokens.GenerateRefreshToken()
	if err != nil {
		return nil, err
	}

	rt := &dto.RefreshToken{
		ID:        uuid.NewString(),
		UserID:    u.ID,
		TokenHash: hashRefresh,
		ExpiresAt: s.tokens.RefreshExpiresAt(),
	}
	if err := s.repo.CreateRefreshToken(ctx, rt); err != nil {
		return nil, err
	}

	return &dto.TokenPair{
		AccessToken:      accessToken,
		RefreshToken:     rawRefresh,
		TokenType:        constant.TOKEN_TYPE_BEARER,
		ExpiresInSeconds: s.tokens.AccessTTLSeconds(),
		User:             u,
		PayloadKey:       s.tokens.DerivePayloadKey(u.ID, jti),
	}, nil
}

func (s *authService) ChangePassword(ctx context.Context, userID, oldPassword, newPassword string) error {
	if userID == "" || oldPassword == "" {
		return ErrInvalidCredentials
	}
	if len(newPassword) < 8 {
		return fmt.Errorf("password baru minimal 8 karakter")
	}

	u, err := s.repo.GetUserByID(ctx, userID)
	if err != nil {
		if errors.Is(err, repository.ErrUserNotFound) {
			return ErrInvalidCredentials
		}
		return err
	}
	if !u.IsActive {
		return ErrInactiveUser
	}
	if err := security.VerifyPassword(u.PasswordHash, oldPassword); err != nil {
		return ErrInvalidCredentials
	}

	newHash, err := security.HashPassword(newPassword)
	if err != nil {
		return err
	}
	if err := s.repo.UpdatePassword(ctx, userID, newHash); err != nil {
		return err
	}

	// Cabut seluruh refresh token aktif agar sesi lama dipaksa login ulang
	_ = s.repo.RevokeAllUserRefreshTokens(ctx, userID)
	return nil
}

var Module = fx.Module("service", fx.Provide(NewAuthService))