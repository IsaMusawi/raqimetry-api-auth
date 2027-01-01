package grpc

import (
	"context"
	"errors"
	"time"

	"raqimetry-auth/internal/repository"
	"raqimetry-auth/internal/service"
	"raqimetry-auth/model/dto"
	authv1 "raqimetry-auth/proto/auth/v1"

	"go.uber.org/fx"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"
)

type AuthGRPCHandler struct {
	authv1.UnimplementedAuthServiceServer
	svc service.AuthService
}

func NewAuthGRPCHandler(svc service.AuthService) *AuthGRPCHandler {
	return &AuthGRPCHandler{svc: svc}
}

func (h *AuthGRPCHandler) Login(ctx context.Context, req *authv1.LoginRequest) (*authv1.TokenResponse, error) {
	pair, err := h.svc.Login(ctx, req.Identifier, req.Password)
	if err != nil {
		if errors.Is(err, service.ErrInvalidCredentials) {
			return nil, status.Error(codes.Unauthenticated, err.Error())
		}
		if errors.Is(err, service.ErrInactiveUser) {
			return nil, status.Error(codes.PermissionDenied, err.Error())
		}
		return nil, status.Errorf(codes.Internal, "login gagal: %v", err)
	}
	return toProtoTokenResponse(pair), nil
}

func (h *AuthGRPCHandler) Register(ctx context.Context, req *authv1.RegisterRequest) (*authv1.UserInfo, error) {
	u, err := h.svc.Register(ctx, req.Email, req.Username, req.Password, req.FullName, req.Role)
	if err != nil {
		return nil, status.Errorf(codes.InvalidArgument, "%v", err)
	}
	return toProtoUser(u), nil
}

func (h *AuthGRPCHandler) RefreshToken(ctx context.Context, req *authv1.RefreshTokenRequest) (*authv1.TokenResponse, error) {
	pair, err := h.svc.RefreshToken(ctx, req.RefreshToken)
	if err != nil {
		if errors.Is(err, service.ErrInvalidToken) {
			return nil, status.Error(codes.Unauthenticated, err.Error())
		}
		return nil, status.Errorf(codes.Internal, "refresh token gagal: %v", err)
	}
	return toProtoTokenResponse(pair), nil
}

func (h *AuthGRPCHandler) Logout(ctx context.Context, req *authv1.LogoutRequest) (*authv1.LogoutResponse, error) {
	if err := h.svc.Logout(ctx, req.RefreshToken); err != nil {
		if errors.Is(err, repository.ErrTokenNotFound) || errors.Is(err, service.ErrInvalidToken) {
			return &authv1.LogoutResponse{Success: true, Message: "logout selesai"}, nil
		}
		return nil, status.Errorf(codes.Internal, "logout gagal: %v", err)
	}
	return &authv1.LogoutResponse{Success: true, Message: "logout berhasil"}, nil
}

func (h *AuthGRPCHandler) ValidateToken(ctx context.Context, req *authv1.ValidateTokenRequest) (*authv1.ValidateTokenResponse, error) {
	u, payloadKey, err := h.svc.ValidateToken(ctx, req.AccessToken)
	if err != nil {
		return &authv1.ValidateTokenResponse{Valid: false}, nil
	}
	return &authv1.ValidateTokenResponse{
		Valid:      true,
		User:       toProtoUser(u),
		PayloadKey: payloadKey,
	}, nil
}

func (h *AuthGRPCHandler) GetUser(ctx context.Context, req *authv1.GetUserRequest) (*authv1.UserInfo, error) {
	if req.Id == "" {
		return nil, status.Error(codes.InvalidArgument, "id user wajib diisi")
	}
	u, err := h.svc.GetUser(ctx, req.Id)
	if err != nil {
		if errors.Is(err, repository.ErrUserNotFound) {
			return nil, status.Error(codes.NotFound, "user tidak ditemukan")
		}
		return nil, status.Errorf(codes.Internal, "gagal mengambil user: %v", err)
	}
	return toProtoUser(u), nil
}

func toProtoUser(u *dto.User) *authv1.UserInfo {
	return &authv1.UserInfo{
		Id:        u.ID,
		Email:     u.Email,
		Username:  u.Username,
		FullName:  u.FullName,
		Role:      u.Role,
		IsActive:  u.IsActive,
		CreatedAt: u.CreatedAt.Format(time.RFC3339),
		UpdatedAt: u.UpdatedAt.Format(time.RFC3339),
	}
}

func toProtoTokenResponse(pair *dto.TokenPair) *authv1.TokenResponse {
	return &authv1.TokenResponse{
		AccessToken:      pair.AccessToken,
		RefreshToken:     pair.RefreshToken,
		TokenType:        pair.TokenType,
		ExpiresInSeconds: pair.ExpiresInSeconds,
		User:             toProtoUser(pair.User),
		PayloadKey:       pair.PayloadKey,
	}
}

func (h *AuthGRPCHandler) ChangePassword(ctx context.Context, req *authv1.ChangePasswordRequest) (*authv1.ChangePasswordResponse, error) {
	if req.UserId == "" || req.OldPassword == "" || req.NewPassword == "" {
		return nil, status.Error(codes.InvalidArgument, "user_id, old_password, dan new_password wajib diisi")
	}

	err := h.svc.ChangePassword(ctx, req.UserId, req.OldPassword, req.NewPassword)
	if err != nil {
		if errors.Is(err, service.ErrInvalidCredentials) {
			return nil, status.Error(codes.Unauthenticated, "password lama salah")
		}
		if errors.Is(err, service.ErrInactiveUser) {
			return nil, status.Error(codes.PermissionDenied, err.Error())
		}
		return nil, status.Errorf(codes.InvalidArgument, "%v", err)
	}

	return &authv1.ChangePasswordResponse{
		Success: true,
		Message: "password berhasil diperbarui",
	}, nil
}

var Module = fx.Module("grpc_handler", fx.Provide(NewAuthGRPCHandler))