package security

import (
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"fmt"
	"time"

	"raqimetry-auth/internal/config"
	"raqimetry-auth/model/dto"

	"github.com/golang-jwt/jwt/v5"
	"go.uber.org/fx"
	"golang.org/x/crypto/bcrypt"
)

type JWTClaims struct {
	UserID   string `json:"sub"`
	Email    string `json:"email"`
	Username string `json:"username"`
	Role     string `json:"role"`
	jwt.RegisteredClaims
}

type TokenHelper struct {
	secret     []byte
	accessTTL  time.Duration
	refreshTTL time.Duration
}

func NewTokenHelper(cfg *config.Config) *TokenHelper {
	return &TokenHelper{
		secret:     []byte(cfg.JWTSecret),
		accessTTL:  cfg.JWTAccessTTL,
		refreshTTL: cfg.JWTRefreshTTL,
	}
}

func HashPassword(password string) (string, error) {
	b, err := bcrypt.GenerateFromPassword([]byte(password), bcrypt.DefaultCost)
	if err != nil {
		return "", err
	}
	return string(b), nil
}

func VerifyPassword(hash, password string) error {
	return bcrypt.CompareHashAndPassword([]byte(hash), []byte(password))
}

func HashToken(raw string) string {
	sum := sha256.Sum256([]byte(raw))
	return hex.EncodeToString(sum[:])
}

func (t *TokenHelper) AccessTTLSeconds() int64 {
	return int64(t.accessTTL.Seconds())
}

func (t *TokenHelper) RefreshExpiresAt() time.Time {
	return time.Now().Add(t.refreshTTL)
}

func (t *TokenHelper) DerivePayloadKey(userID, jti string) string {
	mac := hmac.New(sha256.New, t.secret)
	_, _ = mac.Write([]byte("raqimetry-payload-key:" + userID + ":" + jti))
	return base64.StdEncoding.EncodeToString(mac.Sum(nil))
}

func (t *TokenHelper) GenerateAccessToken(u *dto.User) (string, string, error) {
	jtiBuf := make([]byte, 16)
	if _, err := rand.Read(jtiBuf); err != nil {
		return "", "", err
	}
	jti := hex.EncodeToString(jtiBuf)

	now := time.Now()
	claims := JWTClaims{
		UserID:   u.ID,
		Email:    u.Email,
		Username: u.Username,
		Role:     u.Role,
		RegisteredClaims: jwt.RegisteredClaims{
			ID:        jti,
			Subject:   u.ID,
			IssuedAt:  jwt.NewNumericDate(now),
			ExpiresAt: jwt.NewNumericDate(now.Add(t.accessTTL)),
			Issuer:    "raqimetry-auth",
		},
	}

	token := jwt.NewWithClaims(jwt.SigningMethodHS256, claims)
	signed, err := token.SignedString(t.secret)
	if err != nil {
		return "", "", err
	}
	return signed, jti, nil
}

func (t *TokenHelper) GenerateRefreshToken() (raw string, hash string, err error) {
	buf := make([]byte, 32)
	if _, err := rand.Read(buf); err != nil {
		return "", "", err
	}
	raw = hex.EncodeToString(buf)
	hash = HashToken(raw)
	return raw, hash, nil
}

func (t *TokenHelper) ParseAccessToken(tokenStr string) (*JWTClaims, error) {
	token, err := jwt.ParseWithClaims(tokenStr, &JWTClaims{}, func(tok *jwt.Token) (any, error) {
		if _, ok := tok.Method.(*jwt.SigningMethodHMAC); !ok {
			return nil, fmt.Errorf("signing method tidak didukung: %v", tok.Header["alg"])
		}
		return t.secret, nil
	})
	if err != nil {
		return nil, err
	}
	claims, ok := token.Claims.(*JWTClaims)
	if !ok || !token.Valid {
		return nil, errors.New("token tidak valid")
	}
	return claims, nil
}

var Module = fx.Module("security", fx.Provide(NewTokenHelper))