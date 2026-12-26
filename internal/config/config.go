package config

import (
	"os"
	"strconv"
	"time"

	"github.com/joho/godotenv"
	"go.uber.org/fx"
)

type EnvSnapshot struct {
	IsProd                   bool
	AccessControlAllowOrigin string
}

type Config struct {
	AppEnv                   string
	IsProd                   bool
	AppPort                  string
	GRPCPort                 string
	AccessControlAllowOrigin string

	DBHost     string
	DBPort     string
	DBUser     string
	DBPassword string
	DBName     string
	DBSSLMode  string

	JWTSecret     string
	JWTAccessTTL  time.Duration
	JWTRefreshTTL time.Duration
}

func NewConfig() *Config {
	_ = godotenv.Load("../../env/api-auth.env")

	isProd, _ := strconv.ParseBool(getEnv("IS_PROD", "false"))
	accessMin, err := strconv.Atoi(getEnv("JWT_ACCESS_TTL_MINUTES", "15"))
	if err != nil || accessMin <= 0 {
		accessMin = 15
	}
	refreshDays, err := strconv.Atoi(getEnv("JWT_REFRESH_TTL_DAYS", "7"))
	if err != nil || refreshDays <= 0 {
		refreshDays = 7
	}

	return &Config{
		AppEnv:                   getEnv("APP_ENV", "development"),
		IsProd:                   isProd,
		AppPort:                  getEnv("APP_PORT", "8081"),
		GRPCPort:                 getEnv("GRPC_PORT", "50051"),
		AccessControlAllowOrigin: getEnv("ACCESS_CONTROL_ALLOW_ORIGIN", "http://localhost:4200"),

		DBHost:     getEnv("DB_HOST", "raqimetry-postgres"),
		DBPort:     getEnv("DB_PORT", "5432"),
		DBUser:     getEnv("DB_USER", "postgres"),
		DBPassword: getEnv("DB_PASSWORD", "postgres"),
		DBName:     getEnv("DB_NAME", "raqimetry"),
		DBSSLMode:  getEnv("DB_SSLMODE", "disable"),

		JWTSecret:     getEnv("JWT_SECRET", "raqimetry_super_secret_jwt_key_change_in_prod"),
		JWTAccessTTL:  time.Duration(accessMin) * time.Minute,
		JWTRefreshTTL: time.Duration(refreshDays) * 24 * time.Hour,
	}
}

func (c *Config) Snapshot() EnvSnapshot {
	return EnvSnapshot{
		IsProd:                   c.IsProd,
		AccessControlAllowOrigin: c.AccessControlAllowOrigin,
	}
}

func getEnv(key, fallback string) string {
	if v := os.Getenv(key); v != "" {
		return v
	}
	return fallback
}

var Module = fx.Module("config", fx.Provide(NewConfig))