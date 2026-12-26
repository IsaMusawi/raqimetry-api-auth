# raqimetry-auth (`api/auth`)

Internal microservice for user authentication and session management (bcrypt password hashing, JWT access tokens, refresh token rotation, and token validation) in the **raqimetry** ecosystem.

This service runs as an **internal gRPC-only service (`:50051`)** within the external Docker network `raqimetry-net` and is **not accessed directly by the browser/frontend (`web/app`)**. All authentication requests from clients always go through `api/app` (Single Entry Point / BFF Gateway).

---

## Architecture & Communication Flow

```text
[ api/app (BFF / Gateway) ]
            │
      gRPC (:50051)
            ▼
   ┌──────────────────┐
   │    api/auth      │  ── HTTP (:8081) [Health check & non-prod pprof only]
   └────────┬─────────┘
            │
       SQL (:5432)
            ▼
  [ raqimetry-postgres ]
     (Schema: auth)
```

* **Internal gRPC-Only:** All authentication operations (`Login`, `Register`, `RefreshToken`, `Logout`, `ValidateToken`, `GetUser`) are exposed via the gRPC Server on port `:50051`.
* **Refresh Token Rotation:** On every `RefreshToken` call, the old refresh token is revoked and a new access/refresh token pair is issued.
* **Token Hashing:** Refresh tokens are stored hashed (`token_hash`, SHA-256) in PostgreSQL rather than in plain text.

---

## Tech Stack

* **Language & Framework:** Go 1.23, `go.uber.org/fx` (Dependency Injection & `fx.Lifecycle` for *graceful shutdown*), `go.uber.org/zap` (*structured logging*)
* **gRPC:** `google.golang.org/grpc`, Protobuf v3 (`proto/auth/v1/auth.proto`)
* **Security:** `golang.org/x/crypto/bcrypt` (password hashing), `github.com/golang-jwt/jwt/v5` (JWT access tokens)
* **Minimal HTTP Engine:** Custom package `internal/engine` wrapping `gin.New()` inside `RequestHandler{Gin *gin.Engine}` **without Elastic APM**
* **Database:** PostgreSQL (`raqimetry-postgres:5432`, host `127.0.0.1:5433`) via `pgxpool` on the `auth` schema
* **Database Migrations:** Golang CLI (`cmd/migrate/main.go`) powered by `golang-migrate/migrate/v4`

---

## Directory Structure

```text
api/auth/
├── cmd/
│   ├── main.go                       # Uber fx entrypoint (HTTP health check + gRPC server)
│   └── migrate/main.go               # Auth schema migration CLI
├── internal/
│   ├── config/                       # Env loader, JWT config & EnvSnapshot
│   ├── database/postgres.go          # pgxpool + fx.Lifecycle ping/close
│   ├── engine/engine.go              # Custom Gin engine (no APM) + default middleware
│   ├── handler/
│   │   ├── grpc/auth_handler.go      # AuthService gRPC server implementation
│   │   └── rest/                     # Minimal REST health check
│   ├── logger/                       # Zap logger wrapper
│   ├── repository/                   # CRUD queries for auth.users & auth.refresh_tokens
│   ├── security/                     # bcrypt password hash & JWT access/refresh token helper
│   └── service/                      # Business logic (login, register, refresh, logout, validate, get user)
├── migrations/                       # SQL migration files (000001_init_auth.{up,down}.sql)
├── model/
│   ├── constant/                     # Local constants (APP_NAME, ERR_MESSAGE_RESULT, PANIC_TITLE, ROLE_*, TOKEN_TYPE_BEARER)
│   └── dto/                          # User, RefreshToken, TokenPair structs
├── proto/auth/v1/                    # auth.proto contract & generated files (*.pb.go)
├── Dockerfile
├── docker-compose.yml                # raqimetry-auth service (network: raqimetry-net)
└── go.mod
```

---

## Key Implementation Details

### 1. Custom HTTP Engine (`internal/engine/engine.go`)
Wraps `gin.New()` without Elastic APM with the following default middleware order:
1. `RecoveryMiddleware(log)` — catches panics, logs them (`endpoint`, `panic`), and returns HTTP `500` JSON with `constant.ERR_MESSAGE_RESULT`.
2. `SecurityHeaderMiddleware(envSnap)` — enabled when `IsProd` is true (`Content-Type`, `X-Content-Type-Options: nosniff`, `X-Frame-Options: SAMEORIGIN`, `Strict-Transport-Security`, `Cache-Control: no-store`, `Pragma: no-cache`).
3. `CORSMiddleware(envSnap)` — strict in `IsProd` using `AccessControlAllowOrigin`, open (`*`) in non-prod (`POST,HEAD,PATCH,OPTIONS,GET,PUT`).
4. `OptionsShortCircuitMiddleware()` — immediately responds with HTTP `200 OK` for `OPTIONS` requests.
5. `RegisterPprof(envSnap, engine)` — `/debug/pprof/*` endpoints are only active when `!IsProd`.
6. `NoRoute` returns HTTP `404` JSON (`"message": "Page not found", "code": 404`) and `SetTrustedProxies(nil)`.
7. Base health check routes: `GET /raqimetry-auth` and `GET /raqimetry-auth/`.

### 2. gRPC Contract (`auth.v1.AuthService`)
| RPC Method | Type | Description |
| :--- | :--- | :--- |
| `Login` | Unary | Authenticates a user using email/username (`identifier`) and password, returning a `TokenResponse` (access token, refresh token, and user info). |
| `Register` | Unary | Creates a new user account (requires email, username, and password with min. 8 characters; defaults role to `editor` if not `admin` or `editor`). |
| `RefreshToken` | Unary | Validates and revokes the old refresh token, then issues a new `TokenResponse`. |
| `Logout` | Unary | Revokes the provided refresh token. |
| `ValidateToken` | Unary | Parses and validates a JWT access token (called by `api/app` middleware), checking that the user exists and is active. |
| `GetUser` | Unary | Retrieves user details (`UserInfo`) by UUID. |

### 3. Database Schema (`auth`)
* **`auth.users`**: `id`, `email` (unique), `username` (unique), `password_hash`, `full_name`, `role` (default `'editor'`), `is_active`, `created_at`, `updated_at`.
* **`auth.refresh_tokens`**: `id`, `user_id` (FK to `auth.users` with `ON DELETE CASCADE`), `token_hash` (unique), `expires_at`, `revoked_at`, `created_at`.

---

## Prerequisites & Setup

1. **External Docker Network & Database:** Ensure the `raqimetry-net` network and `raqimetry-postgres` container are running.
2. **Environment File:** The service reads its environment file from the separate `env` repository (`../../env/api-auth.env`). Ensure this file exists and includes variables for the app ports (`APP_PORT`, `GRPC_PORT`), PostgreSQL connection (`raqimetry-postgres:5432`), and JWT configuration (`JWT_SECRET`, `JWT_ACCESS_TTL_MINUTES`, `JWT_REFRESH_TTL_DAYS`).

---

## How to Run

### 1. Generate Protobuf Code (if `auth.proto` changes)
```bash
protoc --go_out=. --go_opt=paths=source_relative \
  --go-grpc_out=. --go-grpc_opt=paths=source_relative \
  proto/auth/v1/auth.proto
```

### 2. Run Database Migrations (from WSL2)
Override `DB_HOST` and `DB_PORT` to the host PostgreSQL port (`127.0.0.1:5433`) when running from outside the container:
```bash
DB_HOST=127.0.0.1 DB_PORT=5433 go run cmd/migrate/main.go -action=up
```
Check migration version or rollback:
```bash
DB_HOST=127.0.0.1 DB_PORT=5433 go run cmd/migrate/main.go -action=version
DB_HOST=127.0.0.1 DB_PORT=5433 go run cmd/migrate/main.go -action=down
```

### 3. Build & Run Container
```bash
docker compose up -d --build
```

---

## Testing & Verification

### 1. REST API Health Check
```bash
curl -s [http://127.0.0.1:8081/raqimetry-auth](http://127.0.0.1:8081/raqimetry-auth) | jq
```

### 2. Check gRPC Service Reflection (`grpcurl`)
```bash
docker run --rm --network host fullstorydev/grpcurl -plaintext \
  127.0.0.1:50051 list auth.v1.AuthService
```

### 3. Register Initial Admin User
```bash
docker run --rm --network host fullstorydev/grpcurl -plaintext \
  -d '{"email":"admin@raqimetry.local","username":"admin","password":"Password123!","full_name":"Admin Raqimetry","role":"admin"}' \
  127.0.0.1:50051 auth.v1.AuthService/Register
```

### 4. Test `Login` RPC
```bash
docker run --rm --network host fullstorydev/grpcurl -plaintext \
  -d '{"identifier":"admin","password":"Password123!"}' \
  127.0.0.1:50051 auth.v1.AuthService/Login
```