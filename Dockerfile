FROM golang:1.23-alpine AS builder

WORKDIR /app

RUN apk add --no-cache git ca-certificates

COPY go.mod go.sum* ./
RUN go mod download

COPY . .

RUN CGO_ENABLED=0 GOOS=linux go build -o /bin/api-auth ./cmd/main.go
RUN CGO_ENABLED=0 GOOS=linux go build -o /bin/migrate ./cmd/migrate/main.go

FROM alpine:3.20

WORKDIR /app
RUN apk add --no-cache ca-certificates tzdata

COPY --from=builder /bin/api-auth /app/api-auth
COPY --from=builder /bin/migrate /app/migrate
COPY --from=builder /app/migrations /app/migrations

EXPOSE 8081 50051

CMD ["/app/api-auth"]