package main

import (
	"context"
	"net"
	"net/http"
	"time"

	"raqimetry-auth/internal/config"
	"raqimetry-auth/internal/database"
	"raqimetry-auth/internal/engine"
	grpchandler "raqimetry-auth/internal/handler/grpc"
	"raqimetry-auth/internal/logger"
	"raqimetry-auth/internal/repository"
	"raqimetry-auth/internal/security"
	"raqimetry-auth/internal/service"
	authv1 "raqimetry-auth/proto/auth/v1"

	"go.uber.org/fx"
	"go.uber.org/zap"
	"google.golang.org/grpc"
	"google.golang.org/grpc/reflection"
)

func runServers(
	lc fx.Lifecycle,
	cfg *config.Config,
	log *zap.SugaredLogger,
	handler *engine.RequestHandler,
	grpcSvc *grpchandler.AuthGRPCHandler,
) {
	httpSrv := &http.Server{
		Addr:    ":" + cfg.AppPort,
		Handler: handler.Gin,
	}

	grpcSrv := grpc.NewServer()
	authv1.RegisterAuthServiceServer(grpcSrv, grpcSvc)
	if !cfg.IsProd {
		reflection.Register(grpcSrv)
	}

	lc.Append(fx.Hook{
		OnStart: func(ctx context.Context) error {
			go func() {
				log.Infow("HTTP server api/auth berjalan", "port", cfg.AppPort)
				if err := httpSrv.ListenAndServe(); err != nil && err != http.ErrServerClosed {
					log.Fatalw("HTTP server gagal", "error", err)
				}
			}()

			lis, err := net.Listen("tcp", ":"+cfg.GRPCPort)
			if err != nil {
				return err
			}
			go func() {
				log.Infow("gRPC server api/auth berjalan", "port", cfg.GRPCPort)
				if err := grpcSrv.Serve(lis); err != nil {
					log.Fatalw("gRPC server gagal", "error", err)
				}
			}()

			return nil
		},
		OnStop: func(ctx context.Context) error {
			log.Info("mematikan HTTP dan gRPC server api/auth...")
			shutdownCtx, cancel := context.WithTimeout(ctx, 10*time.Second)
			defer cancel()

			grpcSrv.GracefulStop()
			return httpSrv.Shutdown(shutdownCtx)
		},
	})
}

func main() {
	app := fx.New(
		config.Module,
		logger.Module,
		engine.Module,
		database.Module,
		security.Module,
		repository.Module,
		service.Module,
		grpchandler.Module,
		fx.Invoke(runServers),
	)
	app.Run()
}