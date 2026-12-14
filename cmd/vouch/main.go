package main

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"net/http"
	"os"
	"os/signal"
	"syscall"
	"time"

	"vouch/internal/cli"
	"vouch/internal/config"
	"vouch/internal/database"
	"vouch/internal/handler"
	"vouch/internal/mcp"
	"vouch/internal/repository"
	"vouch/internal/server"
	"vouch/internal/service"
	"vouch/web"
)

func main() {
	if len(os.Args) > 1 {
		switch os.Args[1] {
		case "serve":
			runServer()
			return
		case "user":
			ctx, stop := signal.NotifyContext(context.Background(), syscall.SIGINT, syscall.SIGTERM)
			defer stop()
			if err := cli.RunUserCommand(ctx, os.Args[2:]); err != nil {
				fmt.Fprintf(os.Stderr, "错误: %v\n", err)
				os.Exit(1)
			}
			return
		case "mcp":
			ctx, stop := signal.NotifyContext(context.Background(), syscall.SIGINT, syscall.SIGTERM)
			defer stop()
			if err := cli.RunMCPCommand(ctx, os.Args[2:]); err != nil {
				fmt.Fprintf(os.Stderr, "错误: %v\n", err)
				os.Exit(1)
			}
			return
		case "-h", "--help", "help":
			printMainUsage()
			return
		default:
			fmt.Fprintf(os.Stderr, "未知命令: %q\n\n", os.Args[1])
			printMainUsage()
			os.Exit(1)
		}
	}

	runServer()
}

func printMainUsage() {
	fmt.Print(`Vouch — 轻量级统一认证中心

用法:
  vouch [serve]             启动 HTTP 认证中心服务（默认）
  vouch user <子命令> ...   命令行管理用户（运行 'vouch user --help' 查看详情）
  vouch mcp [--readonly]    以 Stdio 模式启动 MCP Server（供 LLM / Agent 接入）
  vouch help                显示帮助信息
`)
}

func runServer() {
	cfg, err := config.Load()
	if err != nil {
		slog.Error("failed to load configuration", "err", err)
		os.Exit(1)
	}

	logger := newLogger(cfg.LogLevel)
	slog.SetDefault(logger)

	ctx, stop := signal.NotifyContext(context.Background(), syscall.SIGINT, syscall.SIGTERM)
	defer stop()

	pool, err := database.Connect(ctx, cfg.DatabaseURL)
	if err != nil {
		logger.Error("failed to connect to PostgreSQL", "err", err)
		os.Exit(1)
	}
	defer pool.Close()

	if cfg.AutoMigrate {
		if err := database.Migrate(ctx, pool, logger); err != nil {
			logger.Error("failed to run migrations", "err", err)
			os.Exit(1)
		}
	}

	repo := repository.New(pool)
	svc := service.New(cfg, repo, logger)

	if err := svc.BootstrapAdmin(ctx); err != nil {
		logger.Error("failed to bootstrap initial admin", "err", err)
		os.Exit(1)
	}

	go svc.StartBackgroundJobs(ctx)

	distFS, err := web.DistFS()
	if err != nil {
		logger.Error("failed to load embedded frontend assets", "err", err)
		os.Exit(1)
	}

	h := handler.New(cfg, svc, logger)
	mcpHandler := mcp.NewServer(svc, logger,
		mcp.WithResourceMetadataURL(cfg.PublicURL+"/.well-known/oauth-protected-resource"),
		mcp.WithReadOnly(cfg.MCPReadOnly),
	)
	logger.Info("MCP Streamable HTTP endpoint enabled (OAuth 2.1 + user token auth)",
		"path", "/mcp",
		"readonly", cfg.MCPReadOnly,
	)
	router := server.NewRouter(h, distFS, logger, mcpHandler)

	srv := &http.Server{
		Addr:              cfg.ListenAddr,
		Handler:           router,
		ReadHeaderTimeout: 10 * time.Second,
		ReadTimeout:       30 * time.Second,
		WriteTimeout:      30 * time.Second,
		IdleTimeout:       60 * time.Second,
	}

	errCh := make(chan error, 1)
	go func() {
		logger.Info("vouch server starting",
			"addr", cfg.ListenAddr,
			"public_url", cfg.PublicURL,
			"cookie_domain", cfg.CookieDomain,
			"cookie_secure", cfg.CookieSecure,
		)
		if err := srv.ListenAndServe(); err != nil && !errors.Is(err, http.ErrServerClosed) {
			errCh <- err
		}
	}()

	select {
	case <-ctx.Done():
		logger.Info("shutting down vouch server...")
		shutdownCtx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
		defer cancel()
		if err := srv.Shutdown(shutdownCtx); err != nil {
			logger.Error("graceful shutdown failed", "err", err)
		}
	case err := <-errCh:
		logger.Error("server exited with error", "err", err)
		os.Exit(1)
	}
}

func newLogger(levelStr string) *slog.Logger {
	var level slog.Level
	switch levelStr {
	case "debug":
		level = slog.LevelDebug
	case "warn":
		level = slog.LevelWarn
	case "error":
		level = slog.LevelError
	default:
		level = slog.LevelInfo
	}
	return slog.New(slog.NewTextHandler(os.Stdout, &slog.HandlerOptions{Level: level}))
}
