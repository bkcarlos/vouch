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

	gplifecycle "github.com/bkcarlos/goparts/lifecycle"
	gplogger "github.com/bkcarlos/goparts/logger"

	"vouch/internal/cli"
	"vouch/internal/config"
	"vouch/internal/database"
	"vouch/internal/handler"
	"vouch/internal/mcp"
	"vouch/internal/repository"
	"vouch/internal/server"
	"vouch/internal/service"
	"vouch/internal/version"
	"vouch/web"
)

func main() {
	if len(os.Args) > 1 {
		switch os.Args[1] {
		case "serve":
			if err := runServer(); err != nil {
				slog.Error("vouch server failed", "err", err)
				os.Exit(1)
			}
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
		case "version", "-v", "--version":
			fmt.Println(version.String())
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

	if err := runServer(); err != nil {
		slog.Error("vouch server failed", "err", err)
		os.Exit(1)
	}
}

func printMainUsage() {
	fmt.Print(`Vouch — 轻量级统一认证中心

用法:
  vouch [serve]             启动 HTTP 认证中心服务（默认）
  vouch user <子命令> ...   命令行管理用户（运行 'vouch user --help' 查看详情）
  vouch mcp [--readonly]    以 Stdio 模式启动 MCP Server（供 LLM / Agent 接入）
  vouch version             显示服务版本号与构建信息
  vouch help                显示帮助信息
`)
}

func runServer() error {
	cfg, err := config.Load()
	if err != nil {
		return fmt.Errorf("load configuration: %w", err)
	}

	logger, err := newLogger(cfg.LogLevel)
	if err != nil {
		return fmt.Errorf("init logger: %w", err)
	}
	slog.SetDefault(logger)

	initCtx, stopInit := signal.NotifyContext(context.Background(), syscall.SIGINT, syscall.SIGTERM)
	defer stopInit()

	pool, err := database.Connect(initCtx, cfg.DatabaseURL)
	if err != nil {
		return fmt.Errorf("connect to PostgreSQL: %w", err)
	}
	poolManaged := false
	defer func() {
		if !poolManaged {
			pool.Close()
		}
	}()

	if cfg.AutoMigrate {
		if err := database.Migrate(initCtx, pool, logger); err != nil {
			return fmt.Errorf("run migrations: %w", err)
		}
	}

	repo := repository.New(pool)
	svc := service.New(cfg, repo, logger)

	if err := svc.BootstrapAdmin(initCtx); err != nil {
		return fmt.Errorf("bootstrap initial admin: %w", err)
	}
	if err := svc.EnsureOIDCSigningKey(initCtx); err != nil {
		return fmt.Errorf("ensure OIDC signing key: %w", err)
	}
	stopInit()

	distFS, err := web.DistFS()
	if err != nil {
		return fmt.Errorf("load embedded frontend assets: %w", err)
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

	mgr, err := gplifecycle.New(gplifecycle.Config{ShutdownTimeout: 10 * time.Second})
	if err != nil {
		return fmt.Errorf("init lifecycle manager: %w", err)
	}
	if err := mgr.Add("background-jobs", func(ctx context.Context) error {
		svc.StartBackgroundJobs(ctx)
		return nil
	}); err != nil {
		return err
	}
	if err := mgr.Add("http-server", func(_ context.Context) error {
		logger.Info("vouch server starting",
			"version", version.Version,
			"commit", version.Commit,
			"build_time", version.BuildTime,
			"addr", cfg.ListenAddr,
			"public_url", cfg.PublicURL,
			"cookie_domain", cfg.CookieDomain,
			"cookie_secure", cfg.CookieSecure,
		)
		if err := srv.ListenAndServe(); err != nil && !errors.Is(err, http.ErrServerClosed) {
			return err
		}
		return nil
	}); err != nil {
		return err
	}
	if err := mgr.OnQuiesce("http-shutdown", func(ctx context.Context) error {
		logger.Info("shutting down vouch server...")
		return srv.Shutdown(ctx)
	}); err != nil {
		return err
	}
	if err := mgr.OnStop("postgres-pool", func(_ context.Context) error {
		pool.Close()
		return nil
	}); err != nil {
		return err
	}
	poolManaged = true

	return mgr.RunSignals(context.Background())
}

func newLogger(levelStr string) (*slog.Logger, error) {
	level, err := gplogger.ToLevel(levelStr)
	if err != nil {
		level = gplogger.InfoLevel
	}
	return gplogger.New(gplogger.Config{
		Format:  "text",
		Level:   level,
		Writer:  os.Stdout,
		Service: "vouch",
	})
}
