package cli

import (
	"context"
	"flag"
	"fmt"
	"io"
	"log/slog"
	"os"

	"vouch/internal/config"
	"vouch/internal/database"
	"vouch/internal/mcp"
	"vouch/internal/repository"
	"vouch/internal/service"
)

// RunMCPCommand starts Vouch as a stdio MCP server for local or SSH-tunneled LLM clients.
func RunMCPCommand(ctx context.Context, args []string) error {
	envFile, rest := extractEnvFlag(args)

	fs := flag.NewFlagSet("mcp", flag.ContinueOnError)
	fs.SetOutput(os.Stderr)
	readOnly := fs.Bool("readonly", false, "run MCP server in read-only analysis mode (disable mutations)")
	if err := fs.Parse(rest); err != nil {
		return err
	}

	cfg, err := config.LoadWithEnvFile(envFile)
	if err != nil {
		return fmt.Errorf("加载配置失败: %w（可通过 --env 指定配置文件，或设置 VOUCH_DATABASE_URL）", err)
	}

	// Stdio MCP reserves stdout exclusively for JSON-RPC messages; write logs to stderr only.
	logger := slog.New(slog.NewTextHandler(io.Discard, nil))
	pool, err := database.Connect(ctx, cfg.DatabaseURL)
	if err != nil {
		return fmt.Errorf("连接 PostgreSQL 失败: %w", err)
	}
	defer pool.Close()

	repo := repository.New(pool)
	svc := service.New(cfg, repo, logger)

	ro := cfg.MCPReadOnly || *readOnly
	srv := mcp.NewServer(svc, logger, mcp.WithReadOnly(ro))
	return srv.ServeStdio(ctx, os.Stdin, os.Stdout)
}
