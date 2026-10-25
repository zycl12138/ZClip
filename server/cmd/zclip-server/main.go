package main

import (
	"context"
	"log/slog"
	"os"
	"os/signal"
	"syscall"

	"zclip/server/internal/app"
	"zclip/server/internal/config"
)

// main 装配配置、日志和退出信号，并运行服务进程。
func main() {
	logger := slog.New(slog.NewTextHandler(os.Stdout, nil))
	cfg, err := config.Load()
	if err != nil {
		logger.Error("invalid server configuration", "error", err)
		os.Exit(1)
	}
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	if err := app.Run(ctx, cfg, logger); err != nil {
		logger.Error("server stopped with an error", "error", err)
		os.Exit(1)
	}
}
