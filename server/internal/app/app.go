// app 包负责服务进程装配和生命周期，当前尚未接入业务模块。
package app

import (
	"context"
	"errors"
	"log/slog"
	"net"
	"net/http"
	"time"

	"zclip/server/internal/config"
	"zclip/server/internal/httpapi"
)

// httpServer 仅描述生命周期测试需要替换的 HTTP 服务操作。
type httpServer interface {
	// Serve 使用给定监听器接收请求，停止时返回对应错误。
	Serve(net.Listener) error
	// Shutdown 在上下文限定的时间内停止接收请求并等待已有请求。
	Shutdown(context.Context) error
	// Close 强制关闭无法正常退出的服务。
	Close() error
}

// Run 根据配置启动 HTTP 服务，等待上下文取消或服务异常退出。
func Run(ctx context.Context, cfg config.Config, logger *slog.Logger) error {
	listener, err := net.Listen("tcp", cfg.HTTPAddr)
	if err != nil {
		return err
	}
	server := &http.Server{
		Handler:           httpapi.NewHandler(),
		ReadHeaderTimeout: 5 * time.Second,
		ReadTimeout:       30 * time.Second,
		WriteTimeout:      30 * time.Second,
		IdleTimeout:       60 * time.Second,
	}
	logger.Info("HTTP server listening", "address", listener.Addr().String())
	return runServer(ctx, server, listener, logger)
}

// runServer 编排退出流程，允许单元测试以假服务替换真实网络服务。
func runServer(ctx context.Context, server httpServer, listener net.Listener, logger *slog.Logger) error {
	// 预留结果缓冲，避免取消分支先返回时服务协程阻塞。
	result := make(chan error, 1)
	go func() { result <- server.Serve(listener) }()
	select {
	case err := <-result:
		if errors.Is(err, http.ErrServerClosed) {
			return nil
		}
		return err
	case <-ctx.Done():
		// 使用独立的超时上下文，原上下文取消后仍给已有请求留出退出时间。
		shutdownCtx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		if err := server.Shutdown(shutdownCtx); err != nil {
			// 优雅关闭失败时释放连接，保留最初的关闭错误供调用方诊断。
			_ = server.Close()
			return err
		}
		logger.Info("HTTP server stopped")
		return nil
	}
}
