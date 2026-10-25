package app

import (
	"context"
	"errors"
	"io"
	"log/slog"
	"net"
	"net/http"
	"testing"
	"time"

	"zclip/server/internal/config"
)

// fakeServer 用内存通道模拟服务退出，不绑定端口或连接数据库。
type fakeServer struct {
	started          chan struct{}
	finished         chan struct{}
	result           chan error
	shutdownError    error
	shutdownCalls    int
	shutdownDeadline bool
	closed           bool
}

// Serve 通知测试服务已运行，并等待模拟的退出结果。
func (s *fakeServer) Serve(net.Listener) error {
	close(s.started)
	defer close(s.finished)
	return <-s.result
}

// Shutdown 记录调用，并在无错误时模拟服务正常停止。
func (s *fakeServer) Shutdown(ctx context.Context) error {
	s.shutdownCalls++
	deadline, exists := ctx.Deadline()
	s.shutdownDeadline = exists && ctx.Err() == nil && time.Until(deadline) > 0
	if s.shutdownError == nil {
		s.result <- http.ErrServerClosed
	}
	return s.shutdownError
}

// Close 记录强制关闭，并释放等待中的模拟服务。
func (s *fakeServer) Close() error {
	s.closed = true
	s.result <- http.ErrServerClosed
	return nil
}

// TestRunRejectsInvalidListener 验证配置错误会直接返回，且不创建实际监听端口。
func TestRunRejectsInvalidListener(t *testing.T) {
	logger := slog.New(slog.NewTextHandler(io.Discard, nil))
	err := Run(context.Background(), config.Config{HTTPAddr: "invalid-address"}, logger)
	if err == nil {
		t.Fatal("无效监听地址未被拒绝")
	}
}

// TestRunServerReturnsServeResult 验证服务异常和正常停止的返回语义。
func TestRunServerReturnsServeResult(t *testing.T) {
	serveError := errors.New("模拟服务异常")
	for _, tc := range []struct {
		name   string
		result error
		want   error
	}{
		{"服务异常", serveError, serveError},
		{"正常停止", http.ErrServerClosed, nil},
	} {
		t.Run(tc.name, func(t *testing.T) {
			server := &fakeServer{
				started: make(chan struct{}), finished: make(chan struct{}), result: make(chan error, 1),
			}
			server.result <- tc.result
			logger := slog.New(slog.NewTextHandler(io.Discard, nil))
			if err := runServer(context.Background(), server, nil, logger); !errors.Is(err, tc.want) {
				t.Fatalf("返回错误为 %v，期望 %v", err, tc.want)
			}
			if server.shutdownCalls != 0 || server.closed {
				t.Fatal("服务自行退出时不应重复发起关闭")
			}
		})
	}
}

// TestRunServerCancellation 验证取消触发优雅关闭，失败时退回强制关闭。
func TestRunServerCancellation(t *testing.T) {
	shutdownError := errors.New("模拟关闭失败")
	for _, tc := range []struct {
		name          string
		shutdownError error
		forceClose    bool
	}{
		{"正常关闭", nil, false},
		{"关闭失败", shutdownError, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			server := &fakeServer{
				started: make(chan struct{}), finished: make(chan struct{}), result: make(chan error, 1),
				shutdownError: tc.shutdownError,
			}
			ctx, cancel := context.WithCancel(context.Background())
			defer cancel()
			logger := slog.New(slog.NewTextHandler(io.Discard, nil))
			result := make(chan error, 1)
			go func() { result <- runServer(ctx, server, nil, logger) }()
			select {
			case <-server.started:
			case <-time.After(time.Second):
				t.Fatal("模拟服务未能启动")
			}
			cancel()
			select {
			case err := <-result:
				if !errors.Is(err, tc.shutdownError) {
					t.Fatalf("返回错误为 %v，期望 %v", err, tc.shutdownError)
				}
			case <-time.After(time.Second):
				t.Fatal("取消后服务未及时退出")
			}
			select {
			case <-server.finished:
			case <-time.After(time.Second):
				t.Fatal("模拟服务协程未结束")
			}
			if server.shutdownCalls != 1 || !server.shutdownDeadline || server.closed != tc.forceClose {
				t.Fatalf("关闭流程错误：调用次数=%d，有效超时=%t，强制关闭=%t",
					server.shutdownCalls, server.shutdownDeadline, server.closed)
			}
		})
	}
}
