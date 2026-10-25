package config

import (
	"os"
	"testing"
)

// TestDefaultListener 验证未配置环境变量时采用本机默认地址。
func TestDefaultListener(t *testing.T) {
	// 先让测试框架保存旧环境，再模拟变量不存在，结束后自动恢复。
	t.Setenv("ZCLIP_HTTP_ADDR", "")
	if err := os.Unsetenv("ZCLIP_HTTP_ADDR"); err != nil {
		t.Fatal(err)
	}
	cfg, err := Load()
	if err != nil || cfg.HTTPAddr != "127.0.0.1:8080" {
		t.Fatalf("默认配置为 %+v，错误为 %v", cfg, err)
	}
}

// TestConfiguredListener 验证配置的 IPv6 监听地址被保留。
func TestConfiguredListener(t *testing.T) {
	t.Setenv("ZCLIP_HTTP_ADDR", "[::1]:8081")
	cfg, err := Load()
	if err != nil || cfg.HTTPAddr != "[::1]:8081" {
		t.Fatalf("config = %+v, error = %v", cfg, err)
	}
}

// TestInvalidListenerFails 验证无效地址和端口不能作为有效配置。
func TestInvalidListenerFails(t *testing.T) {
	for _, value := range []string{"", "localhost", "127.0.0.1:65536", "127.0.0.1:-1", ":http"} {
		t.Run(value, func(t *testing.T) {
			t.Setenv("ZCLIP_HTTP_ADDR", value)
			if _, err := Load(); err == nil {
				t.Fatal("invalid listener accepted")
			}
		})
	}
}
