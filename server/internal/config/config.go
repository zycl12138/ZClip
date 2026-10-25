// config 包加载进程配置，不接收设备或内容解密密钥。
package config

import (
	"fmt"
	"net"
	"os"
	"strconv"
)

// Config 保存服务进程的非敏感配置。
type Config struct {
	// HTTPAddr 指定 HTTP 服务的监听地址。
	HTTPAddr string
}

// Load 读取环境变量并校验监听地址，未配置时仅监听本机。
func Load() (Config, error) {
	addr, exists := os.LookupEnv("ZCLIP_HTTP_ADDR")
	if !exists {
		addr = "127.0.0.1:8080"
	}
	_, port, err := net.SplitHostPort(addr)
	if err != nil {
		return Config{}, fmt.Errorf("ZCLIP_HTTP_ADDR must use host:port format")
	}
	n, err := strconv.Atoi(port)
	if err != nil || n < 0 || n > 65535 {
		return Config{}, fmt.Errorf("ZCLIP_HTTP_ADDR has an invalid port")
	}
	return Config{HTTPAddr: addr}, nil
}
