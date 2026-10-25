// httpapi 包仅提供基础设施端点，尚未开放业务接口。
package httpapi

import "net/http"

// NewHandler 创建健康检查路由，未注册的业务路径保持不可用。
func NewHandler() http.Handler {
	mux := http.NewServeMux()
	mux.HandleFunc("GET /healthz", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte("{\"status\":\"ok\"}\n"))
	})
	return mux
}
