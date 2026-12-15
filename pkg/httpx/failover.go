package httpx

import (
	"errors"
	"net/http"
	"strings"
)

// IsIdempotentMethod 判断是否幂等方法。
func IsIdempotentMethod(m string) bool {
	switch strings.ToUpper(m) {
	case http.MethodGet, http.MethodHead, http.MethodPut, http.MethodDelete, http.MethodOptions, http.MethodTrace:
		return true
	}
	return false
}

// CanFailover 实现 Pool Failover 幂等红线：
//   - 401 / 429 明确拒绝：允许切换；
//   - 超时 / 5xx / 网络错误：仅幂等方法或携带 Idempotency-Key 时允许切换；
//   - 无幂等键的 POST/PATCH 超时或 5xx 严禁跨账号重试。
func CanFailover(method string, status int, err error, hasIdempotencyKey bool) bool {
	safe := IsIdempotentMethod(method) || hasIdempotencyKey
	if err != nil {
		return safe
	}
	switch status {
	case http.StatusUnauthorized, http.StatusTooManyRequests:
		return true
	}
	if status >= 500 {
		return safe
	}
	return false
}

// ErrNoCandidate 池中没有可用成员。
var ErrNoCandidate = errors.New("httpx: 账号池中没有可用的连接")
