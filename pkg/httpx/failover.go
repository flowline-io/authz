package httpx

import (
	"errors"
	"net/http"
	"strings"
)

// IsIdempotentMethod reports whether the method is idempotent.
func IsIdempotentMethod(m string) bool {
	switch strings.ToUpper(m) {
	case http.MethodGet, http.MethodHead, http.MethodPut, http.MethodDelete, http.MethodOptions, http.MethodTrace:
		return true
	}
	return false
}

// CanFailover implements the pool failover idempotency hard rules:
//   - 401 / 429 explicit rejection: failover allowed;
//   - timeout / 5xx / network errors: failover only for idempotent methods or when Idempotency-Key is present;
//   - POST/PATCH without an idempotency key must never retry across accounts on timeout or 5xx.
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

// ErrNoCandidate means the pool has no available member.
var ErrNoCandidate = errors.New("httpx: no available connection in the account pool")
