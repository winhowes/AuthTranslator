package main

import (
	"context"
	"errors"
	"net"
	"strings"

	"github.com/winhowes/AuthTranslator/app/internal/rotation"
)

var oauthRefreshStore *rotation.Store

func configureRefreshStore(value string, redis *redisSettings) (*rotation.Store, error) {
	if dir, ok := strings.CutPrefix(value, "file:"); ok {
		return rotation.Directory(dir, !*checkOnly)
	}
	switch value {
	case "memory":
		return nil, nil
	case "auto":
		if redis == nil {
			return nil, nil
		}
	case "redis":
		if redis == nil {
			return nil, errors.New("-oauth-refresh-store redis requires -redis-addr or -redis-addr-ref")
		}
	default:
		return nil, errors.New("-oauth-refresh-store must be auto, memory, redis or file:<directory>")
	}
	return rotation.NewWithSessions("redis", func() (rotation.Backend, func()) {
		r := &redisRefresh{server: redis}
		return r, r.close
	}), nil
}

type redisRefresh struct {
	server *redisSettings
	conn   net.Conn
}

func (r *redisRefresh) close() {
	if r.conn != nil {
		r.conn.Close()
		r.conn = nil
	}
}

const refreshPrefix = "authtranslator:v1:oauth:"

// A single-key comparison protects both acquisition and completion. Never
// expire a reservation and hand an already spent credential to a new owner.
const swapRefresh = `local current = redis.call("GET", KEYS[1])
if current then
  if current == ARGV[2] then return 1 end
  if ARGV[1] == "" or current ~= ARGV[1] then return 0 end
elseif ARGV[1] ~= "" then
  return 0
end
redis.call("SET", KEYS[1], ARGV[2])
return 1`

func (r *redisRefresh) Read(ctx context.Context, id string) (string, error) {
	reused := r.conn != nil
	value, err := r.command(ctx, redisRefreshRecord, "GET", refreshPrefix+id)
	if err != nil && reused && ctx.Err() == nil {
		// A connection can go stale while waiting for another replica.
		return r.command(ctx, redisRefreshRecord, "GET", refreshPrefix+id)
	}
	return value, err
}

func (r *redisRefresh) CompareAndSwap(ctx context.Context, id, before, after string) (bool, error) {
	value, err := r.command(ctx, redisSwapResult, "EVAL", swapRefresh, "1", refreshPrefix+id, before, after)
	return value == "1", err
}

// One exchange owns this connection. Discard it on error or cancellation
// so a retry cannot consume a previous command's reply.
func (r *redisRefresh) command(ctx context.Context, kind redisReplyKind, args ...string) (string, error) {
	conn, err := r.server.connect(ctx, r.conn)
	r.conn = conn
	if err != nil {
		return "", err
	}
	stop := context.AfterFunc(ctx, func() { conn.Close() })
	value, err := redisReply(conn, kind, args...)
	if !stop() || err != nil {
		r.close()
	}
	return value, err
}

func drainRefreshStore(ctx context.Context, store *rotation.Store) {
	if err := store.Shutdown(ctx); err != nil {
		logger.Error("failed to drain OAuth refresh state", "reason", err.Error())
	}
}
