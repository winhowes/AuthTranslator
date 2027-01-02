package main

import (
	"context"
	"errors"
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
	return rotation.New("redis", redisRefresh{redis}), nil
}

type redisRefresh struct{ server *redisSettings }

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

func (r redisRefresh) Read(ctx context.Context, id string) (string, error) {
	return r.command(ctx, redisRefreshRecord, "GET", refreshPrefix+id)
}

func (r redisRefresh) CompareAndSwap(ctx context.Context, id, before, after string) (bool, error) {
	value, err := r.command(ctx, redisSwapResult, "EVAL", swapRefresh, "1", refreshPrefix+id, before, after)
	return value == "1", err
}

// Only cache misses reach this path. Give each command a dedicated,
// cancellable connection. Never fall back to a replica's stale local state.
func (r redisRefresh) command(ctx context.Context, kind redisReplyKind, args ...string) (string, error) {
	conn, err := r.server.connect(ctx, nil)
	if err != nil {
		return "", err
	}
	defer conn.Close()
	defer context.AfterFunc(ctx, func() { conn.Close() })()
	return redisReply(conn, kind, args...)
}

func drainRefreshStore(ctx context.Context, store *rotation.Store) {
	if err := store.Shutdown(ctx); err != nil {
		logger.Error("failed to drain OAuth refresh state", "reason", err.Error())
	}
}
