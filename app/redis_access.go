package main

import (
	"context"
	"errors"
	"strconv"
	"time"

	"github.com/winhowes/AuthTranslator/app/internal/credentials"
)

var oauthAccessStore credentials.AccessStore

func configureAccessStore(mode string, redis *redisSettings) (credentials.AccessStore, error) {
	switch mode {
	case "memory":
		return nil, nil
	case "auto":
		if redis == nil {
			return nil, nil
		}
	case "redis":
		if redis == nil {
			return nil, errors.New("-oauth-access-cache redis requires -redis-addr or -redis-addr-ref")
		}
	default:
		return nil, errors.New("-oauth-access-cache must be auto, memory or redis")
	}
	return func() credentials.AccessSession { return &redisOAuth{server: redis} }, nil
}

const accessPrefix = refreshPrefix + "access:"

// The cache and the durable grant use distinct keys. Compare a random
// record version so late writers and 401s cannot retire a newer token.
// A Redis account with only the original GET/SET/EVAL permissions can
// invalidate the value by replacing it with a one-millisecond tombstone.
const replaceAccess = `local current = redis.call("GET", KEYS[1])
if current then
  if current == ARGV[2] then return 1 end
  if ARGV[1] == "" or string.sub(current,1,tonumber(ARGV[4])) ~= ARGV[1] then return 0 end
elseif ARGV[1] ~= "" then
  return 0
end
if ARGV[2] == "" then
  local deleted = redis.pcall("DEL", KEYS[1])
  if type(deleted) == "table" and deleted.err then
    redis.call("SET",KEYS[1],"invalid","PX",1)
  end
else
  redis.call("SET",KEYS[1],ARGV[2],"PX",ARGV[3])
end
return 1`

func (r *redisOAuth) Lookup(ctx context.Context, id string) (string, error) {
	raw, err := r.read(ctx, redisAccessRecord, accessPrefix+id)
	if err != nil && ctx.Err() == nil {
		// Redis errors can echo command arguments. Do not log them.
		logger.Warn("OAuth access cache unavailable", "operation", "read")
	}
	return raw, err
}

func (r *redisOAuth) Replace(ctx context.Context, id, version, value string, ttl time.Duration) (bool, error) {
	ms := strconv.FormatInt(max(1, ttl.Milliseconds()), 10)
	args := []string{"EVAL", replaceAccess, "1", accessPrefix + id, version, value, ms, strconv.Itoa(credentials.AccessVersionSize)}
	result, err := r.command(ctx, redisSwapResult, args...)
	if err != nil && ctx.Err() == nil {
		// A client may lose its connection during the provider request.
		// Repeating this CAS cannot extend an already published token.
		result, err = r.command(ctx, redisSwapResult, args...)
	}
	if err != nil && !errors.Is(ctx.Err(), context.Canceled) {
		logger.Warn("OAuth access cache unavailable", "operation", "write")
	}
	return result == "1", err
}
