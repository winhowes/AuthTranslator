package main

import (
	"crypto/sha1"
	"encoding/hex"
	"errors"
	"net"
	"strings"
	"sync/atomic"
)

// Cache script IDs per backend, shared by all of its limiters. An initial
// EVAL both runs the script and primes the cache without SCRIPT permissions.
type redisScript struct {
	source, id string
	mode       atomic.Uint32
}

const (
	scriptCold uint32 = iota
	scriptCached
	scriptInline
)

func newRedisScript(source string) *redisScript {
	s := &redisScript{source: source}
	// Redis defines script IDs as SHA-1 of the public source. Keep using
	// EVAL when the runtime disallows SHA-1 (e.g. FIPS-only mode).
	h := sha1.New()
	if _, err := h.Write([]byte(source)); err == nil {
		s.id = hex.EncodeToString(h.Sum(nil))
	}
	return s
}

func (s *redisScript) run(conn net.Conn, key string, params ...string) (int64, error) {
	// Each limiter script takes one key and up to five arguments.
	var frame [9]string
	args := append(frame[:0], "EVAL", s.source, "1", key)
	args = append(args, params...)
	if s.mode.Load() == scriptCached {
		args[0], args[1] = "EVALSHA", s.id
		code, err := redisCmdInt(conn, args...)
		switch err {
		case errRedisNoScript:
			// The server lost the script, for example after a restart.
		case errRedisNoEvalSHA:
			s.mode.Store(scriptInline)
		default:
			// Never replay an ambiguous result. It may have consumed quota.
			return code, err
		}
		args[0], args[1] = "EVAL", s.source
	}
	code, err := redisCmdInt(conn, args...)
	if err == nil && s.id != "" {
		s.mode.CompareAndSwap(scriptCold, scriptCached)
	}
	return code, err
}

var (
	errRedisNoScript  = errors.New("Redis script missing")
	errRedisNoEvalSHA = errors.New("Redis EVALSHA unavailable")
)

// Only these replies establish that Redis did not execute the script.
// Keep server-provided details, which can contain command arguments, private.
func redisCommandError(reply string) error {
	kind, detail, _ := strings.Cut(reply, " ")
	switch {
	case kind == "NOSCRIPT":
		return errRedisNoScript
	case kind == "NOPERM" && strings.HasSuffix(strings.ToLower(detail), "'evalsha' command"),
		kind == "ERR" && strings.HasPrefix(strings.ToLower(detail), "unknown command 'evalsha'"):
		return errRedisNoEvalSHA
	default:
		return errors.New("Redis command failed")
	}
}
