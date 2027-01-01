package main

import (
	"bufio"
	"errors"
	"fmt"
	"io"
	"net"
	"strconv"
	"sync"
)

const maxRedisReply = 512

// Only rate-limit scripts use this pool. They contain configuration
// constants and opaque key digests. Never retain AUTH or its response.
type redisBuffers struct {
	frame  [2048]byte
	reader *bufio.Reader
}

var redisScriptBuffers = sync.Pool{New: func() any {
	return &redisBuffers{reader: bufio.NewReaderSize(nil, maxRedisReply)}
}}

func (b *redisBuffers) release() {
	b.reader.Reset(nil)
	redisScriptBuffers.Put(b)
}

func redisReply(conn net.Conn, bulk bool, args ...string) (string, error) {
	var frame []byte
	var reader *bufio.Reader
	if len(args) > 0 && (args[0] == "EVAL" || args[0] == "EVALSHA") {
		b := redisScriptBuffers.Get().(*redisBuffers)
		defer b.release()
		frame = b.frame[:0]
		reader = b.reader
		reader.Reset(conn)
	} else {
		size := 8 + len(args)*10
		for _, a := range args {
			size += len(a)
		}
		frame = make([]byte, 0, size)
		reader = bufio.NewReaderSize(conn, maxRedisReply)
	}
	buf := appendRedisCommand(frame, args)
	if n, err := conn.Write(buf); err != nil {
		return "", err
	} else if n != len(buf) {
		return "", io.ErrShortWrite
	}
	return readRedisReply(reader, bulk)
}

// A larger command can outgrow the scratch slice. Its backing array
// stays local to this call.
func appendRedisCommand(buf []byte, args []string) []byte {
	buf = append(buf, '*')
	buf = strconv.AppendInt(buf, int64(len(args)), 10)
	buf = append(buf, '\r', '\n')
	for _, a := range args {
		buf = append(buf, '$')
		buf = strconv.AppendInt(buf, int64(len(a)), 10)
		buf = append(buf, '\r', '\n')
		buf = append(buf, a...)
		buf = append(buf, '\r', '\n')
	}
	return buf
}

// Bound rate-limit reply lines and bulk payloads before allocation.
func readRedisReply(br *bufio.Reader, bulk bool) (string, error) {
	line, err := br.ReadSlice('\n')
	if err != nil {
		return "", err
	}
	if len(line) < 3 || line[len(line)-2] != '\r' {
		return "", errors.New("malformed Redis reply")
	}
	value := string(line[1 : len(line)-2])
	switch line[0] {
	case '+', ':':
		return value, nil
	case '$':
		n, err := strconv.Atoi(value)
		if !bulk || err != nil || n < -1 || n > maxRedisReply {
			return "", errors.New("invalid Redis bulk length")
		}
		if n == -1 {
			return "", nil
		}
		payload := make([]byte, n+2)
		if _, err := io.ReadFull(br, payload); err != nil {
			return "", err
		}
		if payload[n] != '\r' || payload[n+1] != '\n' {
			return "", errors.New("malformed Redis bulk reply")
		}
		return string(payload[:n]), nil
	case '-':
		return "", redisCommandError(value)
	default:
		return "", fmt.Errorf("unexpected reply: %q", line[0])
	}
}

func redisCmdInt(conn net.Conn, args ...string) (int64, error) {
	value, err := redisCmdString(conn, args...)
	if err != nil {
		return 0, err
	}
	code, err := strconv.ParseInt(value, 10, 64)
	if err != nil {
		return 0, errors.New("invalid Redis integer")
	}
	return code, nil
}

func redisCmdString(conn net.Conn, args ...string) (string, error) {
	return redisReply(conn, true, args...)
}

func redisCmd(conn net.Conn, args ...string) error {
	value, err := redisReply(conn, false, args...)
	if err == nil && value != "OK" {
		return errors.New("unexpected Redis acknowledgement")
	}
	return err
}
