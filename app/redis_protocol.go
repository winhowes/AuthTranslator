package main

import (
	"bufio"
	"errors"
	"fmt"
	"io"
	"net"
	"strconv"
)

// Bound rate-limit reply lines and bulk payloads before allocation.
func redisReply(conn net.Conn, bulk bool, args ...string) (string, error) {
	// Encode one RESP frame without formatting each argument through an
	// interface. Allocate per request so AUTH values never enter a buffer pool.
	size := 8 + len(args)*10
	for _, a := range args {
		size += len(a)
	}
	buf := make([]byte, 0, size)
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
	if n, err := conn.Write(buf); err != nil {
		return "", err
	} else if n != len(buf) {
		return "", io.ErrShortWrite
	}
	br := bufio.NewReaderSize(conn, 512)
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
		if !bulk || err != nil || n < -1 || n > 512 {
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
		return "", errors.New("Redis command failed")
	default:
		return "", fmt.Errorf("unexpected reply: %q", line[0])
	}
}

func redisCmdInt(conn net.Conn, args ...string) (int64, error) {
	value, err := redisReply(conn, false, args...)
	if err != nil {
		return 0, err
	}
	return strconv.ParseInt(value, 10, 64)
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
