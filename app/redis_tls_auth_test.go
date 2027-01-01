package main

import (
	"bufio"
	"crypto/rand"
	"crypto/rsa"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"errors"
	"math/big"
	"net"
	"os"
	"path/filepath"
	"testing"
	"time"
)

// Independent wire fixture for a one-second window with limit one and key "k".
const fixedWindowKey = "authtranslator:v1:fixed_window:1:1000000000:8254c329a92850f6d539dd376f4816ee2764517da5e0235514af433164480d7a"

func checkFixedWindowCommand(t *testing.T, br *bufio.Reader, key, ttl string) {
	t.Helper()
	cmd, args := parseRedisCommand(t, br)
	if cmd != "EVAL" || len(args) != 4 || args[0] != redisFixedWindow || args[1] != "1" || args[2] != key || args[3] != ttl {
		t.Errorf("unexpected fixed-window command %s %v", cmd, args)
	}
}

func TestRateLimiterRedisAuth(t *testing.T) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	done := make(chan struct{})
	go func() {
		defer close(done)
		c, err := ln.Accept()
		if err != nil {
			return
		}
		defer c.Close()
		br := bufio.NewReader(c)
		if cmd, args := parseRedisCommand(t, br); cmd != "AUTH" {
			t.Errorf("cmd %s, want AUTH", cmd)
			return
		} else if len(args) != 1 || args[0] != "pw" {
			t.Errorf("AUTH args %v, want [pw]", args)
			return
		}
		c.Write([]byte("+OK\r\n"))
		checkFixedWindowCommand(t, br, fixedWindowKey, "1000")
		c.Write([]byte(":1\r\n"))
	}()
	oldAddr := *redisAddr
	oldTimeout := *redisTimeout
	*redisAddr = "redis://:pw@" + ln.Addr().String()
	*redisTimeout = time.Second
	rl := NewRateLimiter(1, time.Second, "")
	defer func() {
		rl.Stop()
		*redisAddr = oldAddr
		*redisTimeout = oldTimeout
	}()
	if !rl.Allow("k") {
		t.Fatal("allow failed")
	}
	<-done
}

func TestRateLimiterRedisAuthUsername(t *testing.T) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	done := make(chan struct{})
	go func() {
		defer close(done)
		c, err := ln.Accept()
		if err != nil {
			return
		}
		defer c.Close()
		br := bufio.NewReader(c)
		if cmd, args := parseRedisCommand(t, br); cmd != "AUTH" {
			t.Errorf("cmd %s, want AUTH", cmd)
			return
		} else if len(args) != 2 || args[0] != "user" || args[1] != "pw" {
			t.Errorf("AUTH args %v, want [user pw]", args)
			return
		}
		c.Write([]byte("+OK\r\n"))
		checkFixedWindowCommand(t, br, fixedWindowKey, "1000")
		c.Write([]byte(":1\r\n"))
	}()
	oldAddr := *redisAddr
	oldTimeout := *redisTimeout
	*redisAddr = "redis://user:pw@" + ln.Addr().String()
	*redisTimeout = time.Second
	rl := NewRateLimiter(1, time.Second, "")
	defer func() {
		rl.Stop()
		*redisAddr = oldAddr
		*redisTimeout = oldTimeout
	}()
	if !rl.Allow("k") {
		t.Fatal("allow failed")
	}
	<-done
}

func TestRateLimiterRedisTLSAuthRequiresVerification(t *testing.T) {
	key, _ := rsa.GenerateKey(rand.Reader, 2048)
	tmpl := &x509.Certificate{
		SerialNumber: big.NewInt(1),
		Subject:      pkix.Name{CommonName: "srv"},
		ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
		KeyUsage:     x509.KeyUsageDigitalSignature,
		NotBefore:    time.Now().Add(-time.Hour),
		NotAfter:     time.Now().Add(time.Hour),
		IPAddresses:  []net.IP{net.ParseIP("127.0.0.1")},
	}
	der, _ := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	certPEM := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})
	keyPEM := pem.EncodeToMemory(&pem.Block{Type: "RSA PRIVATE KEY", Bytes: x509.MarshalPKCS1PrivateKey(key)})
	cert, _ := tls.X509KeyPair(certPEM, keyPEM)

	ln, err := tls.Listen("tcp", "127.0.0.1:0", &tls.Config{Certificates: []tls.Certificate{cert}})
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	hsErr := make(chan error, 1)
	go func() {
		c, err := ln.Accept()
		if err != nil {
			hsErr <- err
			return
		}
		defer c.Close()
		hsErr <- c.(*tls.Conn).Handshake()
	}()
	oldAddr := *redisAddr
	oldTimeout := *redisTimeout
	*redisAddr = "rediss://:pw@" + ln.Addr().String()
	*redisTimeout = time.Second
	rl := NewRateLimiter(1, time.Second, "")
	defer func() {
		rl.Stop()
		*redisAddr = oldAddr
		*redisTimeout = oldTimeout
	}()
	if _, err := rl.allowRedis("k"); err == nil {
		t.Fatal("expected TLS verification error")
	} else {
		var unknownAuthorityErr x509.UnknownAuthorityError
		if !errors.As(err, &unknownAuthorityErr) {
			t.Fatalf("expected x509.UnknownAuthorityError, got %v", err)
		}
	}
	if err := <-hsErr; err == nil {
		t.Fatal("expected server handshake error")
	}
}

func TestRateLimiterRedisTLSWithCA(t *testing.T) {
	key, _ := rsa.GenerateKey(rand.Reader, 2048)
	tmpl := &x509.Certificate{
		SerialNumber: big.NewInt(1),
		Subject:      pkix.Name{CommonName: "srv"},
		ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
		KeyUsage:     x509.KeyUsageDigitalSignature,
		NotBefore:    time.Now().Add(-time.Hour),
		NotAfter:     time.Now().Add(time.Hour),
		IPAddresses:  []net.IP{net.ParseIP("127.0.0.1")},
	}
	der, _ := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	certPEM := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})
	keyPEM := pem.EncodeToMemory(&pem.Block{Type: "RSA PRIVATE KEY", Bytes: x509.MarshalPKCS1PrivateKey(key)})
	cert, _ := tls.X509KeyPair(certPEM, keyPEM)

	caFile, err := os.CreateTemp("", "redis-ca*.pem")
	if err != nil {
		t.Fatal(err)
	}
	defer os.Remove(caFile.Name())
	if _, err := caFile.Write(certPEM); err != nil {
		t.Fatal(err)
	}
	caFile.Close()

	ln, err := tls.Listen("tcp", "127.0.0.1:0", &tls.Config{Certificates: []tls.Certificate{cert}})
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	go func() {
		c, err := ln.Accept()
		if err != nil {
			return
		}
		defer c.Close()
		br := bufio.NewReader(c)
		checkFixedWindowCommand(t, br, fixedWindowKey, "1000")
		c.Write([]byte(":1\r\n"))
	}()

	oldAddr := *redisAddr
	oldTimeout := *redisTimeout
	oldCA := *redisCA
	*redisAddr = "rediss://" + ln.Addr().String()
	*redisTimeout = time.Second
	*redisCA = caFile.Name()
	rl := NewRateLimiter(1, time.Second, "")
	defer func() {
		rl.Stop()
		*redisAddr = oldAddr
		*redisTimeout = oldTimeout
		*redisCA = oldCA
	}()

	if !rl.Allow("k") {
		t.Fatal("allow failed with CA")
	}
}

func TestRateLimiterRedisTLSInvalidCA(t *testing.T) {
	oldAddr := *redisAddr
	oldCA := *redisCA
	*redisAddr = "rediss://127.0.0.1:0"
	badCA, err := os.CreateTemp("", "bad-ca*.pem")
	if err != nil {
		t.Fatal(err)
	}
	defer os.Remove(badCA.Name())
	if _, err := badCA.Write([]byte("not a cert")); err != nil {
		t.Fatal(err)
	}
	badCA.Close()
	*redisCA = badCA.Name()

	rl := NewRateLimiter(1, time.Second, "")
	defer func() {
		rl.Stop()
		*redisAddr = oldAddr
		*redisCA = oldCA
	}()

	if _, err := rl.allowRedis("k"); err == nil {
		t.Fatal("expected CA load error")
	}
}

func TestRateLimiterRedisTLSVerify(t *testing.T) {
	caKey, _ := rsa.GenerateKey(rand.Reader, 1024)
	caTmpl := &x509.Certificate{
		SerialNumber:          big.NewInt(1),
		IsCA:                  true,
		KeyUsage:              x509.KeyUsageCertSign,
		BasicConstraintsValid: true,
		NotBefore:             time.Now().Add(-time.Hour),
		NotAfter:              time.Now().Add(time.Hour),
	}
	caDER, _ := x509.CreateCertificate(rand.Reader, caTmpl, caTmpl, &caKey.PublicKey, caKey)
	caPEM := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: caDER})

	srvKey, _ := rsa.GenerateKey(rand.Reader, 1024)
	srvTmpl := &x509.Certificate{
		SerialNumber: big.NewInt(2),
		Subject:      pkix.Name{CommonName: "srv"},
		ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
		KeyUsage:     x509.KeyUsageDigitalSignature,
		NotBefore:    time.Now().Add(-time.Hour),
		NotAfter:     time.Now().Add(time.Hour),
		IPAddresses:  []net.IP{net.ParseIP("127.0.0.1")},
	}
	srvDER, _ := x509.CreateCertificate(rand.Reader, srvTmpl, caTmpl, &srvKey.PublicKey, caKey)
	srvCertPEM := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: srvDER})
	srvKeyPEM := pem.EncodeToMemory(&pem.Block{Type: "RSA PRIVATE KEY", Bytes: x509.MarshalPKCS1PrivateKey(srvKey)})
	cert, _ := tls.X509KeyPair(srvCertPEM, srvKeyPEM)

	ln, err := tls.Listen("tcp", "127.0.0.1:0", &tls.Config{Certificates: []tls.Certificate{cert}})
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	done := make(chan struct{})
	go func() {
		defer close(done)
		c, err := ln.Accept()
		if err != nil {
			return
		}
		defer c.Close()
		br := bufio.NewReader(c)
		if cmd, _ := parseRedisCommand(t, br); cmd != "AUTH" {
			t.Errorf("cmd %s, want AUTH", cmd)
			return
		}
		c.Write([]byte("+OK\r\n"))
		checkFixedWindowCommand(t, br, fixedWindowKey, "1000")
		c.Write([]byte(":1\r\n"))
	}()
	caFile := filepath.Join(t.TempDir(), "ca.pem")
	os.WriteFile(caFile, caPEM, 0600)
	oldAddr := *redisAddr
	oldTimeout := *redisTimeout
	oldCA := *redisCA
	*redisAddr = "rediss://:pw@" + ln.Addr().String()
	*redisTimeout = time.Second
	*redisCA = caFile
	rl := NewRateLimiter(1, time.Second, "")
	defer func() {
		rl.Stop()
		*redisAddr = oldAddr
		*redisTimeout = oldTimeout
		*redisCA = oldCA
	}()
	if !rl.Allow("k") {
		t.Fatal("allow failed")
	}
	<-done
}
