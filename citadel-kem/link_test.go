//go:build linux

package main

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"encoding/hex"
	"encoding/pem"
	"errors"
	"math/big"
	"net"
	"os"
	"path/filepath"
	"testing"
	"time"
)

// Negative handshakes use the real server config; the server must authenticate
// before opening the upstream provider socket.
func TestProviderLinkHandshake(t *testing.T) {
	dir := t.TempDir()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	template := &x509.Certificate{SerialNumber: big.NewInt(1), NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(time.Hour), IsCA: true, BasicConstraintsValid: true, KeyUsage: x509.KeyUsageCertSign | x509.KeyUsageDigitalSignature, DNSNames: []string{"provider.test"}, ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth, x509.ExtKeyUsageClientAuth}}
	der, err := x509.CreateCertificate(rand.Reader, template, template, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	keyDER, err := x509.MarshalECPrivateKey(key)
	if err != nil {
		t.Fatal(err)
	}
	cert := filepath.Join(dir, "cert")
	secret := filepath.Join(dir, "key")
	for path, block := range map[string]pem.Block{cert: {Type: "CERTIFICATE", Bytes: der}, secret: {Type: "EC PRIVATE KEY", Bytes: keyDER}} {
		if err = os.WriteFile(path, pem.EncodeToMemory(&block), 0600); err != nil {
			t.Fatal(err)
		}
	}
	sum := sha256.Sum256(der)
	pin := hex.EncodeToString(sum[:])
	server, err := newProviderLink([]string{"link-server", "/provider", cert, cert, secret, pin})
	if err != nil {
		t.Fatal(err)
	}
	client, err := newProviderLink([]string{"link-client", "127.0.0.1:1", cert, cert, secret, pin, "provider.test", "1"})
	if err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct {
		name   string
		change func(*tls.Config)
		accept bool
	}{
		{"mutually_authenticated_hybrid", func(*tls.Config) {}, true},
		{"missing_client_cert", func(c *tls.Config) { c.Certificates = nil }, false},
		{"classical_only", func(c *tls.Config) { c.CurvePreferences = []tls.CurveID{tls.X25519} }, false},
		{"wrong_protocol", func(c *tls.Config) { c.NextProtos = []string{"other"} }, false},
		{"unknown_server_CA", func(c *tls.Config) { c.RootCAs = x509.NewCertPool() }, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			cfg := client.config.Clone()
			tc.change(cfg)
			ln, err := net.Listen("tcp", "127.0.0.1:0")
			if err != nil {
				t.Fatal(err)
			}
			defer ln.Close()
			ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
			defer cancel()
			result := make(chan error, 1)
			go func() {
				a, err := ln.Accept()
				if err == nil {
					defer a.Close()
					err = tls.Server(a, server.config).HandshakeContext(ctx)
				}
				result <- err
			}()
			b, err := net.DialTimeout("tcp", ln.Addr().String(), time.Second)
			if err != nil {
				t.Fatal(err)
			}
			clientErr := tls.Client(b, cfg).HandshakeContext(ctx)
			b.Close()
			if tc.name == "unknown_server_CA" {
				var badRoot x509.UnknownAuthorityError
				if !errors.As(clientErr, &badRoot) {
					t.Fatalf("expected untrusted CA, got %v", clientErr)
				}
			}
			if ctx.Err() != nil {
				t.Fatal(ctx.Err())
			}
			if ok := (<-result) == nil; ok != tc.accept {
				t.Fatalf("server accepted=%t; want %t", ok, tc.accept)
			}
		})
	}
}
