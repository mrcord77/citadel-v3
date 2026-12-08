//go:build linux

package main

import (
	"context"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"log"
	"net"
	"os"
	"path/filepath"
	"strconv"
	"time"
)

// Each link has a single supervisor-owned listener, one fixed upstream, and one
// permitted peer certificate. It cannot choose a route from application bytes.
type providerLink struct {
	client   bool
	upstream string
	localUID uint32
	config   *tls.Config
}

func newProviderLink(args []string) (*providerLink, error) {
	client := args[0] == "link-client"
	if (!client && len(args) != 6) || (client && len(args) != 8) {
		return nil, errors.New("link-server UPSTREAM_SOCKET CA CERT KEY PEER_CERT_SHA256 | link-client HOST:PORT CA CERT KEY PEER_CERT_SHA256 SERVER_DNS API_UID (listener fd 3)")
	}
	cert, err := tls.LoadX509KeyPair(args[3], args[4])
	if err != nil {
		return nil, err
	}
	pem, err := os.ReadFile(args[2])
	if err != nil {
		return nil, err
	}
	roots := x509.NewCertPool()
	if !roots.AppendCertsFromPEM(pem) {
		return nil, errors.New("invalid trust roots")
	}
	pin, err := hex.DecodeString(args[5])
	if err != nil || len(pin) != 32 {
		return nil, errors.New("expected peer certificate SHA-256 in hex")
	}
	cfg := &tls.Config{
		MinVersion: tls.VersionTLS13, MaxVersion: tls.VersionTLS13,
		CurvePreferences: []tls.CurveID{tls.X25519MLKEM768}, Certificates: []tls.Certificate{cert},
		SessionTicketsDisabled: true, NextProtos: []string{"citadel-kem/1"},
		VerifyConnection: func(info tls.ConnectionState) error {
			if len(info.VerifiedChains) == 0 || info.NegotiatedProtocol != "citadel-kem/1" || info.CurveID != tls.X25519MLKEM768 {
				return errors.New("unverified provider link")
			}
			if sha256.Sum256(info.PeerCertificates[0].Raw) != [32]byte(pin) {
				return errors.New("unexpected provider link identity")
			}
			return nil
		},
	}
	link := &providerLink{client: client, upstream: args[1], config: cfg}
	if client {
		if _, _, err := net.SplitHostPort(args[1]); err != nil {
			return nil, err
		}
		uid, err := strconv.ParseUint(args[7], 10, 32)
		if err != nil {
			return nil, err
		}
		if args[6] == "" {
			return nil, errors.New("expected server identity")
		}
		link.localUID = uint32(uid)
		cfg.RootCAs = roots
		cfg.ServerName = args[6]
	} else {
		if !filepath.IsAbs(args[1]) {
			return nil, errors.New("expected absolute provider socket")
		}
		cfg.ClientCAs = roots
		cfg.ClientAuth = tls.RequireAndVerifyClientCert
	}
	return link, nil
}

func (link *providerLink) forward(in net.Conn) error {
	defer in.Close()
	deadline := time.Now().Add(15 * time.Second)
	if err := in.SetDeadline(deadline); err != nil {
		return err
	}
	ctx, cancel := context.WithTimeout(context.Background(), 4*time.Second)
	defer cancel()
	var local net.Conn
	var secure *tls.Conn
	dialer := net.Dialer{}
	if link.client {
		uid, ok := peerContext(ctx, in).Value(peerKey{}).(uint32)
		if !ok || uid != link.localUID {
			return errors.New("unexpected local client")
		}
		raw, err := dialer.DialContext(ctx, "tcp", link.upstream)
		if err != nil {
			return err
		}
		defer raw.Close()
		if err = raw.SetDeadline(deadline); err != nil {
			return err
		}
		local = in
		secure = tls.Client(raw, link.config)
	} else {
		secure = tls.Server(in, link.config)
	}
	if err := secure.HandshakeContext(ctx); err != nil {
		return err
	}
	if !link.client {
		var err error
		local, err = dialer.DialContext(ctx, "unix", link.upstream)
		if err != nil {
			return err
		}
		defer local.Close()
		if err = local.SetDeadline(deadline); err != nil {
			return err
		}
	}
	defer secure.Close()
	done := make(chan error, 1)
	go func() {
		_, err := io.Copy(secure, local)
		if err == nil {
			err = secure.CloseWrite()
		}
		if err != nil {
			secure.SetDeadline(time.Now())
		}
		done <- err
	}()
	_, err := io.Copy(local, secure)
	// Honor a half-close so a peer can finish its response after receiving EOF.
	local.(*net.UnixConn).CloseWrite()
	if err != nil {
		local.SetReadDeadline(time.Now())
	}
	other := <-done
	if err != nil {
		return err
	}
	return other
}

func runProviderLink(args []string) error {
	link, err := newProviderLink(args)
	if err != nil {
		return err
	}
	f := os.NewFile(3, "activated listener")
	if f == nil {
		return errors.New("missing listener fd 3")
	}
	ln, err := net.FileListener(f)
	f.Close()
	if err != nil {
		return err
	}
	defer ln.Close()
	if _, ok := ln.(*net.UnixListener); link.client && !ok {
		return errors.New("client link needs Unix listener")
	}
	if _, ok := ln.(*net.TCPListener); !link.client && !ok {
		return errors.New("server link needs TCP listener")
	}
	slots := make(chan struct{}, 128)
	for {
		slots <- struct{}{}
		c, err := ln.Accept()
		if err != nil {
			return fmt.Errorf("accept link: %w", err)
		}
		go func() {
			defer func() { <-slots }()
			if err := link.forward(c); err != nil {
				log.Printf("provider link closed: %v", err)
			}
		}()
	}
}
