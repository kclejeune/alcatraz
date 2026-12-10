package auth

import (
	"context"
	"net"
	"testing"

	"github.com/kclejeune/alcatraz/api/v1alpha1"
	"github.com/kclejeune/alcatraz/internal/driver"
)

type fakeWhoIs struct {
	peer *driver.PeerIdentity
}

func (f fakeWhoIs) Listen(network, addr string) (net.Listener, error) {
	return net.Listen(network, addr)
}

func (f fakeWhoIs) WhoIs(_ context.Context, _ string) (*driver.PeerIdentity, error) {
	return f.peer, nil
}

func TestOverlayIdentityAuthorizer(t *testing.T) {
	authz, err := NewOverlayIdentityAuthorizer(&v1alpha1.OverlayIdentityAuthConfig{
		AllowedUsers: []string{"Alice@Example.com"},
		AllowedNodes: []string{"laptop.tail123.ts.net."},
		AllowedTags:  []string{"tag:ops"},
	})
	if err != nil {
		t.Fatalf("NewOverlayIdentityAuthorizer: %v", err)
	}

	if id, err := authz.Authorize(
		&driver.PeerIdentity{User: "alice@example.com"},
	); err != nil ||
		id != "user:alice@example.com" {
		t.Fatalf("expected user match, got id=%q err=%v", id, err)
	}
	if id, err := authz.Authorize(
		&driver.PeerIdentity{NodeName: "LAPTOP.tail123.ts.net"},
	); err != nil ||
		id != "node:laptop.tail123.ts.net" {
		t.Fatalf("expected node match, got id=%q err=%v", id, err)
	}
	if id, err := authz.Authorize(
		&driver.PeerIdentity{Tags: []string{"tag:dev", "tag:ops"}},
	); err != nil ||
		id != "tag:tag:ops" {
		t.Fatalf("expected tag match, got id=%q err=%v", id, err)
	}
	if _, err := authz.Authorize(
		&driver.PeerIdentity{User: "mallory@evil.test", Tags: []string{"tag:guest"}},
	); err == nil {
		t.Fatalf("expected unauthorized peer to be rejected")
	}
}

func TestWrapOverlayListener(t *testing.T) {
	rawLn, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen: %v", err)
	}
	defer func() { _ = rawLn.Close() }()

	ln, err := WrapOverlayListener(rawLn, fakeWhoIs{
		peer: &driver.PeerIdentity{User: "alice@example.com"},
	}, &v1alpha1.OverlayIdentityAuthConfig{
		AllowedUsers: []string{"alice@example.com"},
	}, nil)
	if err != nil {
		t.Fatalf("WrapOverlayListener: %v", err)
	}

	done := make(chan struct{})
	go func() {
		defer close(done)
		c, err := net.Dial("tcp", rawLn.Addr().String())
		if err == nil {
			_ = c.Close()
		}
	}()

	conn, err := ln.Accept()
	if err != nil {
		t.Fatalf("Accept: %v", err)
	}
	defer func() { _ = conn.Close() }()
	<-done

	id, ok := PeerIdentityFromConn(conn)
	if !ok || id != "user:alice@example.com" {
		t.Fatalf("expected verified peer identity on conn, got id=%q ok=%v", id, ok)
	}
}
