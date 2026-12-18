// Copyright (c) 2026 SamGhosted. All rights reserved.
// Part of SENTINEL / GHOST. Proprietary: no copy, modification or distribution
// without the author's written permission (see LICENSE at the repository root).

//go:build linux

package ctl

import (
	"context"
	"encoding/json"
	"net"
	"os"
	"path/filepath"
	"syscall"
	"testing"
	"time"
)

func TestAuthenticatedSubjectUsesKernelPeerUID(t *testing.T) {
	path := filepath.Join(t.TempDir(), "auth.sock")
	ln, err := net.ListenUnix("unix", &net.UnixAddr{Name: path, Net: "unix"})
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	client, err := net.DialUnix("unix", nil, &net.UnixAddr{Name: path, Net: "unix"})
	if err != nil {
		t.Fatal(err)
	}
	defer client.Close()
	serverConn, err := ln.AcceptUnix()
	if err != nil {
		t.Fatal(err)
	}
	defer serverConn.Close()

	uid := uint32(syscall.Getuid())
	s := &Server{localSubjects: map[uint32]string{uid: "analyst-a"}}
	got, err := s.authenticatedSubject(serverConn, "")
	if err != nil || got != "analyst-a" {
		t.Fatalf("authenticated subject = %q, %v", got, err)
	}
	if _, err := s.authenticatedSubject(serverConn, "analyst-b"); err == nil {
		t.Fatal("accepted a declared subject that differs from the peer UID mapping")
	}

	s.localSubjects = map[uint32]string{uid + 1: "unregistered-peer"}
	if _, err := s.authenticatedSubject(serverConn, ""); err == nil {
		t.Fatal("accepted a peer UID absent from the instance mapping")
	}
}

func TestWorldLocalUserMappingIsUniqueAndRequiresSocketGroup(t *testing.T) {
	gid := uint32(1001)
	base := World{LocalUsers: []WorldLocalUser{{UID: 1001, Subject: "analyst-a"}}, SocketGroupID: &gid}
	if err := base.check(); err != nil {
		t.Fatalf("valid local identity mapping: %v", err)
	}
	dupUID := base
	dupUID.LocalUsers = append(append([]WorldLocalUser(nil), base.LocalUsers...), WorldLocalUser{UID: 1001, Subject: "analyst-b"})
	if err := dupUID.check(); err == nil {
		t.Fatal("accepted duplicate local UID")
	}
	dupSubject := base
	dupSubject.LocalUsers = append(append([]WorldLocalUser(nil), base.LocalUsers...), WorldLocalUser{UID: 1002, Subject: "ANALYST-A"})
	if err := dupSubject.check(); err == nil {
		t.Fatal("accepted duplicate normalized subject")
	}
	noGroup := World{LocalUsers: base.LocalUsers}
	if err := noGroup.check(); err == nil {
		t.Fatal("accepted peer authentication without a restricted socket group")
	}
}

func TestServerAuthenticatesLocalUsersOnSharedSocket(t *testing.T) {
	uid, gid := uint32(syscall.Getuid()), uint32(syscall.Getgid())
	if gid == 0 {
		t.Skip("test requires a non-root analyst socket group")
	}
	data := t.TempDir()
	worldBytes, err := json.Marshal(World{LocalUsers: []WorldLocalUser{{UID: uid, Subject: "analyst-a"}}, SocketGroupID: &gid})
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(data, WorldFile), worldBytes, 0o600); err != nil {
		t.Fatal(err)
	}
	socketDir := filepath.Join(t.TempDir(), "ghost-sock")
	if err := os.Mkdir(socketDir, 0o750); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(socketDir, 0o750); err != nil {
		t.Fatal(err)
	}
	sock := filepath.Join(socketDir, SocketFile)
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	s, err := NewServer(ctx, Config{DataDir: data, Socket: sock, KeyPath: filepath.Join(data, "ledger.key")})
	if err != nil {
		t.Fatal(err)
	}
	done := make(chan error, 1)
	go func() { done <- s.Serve(ctx) }()
	deadline := time.Now().Add(5 * time.Second)
	for {
		if _, err := Call(ctx, sock, OpPing, "", nil); err == nil {
			break
		}
		select {
		case err := <-done:
			t.Fatalf("server stopped before serving: %v", err)
		default:
		}
		if time.Now().After(deadline) {
			t.Fatal("authenticated socket did not become ready")
		}
		time.Sleep(10 * time.Millisecond)
	}
	if fi, err := os.Stat(sock); err != nil || fi.Mode().Perm() != 0o660 {
		t.Fatalf("socket access mode: %v, %v", fi, err)
	}
	if _, err := Call(ctx, sock, OpPing, "analyst-b", nil); err == nil {
		t.Fatal("server accepted a spoofed -as subject")
	}
	if _, err := Call(ctx, sock, OpPing, "analyst-a", nil); err != nil {
		t.Fatalf("server rejected the authenticated subject: %v", err)
	}
	cancel()
	if err := <-done; err != nil {
		t.Fatal(err)
	}
	if err := s.Close(context.Background()); err != nil {
		t.Fatal(err)
	}
}
