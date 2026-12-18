// Copyright (c) 2026 SamGhosted. All rights reserved.
// Part of SENTINEL / GHOST. Proprietary: no copy, modification or distribution
// without the author's written permission (see LICENSE at the repository root).

//go:build windows

package main

import (
	"context"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"time"

	"golang.org/x/sys/windows"
	"golang.org/x/sys/windows/svc"
	"golang.org/x/sys/windows/svc/mgr"
)

// The Windows service (A9): installed to start automatically as
// LocalSystem, restarted after a failure, its state in
// %ProgramData%\GHOST\agent with access for SYSTEM and Administrators only.

const serviceName = "GHOSTAgent"

func defaultConfigPath() string {
	return filepath.Join(programData(), "GHOST", "agent", "agent.json")
}

func programData() string {
	if p := os.Getenv("ProgramData"); p != "" {
		return p
	}
	return `C:\ProgramData`
}

// restrictDir gives dir a protected access list: full control to SYSTEM and
// to the Administrators group, nothing for anyone else.
func restrictDir(dir string) error {
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return err
	}
	sd, err := windows.SecurityDescriptorFromString("D:P(A;OICI;FA;;;SY)(A;OICI;FA;;;BA)")
	if err != nil {
		return err
	}
	dacl, _, err := sd.DACL()
	if err != nil {
		return err
	}
	return windows.SetNamedSecurityInfo(dir, windows.SE_FILE_OBJECT,
		windows.DACL_SECURITY_INFORMATION|windows.PROTECTED_DACL_SECURITY_INFORMATION, nil, nil, dacl, nil)
}

func serviceCommand(sub, cfgPath string, stdout, stderr io.Writer) int {
	fail := func(err error) int { fmt.Fprintln(stderr, "erreur :", err); return 1 }
	if sub == "service" {
		return runService(cfgPath)
	}
	m, err := mgr.Connect()
	if err != nil {
		return fail(fmt.Errorf("gestionnaire de services : %w (lancer la commande en administrateur)", err))
	}
	defer m.Disconnect()
	switch sub {
	case "install":
		exe, err := os.Executable()
		if err != nil {
			return fail(err)
		}
		if _, err := os.Stat(cfgPath); err != nil {
			return fail(fmt.Errorf("configuration %s absente : lancer d'abord ghost-agent enroll", cfgPath))
		}
		if err := restrictDir(filepath.Dir(cfgPath)); err != nil {
			return fail(fmt.Errorf("droits du dossier %s : %w", filepath.Dir(cfgPath), err))
		}
		s, err := m.CreateService(serviceName, exe, mgr.Config{
			DisplayName: "GHOST Agent", StartType: mgr.StartAutomatic,
			Description: "Agent GHOST : journaux d'évènements, inventaire, analyse et intégrité, envoyés à GHOST Blue.",
		}, "service", "-config", cfgPath)
		if err != nil {
			return fail(err)
		}
		defer s.Close()
		_ = s.SetRecoveryActions([]mgr.RecoveryAction{
			{Type: mgr.ServiceRestart, Delay: 10 * time.Second}, {Type: mgr.ServiceRestart, Delay: 30 * time.Second},
			{Type: mgr.ServiceRestart, Delay: 2 * time.Minute}}, 86400)
		fmt.Fprintf(stdout, "service %s installé (démarrage automatique, compte LocalSystem) ; configuration %s\n", serviceName, cfgPath)
		return 0
	case "uninstall":
		s, err := m.OpenService(serviceName)
		if err != nil {
			return fail(err)
		}
		defer s.Close()
		_, _ = s.Control(svc.Stop)
		if err := s.Delete(); err != nil {
			return fail(err)
		}
		fmt.Fprintf(stdout, "service %s supprimé ; l'état (%s) est conservé : le supprimer à la main si besoin\n", serviceName, filepath.Dir(cfgPath))
		return 0
	case "start":
		s, err := m.OpenService(serviceName)
		if err != nil {
			return fail(err)
		}
		defer s.Close()
		if err := s.Start(); err != nil {
			return fail(err)
		}
		fmt.Fprintln(stdout, "service démarré")
		return 0
	case "stop":
		s, err := m.OpenService(serviceName)
		if err != nil {
			return fail(err)
		}
		defer s.Close()
		if _, err := s.Control(svc.Stop); err != nil {
			return fail(err)
		}
		fmt.Fprintln(stdout, "arrêt demandé")
		return 0
	}
	return fail(errors.New("sous-commande inconnue"))
}

type handler struct{ cfgPath string }

func (h handler) Execute(_ []string, req <-chan svc.ChangeRequest, st chan<- svc.Status) (bool, uint32) {
	st <- svc.Status{State: svc.StartPending}
	ctx, cancel := context.WithCancel(context.Background())
	logf, err := os.OpenFile(filepath.Join(filepath.Dir(h.cfgPath), "agent.log"), os.O_CREATE|os.O_APPEND|os.O_WRONLY, 0o600)
	if err != nil {
		cancel()
		return true, 1
	}
	defer logf.Close()
	done := make(chan int, 1)
	go func() { done <- runWithContext(ctx, []string{"run", "-config", h.cfgPath}, logf, logf) }()
	st <- svc.Status{State: svc.Running, Accepts: svc.AcceptStop | svc.AcceptShutdown}
	for {
		select {
		case c := <-req:
			switch c.Cmd {
			case svc.Interrogate:
				st <- c.CurrentStatus
			case svc.Stop, svc.Shutdown:
				st <- svc.Status{State: svc.StopPending}
				cancel()
				select {
				case code := <-done:
					return false, uint32(code)
				case <-time.After(20 * time.Second):
					return false, 0
				}
			}
		case code := <-done:
			cancel()
			return code != 0, uint32(code)
		}
	}
}

func runService(cfgPath string) int {
	if inService, _ := svc.IsWindowsService(); !inService {
		fmt.Fprintln(os.Stderr, "erreur : « service » est lancé par le gestionnaire de services ; utiliser install puis start")
		return 2
	}
	if err := svc.Run(serviceName, handler{cfgPath: cfgPath}); err != nil {
		return 1
	}
	return 0
}

// secureDir creates dir for SYSTEM and Administrators only.
func secureDir(dir string) error { return restrictDir(dir) }
