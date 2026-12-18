// Copyright (c) 2026 SamGhosted. All rights reserved.
// Part of SENTINEL / GHOST. Proprietary: no copy, modification or distribution
// without the author's written permission (see LICENSE at the repository root).

// Command smtpcheck sends one alert through GHOST's email channel to the
// laboratory relay (STARTTLS required), for the permanent laboratory
// (roadmap C1). It uses the channel exactly as ghostd does.
package main

import (
	"context"
	"fmt"
	"os"
	"time"

	"github.com/SamGhosted/SENTINEL/ghost/internal/blue/notify"
)

func main() {
	e, err := notify.NewEmail(os.Getenv("SMTP_ADDR"), "", "", "ghost@labo.test", "soc@labo.test", time.Now)
	if err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	m := notify.Message{Alert: "labo-" + os.Getenv("RUN_ID"), Rule: "labo.smtp", Title: "Essai du labo " + os.Getenv("RUN_ID"), Severity: "high", Org: "Labo " + os.Getenv("RUN_ID")}
	if err := e.Send(ctx, m); err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
	fmt.Println("sent")
}
