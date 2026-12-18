// Copyright (c) 2026 SamGhosted. All rights reserved.
// Part of SENTINEL / GHOST. Proprietary: no copy, modification or distribution
// without the author's written permission (see LICENSE at the repository root).

package remediation

import (
	"fmt"
	"time"
)

// Environment of the ticket connector (secrets: never journaled nor shown;
// in .env or the service's environment, later in the vault, E2).
const (
	EnvTicketSystem = "GHOST_TICKETS_SYSTEM" // glpi, jira, servicenow or webhook; empty: no tickets
	EnvTicketURL    = "GHOST_TICKETS_URL"    // https address of the tool's API
	EnvGLPIApp      = "GHOST_TICKETS_GLPI_APP_TOKEN"
	EnvGLPIUser     = "GHOST_TICKETS_GLPI_USER_TOKEN"
	EnvJiraProject  = "GHOST_TICKETS_JIRA_PROJECT"
	EnvTicketUser   = "GHOST_TICKETS_USER"  // Jira e-mail, ServiceNow user
	EnvTicketToken  = "GHOST_TICKETS_TOKEN" // Jira API token, ServiceNow password, webhook secret
)

// TicketsFromEnv builds the configured connector (nil when none). A half
// configuration refuses the start; the error never holds a secret.
func TicketsFromEnv(getenv func(string) string, now func() time.Time) (TicketSystem, error) {
	u := getenv(EnvTicketURL)
	switch sys := getenv(EnvTicketSystem); sys {
	case "":
		if u != "" {
			return nil, fmt.Errorf("%w: %s is set without %s", ErrTicket, EnvTicketURL, EnvTicketSystem)
		}
		return nil, nil
	case "glpi":
		return NewGLPI(u, getenv(EnvGLPIApp), getenv(EnvGLPIUser))
	case "jira":
		return NewJira(u, getenv(EnvJiraProject), getenv(EnvTicketUser), getenv(EnvTicketToken))
	case "servicenow":
		return NewServiceNow(u, getenv(EnvTicketUser), getenv(EnvTicketToken))
	case "webhook":
		return NewWebhook(u, getenv(EnvTicketToken), now)
	default:
		return nil, fmt.Errorf("%w: unknown system %q (glpi, jira, servicenow, webhook)", ErrTicket, sys)
	}
}
