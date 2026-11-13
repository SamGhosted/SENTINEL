// Command sentinel-server runs the SENTINEL backend services.
package main

import (
	"fmt"

	"github.com/SamGhosted/SENTINEL/sentinel/backend/internal/version"
)

func main() {
	fmt.Println("sentinel-server", version.Version)
}
