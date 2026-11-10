package idacquire_test

import (
	"encoding/json"
	"strconv"

	"github.com/SamGhosted/SENTINEL/ghost/internal/idgraph"
)

func marshal(e idgraph.Export) ([]byte, error) { return json.Marshal(e) }

func itoa(i int) string { return strconv.Itoa(i) }
