package webcheck

import (
	"time"

	"github.com/SamGhosted/SENTINEL/ghost/internal/model"
)

type fixedClock time.Time

func (c fixedClock) Now() time.Time { return time.Time(c) }

func fixed(t time.Time) Clock { return fixedClock(t) }

func modelToken() model.ExecutionToken {
	return model.ExecutionToken{RequestID: "other", RequestDigest: [32]byte{1}}
}
