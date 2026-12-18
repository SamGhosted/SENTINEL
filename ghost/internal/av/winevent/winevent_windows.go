// Copyright (c) 2026 SamGhosted. All rights reserved.
// Part of SENTINEL / GHOST. Proprietary: no copy, modification or distribution
// without the author's written permission (see LICENSE at the repository root).

//go:build windows

package winevent

import (
	"context"
	"errors"
	"fmt"
	"os"
	"unsafe"

	"golang.org/x/sys/windows"

	"github.com/SamGhosted/SENTINEL/ghost/internal/winevt"
)

var (
	wevtapi             = windows.NewLazySystemDLL("wevtapi.dll")
	procEvtSubscribe    = wevtapi.NewProc("EvtSubscribe")
	procEvtNext         = wevtapi.NewProc("EvtNext")
	procEvtRender       = wevtapi.NewProc("EvtRender")
	procEvtClose        = wevtapi.NewProc("EvtClose")
	procEvtCreateBM     = wevtapi.NewProc("EvtCreateBookmark")
	procEvtUpdateBM     = wevtapi.NewProc("EvtUpdateBookmark")
	errNoMoreItems      = windows.Errno(259) // ERROR_NO_MORE_ITEMS
	errInsufficientBuf  = windows.Errno(122) // ERROR_INSUFFICIENT_BUFFER
	errInvalidOperation = windows.Errno(4317)
)

const (
	evtSubscribeToFutureEvents     = 1
	evtSubscribeStartAfterBookmark = 3
	evtRenderEventXML              = 1
	evtRenderBookmark              = 2
	batchSize                      = 64
)

type evtHandle uintptr

func evtClose(h evtHandle) {
	if h != 0 {
		_, _, _ = procEvtClose.Call(uintptr(h))
	}
}

// render renders an event (XML) or a bookmark as a string.
func render(h evtHandle, flags uint32) (string, error) {
	buf := make([]uint16, 4096)
	for {
		var used, props uint32
		r, _, err := procEvtRender.Call(0, uintptr(h), uintptr(flags), uintptr(len(buf)*2), uintptr(unsafe.Pointer(&buf[0])),
			uintptr(unsafe.Pointer(&used)), uintptr(unsafe.Pointer(&props)))
		if r != 0 {
			return windows.UTF16ToString(buf[:used/2]), nil
		}
		if errors.Is(err, errInsufficientBuf) && used/2 > uint32(len(buf)) && used < 16<<20 {
			buf = make([]uint16, used/2+1)
			continue
		}
		return "", fmt.Errorf("EvtRender: %w", err)
	}
}

func (r Reader) follow(ctx context.Context, h Handler) error {
	if err := wevtapi.Load(); err != nil {
		return fmt.Errorf("winevent: %w", err)
	}
	if err := os.MkdirAll(r.Dir, 0o700); err != nil {
		return err
	}
	query := r.Query
	if query == "" {
		query = winevt.Query(r.Channel)
	}
	// Bookmark: resume after it; without one, start with new events (the
	// history is not replayed into GHOST at the first start).
	var bmXML *uint16
	flags := uint32(evtSubscribeToFutureEvents)
	if b, err := os.ReadFile(r.bookmarkPath()); err == nil && len(b) > 0 {
		p, err := windows.UTF16PtrFromString(string(b))
		if err == nil {
			bmXML, flags = p, evtSubscribeStartAfterBookmark
		}
	}
	bmH, _, err := procEvtCreateBM.Call(uintptr(unsafe.Pointer(bmXML)))
	if bmH == 0 {
		return fmt.Errorf("winevent: EvtCreateBookmark: %w", err)
	}
	bm := evtHandle(bmH)
	defer evtClose(bm)

	signal, err := windows.CreateEvent(nil, 1, 1, nil)
	if err != nil {
		return err
	}
	defer windows.CloseHandle(signal)
	ch, err := windows.UTF16PtrFromString(r.Channel)
	if err != nil {
		return err
	}
	q, err := windows.UTF16PtrFromString(query)
	if err != nil {
		return err
	}
	var bmArg uintptr
	if flags == evtSubscribeStartAfterBookmark {
		bmArg = uintptr(bm)
	}
	subH, _, err := procEvtSubscribe.Call(0, uintptr(signal), uintptr(unsafe.Pointer(ch)), uintptr(unsafe.Pointer(q)), bmArg, 0, 0, uintptr(flags))
	if subH == 0 {
		return fmt.Errorf("winevent: EvtSubscribe %s: %w (audit policy, channel name, or the service account's rights)", r.Channel, err)
	}
	sub := evtHandle(subH)
	defer evtClose(sub)

	for ctx.Err() == nil {
		ev, err := windows.WaitForSingleObject(signal, 1000)
		if err != nil {
			return err
		}
		if ev == uint32(windows.WAIT_TIMEOUT) {
			continue
		}
		for ctx.Err() == nil {
			handles := make([]evtHandle, batchSize)
			var n uint32
			ok, _, err := procEvtNext.Call(uintptr(sub), batchSize, uintptr(unsafe.Pointer(&handles[0])), 0, 0, uintptr(unsafe.Pointer(&n)))
			if ok == 0 {
				if errors.Is(err, errNoMoreItems) || errors.Is(err, errInvalidOperation) {
					_ = windows.ResetEvent(signal)
					break
				}
				return fmt.Errorf("winevent: EvtNext: %w", err)
			}
			var batch []winevt.Event
			for i := uint32(0); i < n; i++ {
				x, rerr := render(handles[i], evtRenderEventXML)
				if rerr == nil {
					if e, perr := winevt.ParseXML([]byte(x)); perr == nil {
						batch = append(batch, e)
					}
				}
			}
			// Hand the batch over first; only then move the bookmark.
			if err := h(batch); err != nil {
				for i := uint32(0); i < n; i++ {
					evtClose(handles[i])
				}
				return fmt.Errorf("winevent: events not handed over, bookmark kept: %w", err)
			}
			if n > 0 {
				_, _, _ = procEvtUpdateBM.Call(uintptr(bm), uintptr(handles[n-1]))
			}
			for i := uint32(0); i < n; i++ {
				evtClose(handles[i])
			}
			if x, err := render(bm, evtRenderBookmark); err == nil {
				if err := saveBookmark(r.bookmarkPath(), x); err != nil {
					return fmt.Errorf("winevent: bookmark not saved: %w", err)
				}
			}
		}
	}
	return ctx.Err()
}
