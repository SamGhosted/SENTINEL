// Copyright (c) 2026 SamGhosted. All rights reserved.
// Part of SENTINEL / GHOST. Proprietary: no copy, modification or distribution
// without the author's written permission (see LICENSE at the repository root).

package console

import (
	"errors"
	"net/http"
	"regexp"
)

// ghostd writes its refusals in English (code language). The refusal of an
// incomplete request is the one a person meets most often from the
// console: it is shown in the person's language (C12), with the engine and
// the parameter as ghostd named them.

// incompleteRequest is ghostd's refusal of a request without a required
// parameter.
type incompleteRequest struct {
	engine, param, method, raw string
}

func (e *incompleteRequest) Error() string { return e.raw }

// requiredRE matches "<engine>: <param> is required[ for <method>]", the
// form every engine's request check uses (possibly behind prefixes).
var requiredRE = regexp.MustCompile(`(?:^|: )([a-z][a-z0-9_-]{0,31}): ([a-z][a-z0-9_]{0,63}) is required(?: for ([A-Za-z0-9_.-]{1,64}))?(?:$|[:;,(])`)

// daemonRefusal recognizes a refusal of ghostd the console can explain.
func daemonRefusal(err error) error {
	if err == nil {
		return nil
	}
	if m := requiredRE.FindStringSubmatch(err.Error()); m != nil {
		return &incompleteRequest{engine: m[1], param: m[2], method: m[3], raw: err.Error()}
	}
	return err
}

// failRefusal answers a recognized refusal in the person's language; it
// reports false for any other error.
func failRefusal(w http.ResponseWriter, err error) bool {
	var ir *incompleteRequest
	if !errors.As(err, &ir) {
		return false
	}
	msg := tr(w, "Demande incomplète : un paramètre obligatoire manque") + " : « " + ir.param + " » (" + tr(w, "moteur") + " " + ir.engine
	if ir.method != "" {
		msg += ", " + ir.method
	}
	writeJSON(w, http.StatusBadRequest, map[string]string{"error": msg + ")", "detail": ir.raw})
	return true
}
