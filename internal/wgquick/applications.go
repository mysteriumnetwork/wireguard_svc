// Copyright (c) 2026 BlockDev AG
//
// This source code is licensed under the MIT license found in the
// LICENSE file in the root directory of this source tree.

// Package wgquick reads what WireGuard for Windows does not know in a
// configuration file.
package wgquick

import (
	"fmt"
	"net/url"
	"strings"
	"unicode/utf8"

	"github.com/mysteriumnetwork/wireguard_svc/splittunnel"
)

// The keys of WireGuard for Android, with programs instead of packages.
const (
	excluded = "ExcludedApplications"
	included = "IncludedApplications"
)

// Applications takes the programs that skip the tunnel, or that alone use it,
// out of a configuration. The mode is 0 if there are none. What is left is for
// the parser of WireGuard, which refuses keys it does not know.
//
// Both keys belong to [Interface] and hold a list: full paths of executables,
// or with a trailing * the beginning of several. As the format gives a comma
// and a # a meaning, those are written %2C and %23, and % itself %25.
//
// Errors name no program, as they end up in the log. That of WireGuard's parser
// quotes the whole line, so none that begins with one of the keys is left to it.
func Applications(config string) (rest string, mode splittunnel.Mode, programs []string, err error) {
	var kept []string
	inInterface := false
	for _, line := range strings.Split(config, "\n") {
		text, _, _ := strings.Cut(line, "#")
		text = strings.TrimSpace(text)
		if strings.HasPrefix(text, "[") {
			inInterface = strings.EqualFold(text, "[Interface]")
		}
		var found splittunnel.Mode
		var key string
		switch {
		case beginsWith(text, excluded):
			found, key = splittunnel.Exclude, excluded
		case beginsWith(text, included):
			found, key = splittunnel.Include, included
		default:
			kept = append(kept, line)
			continue
		}
		list, ok := strings.CutPrefix(strings.TrimSpace(text[len(key):]), "=")
		if !ok || !inInterface {
			return "", 0, nil, fmt.Errorf("%s has to be in [Interface] and followed by =", key)
		}
		if mode != 0 && mode != found {
			return "", 0, nil, fmt.Errorf("%s and %s exclude each other", excluded, included)
		}
		mode = found
		for _, item := range strings.Split(list, ",") {
			program, err := url.PathUnescape(strings.TrimSpace(item))
			if err != nil || program == "" || !utf8.ValidString(program) {
				return "", 0, nil, fmt.Errorf("%s: entry %d is not a path", key, len(programs)+1)
			}
			programs = append(programs, program)
		}
	}
	return strings.Join(kept, "\n"), mode, programs, nil
}

func beginsWith(text, key string) bool {
	return len(text) >= len(key) && strings.EqualFold(text[:len(key)], key)
}
