// Copyright (c) 2026 BlockDev AG
//
// This source code is licensed under the MIT license found in the
// LICENSE file in the root directory of this source tree.

package wgquick

import (
	"slices"
	"strings"
	"testing"

	"github.com/mysteriumnetwork/wireguard_svc/splittunnel"
)

const plain = `[Interface]
PrivateKey = AAAA # ExcludedApplications = C:\no.exe
Address = 10.99.0.2/32

[Peer]
PublicKey = BBBB
AllowedIPs = 0.0.0.0/1, 128.0.0.0/1
`

func with(lines string) string { return strings.Replace(plain, "\n\n", "\n"+lines+"\n\n", 1) }

func TestApplications(t *testing.T) {
	for _, test := range []struct {
		name, lines string
		mode        splittunnel.Mode
		programs    []string
	}{
		{"none", "", 0, nil},
		{"one", `ExcludedApplications = C:\Program Files\App\app.exe`, splittunnel.Exclude, []string{`C:\Program Files\App\app.exe`}},
		{"several", `IncludedApplications = C:\a.exe, D:\Games\*,C:\Program Files\WindowsApps\Some.App_*`, splittunnel.Include, []string{`C:\a.exe`, `D:\Games\*`, `C:\Program Files\WindowsApps\Some.App_*`}},
		{"what has a meaning in the format", `ExcludedApplications = C:\100%25 Fun%2C Inc\C%23 = D\a+b.exe`, splittunnel.Exclude, []string{`C:\100% Fun, Inc\C# = D\a+b.exe`}},
		{"other scripts", `ExcludedApplications = C:\Users\Имя\Größe\アプリ.exe`, splittunnel.Exclude, []string{`C:\Users\Имя\Größe\アプリ.exe`}},
		{"case, spaces, comments", "\t excludedapplications=C:\\a.exe # not C:\\b.exe\r", splittunnel.Exclude, []string{`C:\a.exe`}},
		{"over several lines", "ExcludedApplications = C:\\a.exe\nExcludedApplications = C:\\b.exe", splittunnel.Exclude, []string{`C:\a.exe`, `C:\b.exe`}},
	} {
		t.Run(test.name, func(t *testing.T) {
			rest, mode, programs, err := Applications(with(test.lines))
			if err != nil {
				t.Fatal(err)
			}
			if mode != test.mode || !slices.Equal(programs, test.programs) {
				t.Errorf("got %d %q, want %d %q", mode, programs, test.mode, test.programs)
			}
			if test.lines != "" && rest != plain {
				t.Errorf("left over:\n%s", rest)
			}
		})
	}
}

func TestApplicationsRefuses(t *testing.T) {
	for name, lines := range map[string]string{
		"both lists":     "ExcludedApplications = C:\\a.exe\nIncludedApplications = C:\\b.exe",
		"nothing":        "ExcludedApplications =",
		"no list":        "ExcludedApplications",
		"an empty entry": `ExcludedApplications = C:\a.exe,,C:\b.exe`,
		"a trailing one": `IncludedApplications = C:\a.exe,`,
		"a stray %":      `IncludedApplications = C:\100% Fun.exe`,
		"another % code": `IncludedApplications = C:\50%DEal\app.exe`,
		"no Unicode":     "IncludedApplications = C:\\Users\\\xc8\xec\xff\\app.exe",
		"no =":           `IncludedApplications C:\app.exe`,
		"another key":    `IncludedApplicationsOf = C:\app.exe`,
	} {
		t.Run(name, func(t *testing.T) {
			refuses(t, with(lines))
		})
	}
	const line = `ExcludedApplications = C:\a.exe` + "\n"
	t.Run("before a section", func(t *testing.T) { refuses(t, line+plain) })
	t.Run("in a peer", func(t *testing.T) { refuses(t, plain+line) })
}

func refuses(t *testing.T, config string) {
	t.Helper()
	_, mode, programs, err := Applications(config)
	if err == nil {
		t.Errorf("got %d %q", mode, programs)
	} else if strings.Contains(strings.ToLower(err.Error()), "exe") {
		t.Errorf("the error names a program: %v", err)
	}
}
