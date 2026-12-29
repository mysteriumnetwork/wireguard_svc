// Copyright (c) 2026 BlockDev AG
//
// This source code is licensed under the MIT license found in the
// LICENSE file in the root directory of this source tree.

//go:build amd64 || arm64

package splittunnel

import (
	"errors"
	"fmt"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"golang.org/x/sys/windows"
)

// Copies of this test are the programs that the filter engine has to recognize.
const (
	dialEnv     = "SPLITTUNNEL_TEST_DIAL"
	blocked     = 13
	unreachable = 14
)

func TestMain(m *testing.M) {
	if address := os.Getenv(dialEnv); address != "" {
		switch _, err := net.DialTimeout("tcp", address, 5*time.Second); {
		case errors.Is(err, windows.WSAEACCES):
			os.Exit(blocked)
		case errors.Is(err, windows.WSAENETUNREACH), errors.Is(err, windows.WSAEHOSTUNREACH):
			os.Exit(unreachable)
		case err != nil:
			println(err.Error())
			os.Exit(1)
		}
		os.Exit(0)
	}
	os.Exit(m.Run())
}

// dial returns how a program ended that connects to an address.
func dial(t *testing.T, file, address string) int {
	t.Helper()
	cmd := exec.Command(file)
	cmd.Env = append(os.Environ(), dialEnv+"="+address)
	out, err := cmd.CombinedOutput()
	if cmd.ProcessState == nil || cmd.ProcessState.ExitCode() == 1 {
		t.Errorf("%s to %s: %v: %s", file, address, err, out)
	}
	return cmd.ProcessState.ExitCode()
}

func testEngine(t *testing.T) *engine {
	t.Helper()
	if !Supported() {
		t.Skip("this Windows is too old")
	}
	e, err := openEngine("test")
	if errors.Is(err, windows.ERROR_ACCESS_DENIED) {
		t.Skip("needs an administrator")
	}
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(e.close)
	return e
}

// What Windows says is what counts here. Its FwpmGetAppIdFromFileName0 is no
// help: it leaves capitals beyond ASCII as they are and short names too, and the
// result matches nothing.
func TestFindPrograms(t *testing.T) {
	e := testEngine(t)
	server, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer server.Close()
	self, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	executable, err := os.ReadFile(self)
	if err != nil {
		t.Fatal(err)
	}

	dir := t.TempDir()
	put := func(path ...string) string {
		file := filepath.Join(append([]string{dir}, path...)...)
		if err := os.MkdirAll(filepath.Dir(file), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(file, executable, 0o755); err != nil {
			t.Fatal(err)
		}
		return file
	}
	blocks := func(programs []program, file string) bool {
		t.Helper()
		var m memory
		defer m.Unpin()
		var any []condition
		for _, p := range programs {
			any = append(any, m.isProgram(p))
		}
		id, err := e.addFilter(layerConnect4, 15, actionBlock, any...)
		if err != nil {
			t.Fatal(err)
		}
		defer func() {
			if err := e.deleteFilter(id); err != nil {
				t.Error(err)
			}
		}()
		return dial(t, file, server.Addr().String()) == blocked
	}
	find := func(path string) []program {
		t.Helper()
		found, err := findPrograms(path)
		if err != nil {
			t.Fatalf("%s: %v", path, err)
		}
		return found
	}
	check := func(path, file string, want bool) {
		t.Helper()
		if got := blocks(find(path), file); got != want {
			t.Errorf("%s matches %s: %v, want %v", path, file, got, want)
		}
	}

	for _, name := range []string{"app", "UPPER lower", "ÄÖÜß É Ñ Ø", "Дмитрий Ё", "ΣΊΣΥΦΟΣ", "İI ıi", "ＡＰＰ アプリ 應用", "Ǆ Ⅷ Ⓐ 𐐀"} {
		path := filepath.Join(dir, name, name+".EXE")
		// Before it is there, as in the middle of an update, and after.
		missing := find(path)
		file := put(name, name+".EXE")
		if got := find(path); !slices.EqualFunc(got, missing, program.equal) {
			t.Errorf("%s: got %q before it exists, %q after", name, missing, got)
		}
		check(path, file, true)
	}
	check(filepath.Join(dir, "app", "app.exe"), filepath.Join(dir, "UPPER lower", "UPPER lower.EXE"), false)

	// One that is about to be deleted cannot be opened any more.
	leaving := put("leaving", "app.exe")
	before := find(leaving)
	name, _ := windows.UTF16PtrFromString(leaving)
	handle, err := windows.CreateFile(name, windows.DELETE, windows.FILE_SHARE_READ|windows.FILE_SHARE_WRITE|windows.FILE_SHARE_DELETE, nil, windows.OPEN_EXISTING, 0, 0)
	if err != nil {
		t.Fatal(err)
	}
	yes := byte(1)
	if err := windows.SetFileInformationByHandle(handle, windows.FileDispositionInfo, &yes, 1); err != nil {
		t.Error(err)
	}
	if _, _, err := finalPath(leaving); err != windows.ERROR_ACCESS_DENIED {
		t.Errorf("it can be opened: %v", err)
	}
	if got := find(leaving); !slices.EqualFunc(got, before, program.equal) {
		t.Errorf("got %q, want %q", got, before)
	}
	windows.CloseHandle(handle)

	folder := filepath.Join(dir, "Größe") + `\*`
	check(folder, put("Größe", "a.exe"), true)
	check(folder, put("Größe", "app-1.2", "ﬀ.exe"), true)
	check(folder, put("Größe 2", "a.exe"), false)
	versions := filepath.Join(dir, "App_*")
	check(versions, put("App_1.0", "a.exe"), true)
	check(versions, put("APP_2.0", "a.exe"), true)
	check(versions, put("AppTwo_1.0", "a.exe"), false)

	file := put("A Long Folder Name", "A Long File Name.exe")
	junction := filepath.Join(dir, "current")
	link(t, "/J", junction, filepath.Dir(file))
	linked := filepath.Join(junction, filepath.Base(file))
	check(linked, file, true)
	check(file, linked, true)
	check(junction+`\*`, file, true)
	check(filepath.ToSlash(file), file, true)
	short := make([]uint16, 1024)
	long, _ := windows.UTF16PtrFromString(file)
	if n, err := windows.GetShortPathName(long, &short[0], uint32(len(short))); err != nil {
		t.Error(err)
	} else {
		check(windows.UTF16ToString(short[:n]), file, true)
		check(file, windows.UTF16ToString(short[:n]), true)
	}

	// The way of the Store with a game on another drive: a link to a link.
	game := put("Games", "Größtes Spiel", "Content", "game.exe")
	if err := os.MkdirAll(filepath.Join(dir, "Store"), 0o755); err != nil {
		t.Fatal(err)
	}
	link(t, "/J", filepath.Join(dir, "Other"), filepath.Dir(game))
	link(t, "/J", filepath.Join(dir, "Store", "GRÖSSE_1.0_x64"), filepath.Join(dir, "Other"))
	link(t, "/J", filepath.Join(dir, "Store", "Another_1.0_x64"), filepath.Join(dir, "app"))
	link(t, "/J", filepath.Join(dir, "Store", "Größe_gone"), t.TempDir()+" which is not there")
	inStore := filepath.Join(dir, "Store", "Grösse_*")
	check(inStore, game, true)
	check(inStore, filepath.Join(dir, "Store", "GRÖSSE_1.0_x64", "game.exe"), true)
	check(inStore, filepath.Join(dir, "app", "app.EXE"), false)
	check(inStore, put("Games", "Größtes Spiel", "Content 2", "game.exe"), false)

	// Links to files, as package managers make them. What is in the folder
	// itself is covered already.
	link(t, "", filepath.Join(dir, "bin", "tool.exe"), game)
	link(t, "", filepath.Join(dir, "bin", "same.exe"), put("bin", "real", "real.exe"))
	check(filepath.Join(dir, "bin", "*"), game, true)
	check(filepath.Join(dir, "bin", "*"), filepath.Join(dir, "bin", "same.exe"), true)
	check(filepath.Join(dir, "bin", "*"), filepath.Join(dir, "Games", "Größtes Spiel", "Content 2", "game.exe"), false)
	if got := find(filepath.Join(dir, "bin", "*")); len(got) != 2 {
		t.Errorf("got %q, want the folder and one program", got)
	}
}

// link takes the option of mklink for the kind of link.
func link(t *testing.T, kind, at, to string) {
	t.Helper()
	if err := os.MkdirAll(filepath.Dir(at), 0o755); err != nil {
		t.Fatal(err)
	}
	args := []string{"/c", "mklink"}
	if kind != "" {
		args = append(args, kind)
	}
	if out, err := exec.Command("cmd", append(args, at, to)...).CombinedOutput(); err != nil {
		t.Fatalf("%v: %s", err, out)
	}
}

func TestFindProgramsRefuses(t *testing.T) {
	dir := t.TempDir()
	self, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	gone := filepath.Join(dir, "gone")
	link(t, "/J", gone, filepath.Join(dir, "nowhere"))
	refused := []string{
		"", "*", "app.exe", `\app.exe`, "C:", "C:app.exe", `\\server\share\app.exe`, `\\?\C:\app.exe`, `?:\app.exe`, "C:\\a\x00.exe",
		`C:\Users\*\app.exe`, `C:\nowhere\*\app.exe`, `C:\Users\**`, `C:\app?.exe`, `C:\app.exe:stream`,
		dir, dir + `\`, self + `\*`, filepath.Join(gone, "app.exe"), gone + `\*`,
	}
	// What Windows offers to start apps of the Store by is no program.
	aliases, _ := filepath.Glob(filepath.Join(os.Getenv("LOCALAPPDATA"), "Microsoft", "WindowsApps", "*.exe"))
	t.Logf("%d aliases", len(aliases))
	for _, path := range append(refused, aliases...) {
		if got, err := findPrograms(path); err == nil {
			t.Errorf("%q: got %q", path, got)
		}
	}
}

// Excluded programs are sent there while the machine has no connection.
func TestNowhereFailsAtOnce(t *testing.T) {
	e := testEngine(t)
	for _, family := range []string{"ipv4", "ipv6"} {
		if err := enableRoutePolicies(family); err != nil {
			t.Fatal(err)
		}
	}
	self, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	found, err := findPrograms(self)
	if err != nil {
		t.Fatal(err)
	}
	var m memory
	defer m.Unpin()
	for _, s := range routable {
		key, err := e.addPolicy(s.first.Is6(), 1, nowhere, m.isProgram(found[0]), m.isRemote(s))
		if err != nil {
			t.Fatal(err)
		}
		defer e.deletePolicy(key)
	}
	for _, address := range []string{"198.51.100.7:7000", "[2001:db8::7]:7000"} {
		start := time.Now()
		if got := dial(t, self, address); got != unreachable || time.Since(start) > 2*time.Second {
			t.Errorf("%s: exit code %d after %v, want %d at once", address, got, time.Since(start), unreachable)
		}
	}
}

// A drive that is plugged in again can be another one to Windows.
func TestFollowsADrive(t *testing.T) {
	testEngine(t)
	one, two := t.TempDir(), t.TempDir()
	letter := -1
	for i, device := range drives() {
		if device == "" && i > 2 {
			letter = i
		}
	}
	if letter < 0 {
		t.Skip("no letter is free")
	}
	drive := string(rune('A'+letter)) + ":"
	name, _ := windows.UTF16PtrFromString(drive)
	define := func(flags uint32, folder string) {
		t.Helper()
		target, _ := windows.UTF16PtrFromString(folder)
		if err := windows.DefineDosDevice(flags, name, target); err != nil {
			t.Fatal(err)
		}
	}
	const remove, exact = 2, 4

	said := make(chan string, 100)
	path := drive + `\app.exe`
	s, err := Start(Config{Mode: Exclude, Programs: []string{path}, Tunnel: 1, Log: func(format string, args ...any) {
		said <- fmt.Sprintf(format, args...)
	}})
	if err != nil {
		t.Fatal(err)
	}
	end := sync.OnceFunc(s.Close)
	defer end()
	wait := func(want string) {
		t.Helper()
		for limit := time.After(3 * glance); ; {
			select {
			case text := <-said:
				t.Log(text)
				if strings.Contains(text, want) {
					return
				}
			case <-limit:
				t.Fatalf("no word of %q", want)
			}
		}
	}
	wait("Not excluded")
	wait(" 0 program(s)")
	define(0, one)
	wait(" 1 program(s)")
	define(remove|exact, one)
	define(0, two)
	defer define(remove|exact, two)
	wait(" 1 program(s)")
	end()
	if want, err := findPrograms(filepath.Join(two, "app.exe")); err != nil || !slices.EqualFunc(s.programs, want, program.equal) {
		t.Errorf("got %q, want %q (%v)", s.programs, want, err)
	}
}
