// Copyright (c) 2026 BlockDev AG
//
// This source code is licensed under the MIT license found in the
// LICENSE file in the root directory of this source tree.

package splittunnel

import (
	"bytes"
	"errors"
	"io/fs"
	"os"
	"path/filepath"
	"slices"
	"strings"

	"golang.org/x/sys/windows"
)

// program is what the filter engine knows executables by: the path on the
// device, in lower case and UTF-16. A single one ends with a zero. With last,
// it is every path between the two.
type program struct{ first, last []byte }

func exactly(device string) program { return program{first: encode(device, 0, 0)} }

func beginningWith(device string) program {
	return program{first: encode(device), last: encode(device, 0xff, 0xff)}
}

func (p program) equal(other program) bool {
	return bytes.Equal(p.first, other.first) && bytes.Equal(p.last, other.last)
}

// covers tells whether other is nothing but a part of p.
func (p program) covers(other program) bool {
	return p.equal(other) || p.last != nil && bytes.HasPrefix(other.first, p.first)
}

var procDowncaseChar = windows.NewLazySystemDLL("ntdll.dll").NewProc("RtlDowncaseUnicodeChar")

// findPrograms takes the full path of an executable, or with a trailing * the
// beginning of the paths of several, such as a folder.
//
// Nothing has to exist but the drive. An updater may be about to put a program
// back, and one that is not there does no harm. What exists but can never be the
// path of a program is refused, as nobody would notice that it matches nothing.
//
// FwpmGetAppIdFromFileName0 is for the same, but it needs the file, and it keeps
// short names and capitals beyond ASCII, so that what it makes of those matches
// nothing.
func findPrograms(path string) ([]program, error) {
	start, several := strings.CutSuffix(path, "*")
	start = filepath.FromSlash(start)
	if len(start) < 3 || start[1] != ':' || start[2] != '\\' || strings.ContainsAny(start[2:], "\x00:*?<>|\"") {
		return nil, errors.New("not a full path on a drive")
	}
	if !several {
		device, is, err := devicePath(start)
		if err != nil {
			return nil, err
		}
		if is == folder {
			return nil, errors.New(`a folder, which has to end with \*`)
		}
		return []program{exactly(device)}, nil
	}

	parent, name := filepath.Split(start)
	device, is, err := devicePath(parent)
	if err != nil {
		return nil, err
	}
	if is == file {
		return nil, errors.New("in a file instead of a folder")
	}
	found := []program{beginningWith(device + `\` + name)}
	// An app from the Store that is on another drive is a link in the folder of
	// all of them. Windows knows its programs by where they are.
	entries, _ := os.ReadDir(parent)
	for _, entry := range entries {
		if !isLink(entry.Type()) || !bytes.HasPrefix(encode(entry.Name()), encode(name)) {
			continue
		}
		target, is, err := finalPath(filepath.Join(parent, entry.Name()))
		if err != nil {
			continue // It leads nowhere, or not to a program.
		}
		p := exactly(target)
		if is == folder {
			p = beginningWith(strings.TrimSuffix(target, `\`) + `\`)
		}
		found = with(found, p)
	}
	return found, nil
}

func isThere(path string) bool {
	_, err := findPrograms(path)
	return err == nil
}

func isLink(mode fs.FileMode) bool { return mode&(fs.ModeSymlink|fs.ModeIrregular) != 0 }

// with adds a program unless it is covered already.
func with(programs []program, p program) []program {
	if slices.ContainsFunc(programs, func(other program) bool { return other.covers(p) }) {
		return programs
	}
	return append(programs, p)
}

// kind is what there is at a path.
type kind int

const (
	nothing kind = iota
	file
	folder
)

// devicePath is the path that Windows itself goes by: links followed, short
// names expanded, the device in place of its letter. The part of the path that
// does not exist stays as it is.
func devicePath(path string) (device string, is kind, err error) {
	path = filepath.Clean(path)
	missing := ""
	for {
		device, is, err = finalPath(path)
		if err == nil {
			if missing != "" {
				is = nothing
			}
			return strings.TrimSuffix(device, `\`) + missing, is, nil
		}
		// An alias of an app from the Store, or a link that leads nowhere. What
		// cannot be opened for another reason, as it is about to be replaced
		// for one, has the right name.
		if info, there := os.Lstat(path); there == nil && isLink(info.Mode()) {
			return "", nothing, err
		}
		parent := filepath.Dir(path)
		if parent == path {
			return "", nothing, err
		}
		missing = `\` + filepath.Base(path) + missing
		path = parent
	}
}

func finalPath(path string) (device string, is kind, err error) {
	name, err := windows.UTF16PtrFromString(path)
	if err != nil {
		return "", nothing, err
	}
	handle, err := windows.CreateFile(name, 0, windows.FILE_SHARE_READ|windows.FILE_SHARE_WRITE|windows.FILE_SHARE_DELETE,
		nil, windows.OPEN_EXISTING, windows.FILE_FLAG_BACKUP_SEMANTICS, 0)
	if err != nil {
		return "", nothing, err
	}
	defer windows.CloseHandle(handle)
	var info windows.ByHandleFileInformation
	if err := windows.GetFileInformationByHandle(handle, &info); err != nil {
		return "", nothing, err
	}
	is = file
	if info.FileAttributes&windows.FILE_ATTRIBUTE_DIRECTORY != 0 {
		is = folder
	}

	const volumeNameNT = 2
	for size := uint32(windows.MAX_PATH); ; {
		buf := make([]uint16, size)
		n, err := windows.GetFinalPathNameByHandle(handle, &buf[0], size, volumeNameNT)
		if err != nil {
			return "", nothing, err
		}
		if n < size {
			return windows.UTF16ToString(buf[:n]), is, nil
		}
		size = n + 1
	}
}

// drives tells which device is behind each letter. One that is plugged in again
// can be another one to Windows. It takes no look at the drives themselves, which
// would wake up those that sleep.
func drives() (devices [26]string) {
	for i := range devices {
		letter := [...]uint16{'A' + uint16(i), ':', 0}
		var device [windows.MAX_PATH]uint16
		if n, err := windows.QueryDosDevice(&letter[0], &device[0], uint32(len(device))); err == nil {
			devices[i] = windows.UTF16ToString(device[:n])
		}
	}
	return devices
}

func encode(path string, tail ...byte) []byte {
	var out []byte
	for _, c := range windows.StringToUTF16(path) {
		if c == 0 {
			break
		}
		// The table of Windows, as Go knows letters that Windows does not.
		lower, _, _ := procDowncaseChar.Call(uintptr(c))
		out = append(out, byte(lower), byte(lower>>8))
	}
	return append(out, tail...)
}
