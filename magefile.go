//go:build mage

package main

import (
	"path/filepath"

	"github.com/magefile/mage/sh"
)

// Build puts the service for each architecture into build. The same source
// makes the same files, wherever it is built.
func Build() error {
	for _, arch := range []string{"amd64", "arm64"} {
		env := map[string]string{
			"GOOS":        "windows",
			"GOARCH":      arch,
			"CGO_ENABLED": "0",
			// Whatever is set on the machine.
			"GOENV":        "off",
			"GOAMD64":      "",
			"GOARM64":      "",
			"GOEXPERIMENT": "",
			"GOFIPS140":    "",
			"GOFLAGS":      "",
		}
		out := filepath.Join("build", arch, "wireguard_svc.exe")
		if err := sh.RunWith(env, "go", "build", "-trimpath", "-buildvcs=false", "-ldflags=-s -w -buildid=", "-o", out, "./cmd"); err != nil {
			return err
		}
	}
	return nil
}
