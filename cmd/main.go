// Copyright (c) 2023 BlockDev AG
//
// This source code is licensed under the MIT license found in the
// LICENSE file in the root directory of this source tree.

package main

import (
	"flag"
	"fmt"
	"log"
	"path/filepath"

	"github.com/mysteriumnetwork/wireguard_svc/internal/tunnel"
	"golang.org/x/sys/windows/svc/eventlog"
	"golang.zx2c4.com/wireguard/windows/conf"
)

// logError writes to the event log of Windows. A start must not depend on that:
// Windows now and then refuses it, most often to a source that is new.
func logError(message string) {
	const source = "wireguard_svc"
	events, err := eventlog.Open(source)
	if err != nil {
		return
	}
	_ = events.Error(1, message)
	_ = events.Close()
	// So that Windows can show the message. An error if it is there already.
	_ = eventlog.InstallAsEventCreate(source, eventlog.Info|eventlog.Error|eventlog.Warning)
}

func main() {
	runAsService := flag.Bool("service", false, "run as windows service")
	configFile := flag.String("config-file", "", "path to wireguard config file")
	cleanUp := flag.String("clean-up", "", "remove what the service of this name has left behind when it was killed, and exit")
	flag.Parse()
	if *cleanUp != "" {
		tunnel.CleanUp(*cleanUp)
		return
	}
	if !*runAsService || *configFile == "" {
		flag.Usage()
		log.Fatalln()
	}

	conf.PresetRootDirectory(filepath.Dir(*configFile))
	if err := tunnel.Run(*configFile); err != nil {
		logError(fmt.Sprintf("Service run error: %v", err))
	}
}
