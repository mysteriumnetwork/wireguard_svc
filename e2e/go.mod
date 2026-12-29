// A module of its own, so that what only the test needs stays out of the service.
module github.com/mysteriumnetwork/wireguard_svc/e2e

go 1.27.3

replace github.com/mysteriumnetwork/wireguard_svc => ../

require (
	github.com/mysteriumnetwork/wireguard_svc v0.0.0-00010101000000-000000000000
	golang.org/x/sys v0.49.0
	golang.zx2c4.com/wireguard v0.0.0-20260522210424-ecfc5a8d5446
	golang.zx2c4.com/wireguard/windows v0.5.3
	gvisor.dev/gvisor v0.0.0-20260701204157-69c2d17aea96
)

require (
	github.com/google/btree v1.1.2 // indirect
	golang.org/x/crypto v0.49.0 // indirect
	golang.org/x/exp v0.0.0-20250711185948-6ae5c78190dc // indirect
	golang.org/x/net v0.52.0 // indirect
	golang.org/x/time v0.15.0 // indirect
	golang.zx2c4.com/wintun v0.0.0-20230126152724-0fa3db229ce2 // indirect
)
