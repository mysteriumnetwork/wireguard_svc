# wireguard_svc

Wireguard tunnel, runnable as a Windows service.

# How to build

```
mage build
```

This puts the service into `build/amd64` and `build/arm64`. The same source and
Go version make the same files on every machine.

# How to use

1. `wireguard_svc.exe` has to be installed as a Windows Service

Sample configuration:
```
Service Name:  "WireGuardTunnel$MyPrettyTunnel"
Display Name:  "My Pretty Tunnel Service"
Service Type:  SERVICE_WIN32_OWN_PROCESS
Start Type:    StartAutomatic
Error Control: ErrorNormal,
Dependencies:  [ "Nsi", "TcpIp" ]
Sid Type:      SERVICE_SID_TYPE_UNRESTRICTED
Executable:    "C:\wireguard_svc.exe -service -config-file=C:\wg.conf"
```

Flags `-service` and `-config-file` are mandatory.

See official wireguard-windows README for more information.

https://git.zx2c4.com/wireguard-windows/about/embeddable-dll-service/README.md

2. The service can now be controlled via Windows Service Manager (Start/Stop)

# Names

If the configuration has `DNS` servers, Windows looks up names there and nowhere
else, for all programs and with every kind of tunnel. WireGuard for Windows does
that only if `AllowedIPs` has a `/0`.

- Names that only the local network knows are not found meanwhile: neither those
  of a DNS server there, such as `router.lan`, nor those that devices announce
  themselves, such as `nas.local`.
- Names that another rule sends to a server outside the tunnel, as Tailscale and
  some companies do, are not found either, and take 12 seconds to fail.
- While the tunnel has no connection, no names are found at all, such as that of
  the login page of a hotel.
- After a change of networks, Windows may say for half a minute that there is no
  Internet. It checks each network by a name that has to be found on that network
  alone, which fails now, and then goes by the traffic. Nothing else has to wait.
- A single service of Windows looks up the names for everybody and does not say
  for whom. So with split tunneling, too, the programs outside the tunnel have
  their names from the tunnel's servers.
- A program that asks a DNS server by itself is not held back by this. Held back
  are only the programs in `IncludedApplications`, and all programs if
  `AllowedIPs` has a `/0` and neither key is set, see below.
- Of several tunnels at a time, only one can have `DNS` servers.

The service writes a rule into the name resolution policy table of Windows, and
removes it when it stops. If the service is killed, Windows runs
`wireguard_svc.exe -clean-up=<name of the service>`. The service sets that as its
recovery command, in place of other recovery actions, and it stays set. A restart
of Windows drops the rule too.

# Split tunneling

A tunnel can be for some programs only. One of two keys in the `[Interface]`
section says which:

| Key | The listed programs | All other programs |
|---|---|---|
| `ExcludedApplications` | use the normal connection | use the tunnel |
| `IncludedApplications` | use the tunnel | use the normal connection |

```
[Interface]
PrivateKey = ...
Address = 10.99.0.2/32
DNS = 10.99.0.1
IncludedApplications = C:\Program Files\Mozilla Firefox\*, C:\Tools\curl.exe
```

It needs **Windows 11 24H2 or Windows Server 2025**, and no driver. On an older
Windows the service does not start with one of the keys.

## The list

An entry is the full path of an executable or, with a `*` at its end, the
beginning of several paths. A folder with `\*` covers the helper programs and
updates of an application too. Inside a path, `,` is written `%2C`, `#` is `%23`
and `%` is `%25`. Any other character may be percent-encoded as well. The file
has to be UTF-8.

Links in a path are followed, and so are those that a `*` stands for itself: that
is how Windows installs an application from the Store on another drive. Links
further down are not. The service looks again when the network or a drive letter
changes. A link that is changed at another time counts from then on, or from the
next start.

An entry that can never match is refused, such as a folder without `\*` or an
alias in `AppData\Local\Microsoft\WindowsApps`. With `IncludedApplications` the
service does not start then, with `ExcludedApplications` the log says so. A file
that does not exist yet is fine.

Programs are told apart by their file, so what one leaves to another counts for
the other. Applications that show web pages with WebView2 share
`C:\Program Files (x86)\Microsoft\EdgeWebView\*`. Some leave downloads to a
service of Windows, or everything to a proxy on the same machine.

## Listed programs that skip the tunnel

- They get out through the normal connection or not at all, except to the
  tunnel's DNS servers.
- A connection that is open when the tunnel starts stays where it is.

## Listed programs that alone use the tunnel

- They get out through the tunnel or not at all. The exceptions are the private
  networks around the machine, but not DNS servers there, and what no
  `AllowedIPs` covers. A `/0` covers everything, also in the other address family.
- They have IPv6 through the tunnel only if it has an IPv6 address other than a
  link-local one.
- Their connections that are open when the tunnel starts are cut.
- Only one tunnel at a time can have `IncludedApplications`.

## Either way

- WireGuard for Windows blocks what is not in the tunnel, lookups of names
  included, if `AllowedIPs` has a `/0`. With one of the keys it does not, for any
  program. What takes its place is for the listed ones only.
- `ping` and other ICMP follow the routing table, whichever program sends it.
- The service switches on `routepolicies`, a setting of Windows for the whole
  machine without which Windows ignores what programs are to use. It lasts until
  Windows restarts and does nothing by itself.
- All else goes with the process of the service, also when it is killed.
- If the service stops on its own, the service-specific exit code is 2 when the
  configuration is wrong and 100 when the traffic could not be split. The log says
  more. It names no programs.

The package `splittunnel` does the work and can be used by other tunnels.

# Tests

```
go test ./...                               # on Windows, as an administrator
go test ./splittunnel ./internal/wgquick    # what can be tested elsewhere
```

`e2e` runs the real service and driver against a server of its own and looks
where programs end up and who is asked for names. It changes the network of the
machine, so leave it to CI or a virtual machine. How it is run is in
`.github/workflows/ci.yml`.

# Copied code

`internal/tunnel` is the package `tunnel` of WireGuard for Windows v0.5.3, with
its licence in `COPYING`. The original cannot be told about programs. New are
`splittunnel.go` and `names.go`, which `service.go`, `interfacewatcher.go` and
`addressconfig.go` call.
