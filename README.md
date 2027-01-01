<img src="static/MSRecons.png" width="400">


>**DISCLAIMER** This is still a work in progress, so the results shouldn't be trusted yet.

# MSRecon

Investigate a potentially malicious npm dependency after removal. MSRecon checks packages, lockfiles, caches, npm lifecycle results, startup locations and CI scripts. It can correlate those observations with a local runtime sample.

**A dependency vulnerability, a cached download and evidence of an install script running call for different responses.** The [triage guide](docs/TRIAGE.md) explains the evidence behind each status and how to respond on a workstation or CI runner.

# Quick Installation

MSRecon is required golang version 1.27.5 or higher. You can install it using the following command:

```bash
go install github.com/perisgate/msrecon/cmd/msrecon@latest
```

## Scan after uninstalling a package

```bash
msrecon scan /path/to/project --user-cache
msrecon scan /path/to/project --watch 'example@1.2.3' --json
```

Scans are local by default. Add `--osv` to send discovered npm names and versions to OSV. See the [scan guide](docs/Start.md) for more details.

# Development
For developers, you can clone the repository and build it using the following commands:

## Commands for running main project

```
go run ./cmd/msrecon
```

## Makefile for testing cli commands
```bash
make install #for install binary to $GOPATH/bin
make build   #for build binary to current directory

# and uninstall
make uninstall #for uninstall binary from $GOPATH/bin
``` 

And you can view details regarding the development here. [DEVELOPER](docs/DEVELOPER.md)

See Architecture of MSRecon [ARCHITECTURE](docs/ARCHITECTURE.md)

# License
This project is licensed under the MIT License.