<img src="static/MSRecons.png" width="400">


>**DISCLAIMER** This is still a work in progress, so the results shouldn't be trusted yet.

# Tool for detection malicious artifacts after uninstalling a package.

MSRecon is a CLI tool designed to detect malicious artifacts. If you have inadvertently installed a malicious package and subsequently removed it, you should perform a check to ensure that no remnants remain on your device. Search for `lockfiles`, `Package Manager`, and `cache` to find traces left behind by malware.

<p align="center">
  <img src="static/results.png" alt="MSRecon Results" width="100%"/>
</p>">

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

Scans are local by default. Add `--osv` to send discovered npm names and versions to OSV. See the [scan guide](docs/Start.md) for to see more details.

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