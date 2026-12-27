<img src="static/MSRecons.png" width="400">

# Tool for detection malicious artifacts after uninstalling a package.

MSRecon is a CLI tool designed to detect malicious artifacts. If you have inadvertently installed a malicious package and subsequently removed it, you should perform a check to ensure that no remnants remain on your device. Search for `lockfiles`, `Package Manager`, and `cache` to find traces left behind by malware.

# Quick Installation

MSRecon is required golang version 1.27.5 or higher. You can install it using the following command:

```bash
go install github.com/perisgate/msrecon/cmd/msrecon@latest
```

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