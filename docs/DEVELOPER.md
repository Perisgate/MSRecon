
# Development Details

After cloning the repository, you can build and run the project using the following command for start the main project.

```bash
go build/run ./cmd/msrecon
```
## Rust Crates
In this project, Rust is used for processing and analyzing CPU, memory, network, and other components. The relevant folder is `crates`. General commands can be executed via the root commands such as.

```bash
cargo build --workspace

cargo test --workspace
```

## Detail of crates each a specific component of the system.

```bash
MSRecon
├─ crates
│  ├─ core-processing   #For processing and analyzing CPU, memory, network, and other components.
│  ├─ disk              #For processing and analyzing disk components.  
│  ├─ memory            #For processing and analyzing memory components.
│  ├─ network           #For processing and analyzing network components.
│  └─ process           #For processing and analyzing process components.
```


## Runtime monitoring

See the [Rust monitor and Go streaming API](docs/DEVELOPER.md#runtime-monitoring) for build instructions and a working example.