# netbrida

**An MCP server, written in Go, for managing network switches, IP cameras, network printers,
and server BMCs, with IPMI support.**

[English](README.md) | [Español](README.es.md)

> **Status:** early development. The repository holds the project structure and its quality
> checks; the MCP server is not implemented yet, and `netbrida --version` is the only command.

## Contents

- [Requirements](#requirements)
- [Building from source](#building-from-source)
- [Development](#development)
- [License](#license)

## Requirements

- **Go 1.27.4 or later and Make** to build from source. Binaries are built without CGO
  and do not require Go to be installed at runtime.
- **Python 3 and Node.js** only to install the analysis tools used by `make check`.

## Building from source

```sh
git clone https://github.com/inode64/netbrida.git
cd netbrida
make build
sudo make install
```

The binary is written to `bin/netbrida` and installed to `/usr/bin/netbrida`. You can adjust
the destination using `PREFIX` and `BINDIR`; `DESTDIR` supports package staging.

Make uses `GOAMD64=v1` by default to maintain compatibility with older x86-64 CPUs.
You can identify a build with `make build VERSION=v1.2.3` and check the result
using `netbrida --version`.

## Development

| Command | Purpose |
| --- | --- |
| `make tools` | Install the pinned analysis tools into `bin/` (versions in `tools/versions.mk`). |
| `make check` | Static analysis, security checks, build, and tests; the same gate CI runs. |
| `make fmt` | Format the Go code. |
| `make test` | Run the tests with the race detector and write coverage to `bin/coverage.out`. |
| `make fuzz FUZZ_PACKAGE=./internal/x FUZZ_TARGET=FuzzX` | Fuzz one target. |

## License

netbrida is free software licensed under **GPL-3.0-or-later**. You can redistribute
and modify it under version 3 of the GNU General Public License or any later version.
It is distributed without warranty. See [LICENSE](LICENSE).
