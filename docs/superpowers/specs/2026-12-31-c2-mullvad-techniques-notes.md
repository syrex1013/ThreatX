# Implementation notes — 2026-12-31

## Sliver Go dependency version
`github.com/bishopfox/sliver` is pinned at **v1.7.3**: v1.7.9 requires Go 1.27.3
(toolchain bump) and v1.7.5–v1.7.8 have no published release assets; v1.7.3 is a
Go 1.25.6 module with matching downloadable `sliver-server_linux-amd64` (v1.7.3)
and the same protobuf/gRPC surface for the calls the client uses.
