# v2rayn-rs

Rust rewrite of the v2rayN client core. This workspace currently contains the headless core
(`v2rayn-core`) and a local runner (`v2rayn-cli`). GUI (Tauri 2) and platform integrations
come in later phases.

## Layout

- `crates/v2rayn-core` — transport (TCP/TLS/WebSocket + early data), proxy protocols
  (VLESS, Trojan), outbound (direct, WS proxy), inbound (SOCKS5 CONNECT + UDP ASSOCIATE),
  share-link parsing, and a Rust mock Worker server used by the integration tests.
- `crates/v2rayn-cli` — `serve` local SOCKS5 runner and `parse-link` helper.
- `tools/parity` — generator for golden vectors extracted from the reference Worker script.

## Build and test

```sh
export CARGO_TARGET_DIR=/data/v2rayn-rs-target
cargo test --workspace
```

## Protocol notes

Behaviour is matched byte-for-byte against the reference Cloudflare Worker script
(`_worker.js`, EDTunnel line, 2026-12-15):

- WebSocket early data: `?ed=2560` in the path plus `Sec-WebSocket-Protocol: <base64url>`.
  The server validates that early data starts with a VLESS header (UUID at bytes 1..17) or a
  Trojan header (SHA-224 hex password + CRLF at bytes 56..58), and rejects payloads over 8 KiB.
- VLESS request: `[version=0][uuid 16][optLen][cmd 1|2][port BE][atyp 1=IPv4,2=domain,3=IPv6][addr]`.
  Server response starts with `[version, 0]`. UDP is only accepted for port 53.
- Trojan request: `sha224(password) hex 56 bytes + CRLF + cmd(1=TCP,3=UDP) + SOCKS5 addr + port + CRLF`.
- Trojan UDP datagrams: `[atyp addr port][len BE][CRLF][dns payload]`.
- Shadowsocks AEAD (aes-128-gcm / aes-256-gcm, password = UUID) over WebSocket and XHTTP/gRPC
  transports are planned for the next phases; the trait boundaries are already in place.
