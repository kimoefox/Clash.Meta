# mihomo (Custom Alpha Build)

Personal multi-platform build of [MetaCubeX/mihomo](https://github.com/MetaCubeX/mihomo) (`Alpha` / `v1.19.35+`), merging the protocol enhancements from [AirportR/mihomo](https://github.com/AirportR/mihomo), the full core patch set from [appshubcc/Bettbox](https://github.com/appshubcc/Bettbox) (`v1.20.4`), and pure-Go **Panabit iWAN (`type: iwan`)** userspace L3 outbound support — with full upstream Git histories preserved.

## Credits & Acknowledgements

This repository stands on the work of the following upstream projects and contributors:

- **[MetaCubeX/mihomo](https://github.com/MetaCubeX/mihomo)** — Official upstream rule-based proxy core (GPL-3.0), synced through `v1.19.35` / `Alpha@af0c8cd6`.
- **[AirportR/mihomo](https://github.com/AirportR/mihomo)** (by `AirportR`, `wangwei354`, and contributors) — Protocol integrations (`x365`, `miu`, `ninja`) and initial Bettbox / FlClash core patch set.
- **[MiuProtocol/Miu](https://github.com/MiuProtocol/Miu)** — Miu protocol specification and reference core (`transport/miu/`, MIT License).
- **[SakurakaiCat/x365-core](https://github.com/SakurakaiCat/x365-core)** — X365 protocol specification.
- **[Ricky-Hao/iwand](https://github.com/Ricky-Hao/iwand)** — Open-source Panabit iWAN SD-WAN protocol reference used to build the pure-Go `transport/iwan` client and userspace L3 outbound.
- **[appshubcc/Bettbox](https://github.com/appshubcc/Bettbox)** (`v1.20.4`, `core/Clash.Meta`) — Power-saving, concurrency, low-memory, and overlay lifecycle core patches.

> **Note:** This is an unofficial personal build. If you encounter bugs or build issues with binaries from this repository, please report them here rather than opening issues on upstream `MetaCubeX/mihomo`, `AirportR/mihomo`, `appshubcc/Bettbox`, or `Ricky-Hao/iwand`.

## Additions & Differences from Upstream

On top of merging the latest `MetaCubeX/mihomo` (`Alpha`) and `AirportR/mihomo` (`Alpha`) trees, this repository includes:

1. **Panabit iWAN (`type: iwan`) userspace L3 outbound**:
   - Pure-Go protocol implementation (`transport/iwan/`) supporting MD5 control packet signing, AES-128-ECB password authentication TLV, optional 8-byte repeating XOR data encryption (`encrypt`), `IPFRAG` reassembly, optional `SEGRT` decrypt, `pipe-id`/`pipe-idx`, and graceful `PKT_CLOSE`.
   - Runs over mihomo's built-in userspace IP stack (`mipstack` / `gVisor`) without OS TUN privileges, supporting TCP & UDP, lazy connect, `handshake-timeout`, `remote-dns-resolve` (falling back to `OPENACK`-pushed DNS when `dns` is unset), and `dialer-proxy` chaining.
   - Power-saving integration: configurable `idle-timeout` (default `60s`, `0` disables auto-timer) and Bettbox `CloseIdle()` support to stop 2s `ECHO` keepalives when idle and transparently reconnect on next dial.
   - See [Panabit iWAN (`type: iwan`) Configuration](#panabit-iwan-type-iwan-configuration) below for the full node schema and field reference.

2. **Full Bettbox `v1.20.4` core patch set (standalone-compatible)**:
   - **Power-saving & disk I/O reduction**: batched async FakeIP bbolt persistence (`component/profile/cachefile/patch_fakeip_batch.go`, coalescing writes with 1s/256-entry flush + clean shutdown flush); `CloseIdle()` across Hysteria, Hysteria2, TUIC, gRPC, VLESS-XHTTP, AnyTLS, `Miu`, and `Iwan`; lazy AnyTLS idle cleanup; deduplicated/batched health checks; TUN IPv6 UDP fast-reject.
   - **Low memory & latency**: dynamic elastic `RelayCopy` buffers (`common/net/patch_relay.go`, 4KB/2KB baseline bursting to 32KB/16KB under a global budget); scoped 256-entry LRU TLS/uTLS client session caches (`component/tls/patch_session_cache.go`) across VMess/VLESS/HTTP/SOCKS5/Sudoku; segmented hash + merged `IpCidrSet` indexing for `classical` rule-providers; flat mmap GeoSite & domain rule-set caches; regex cache; lock-free `runtime/metrics` memory stats; compact proxy delay states.
   - **Concurrency & reliability**: `RWMutex` protection around MMDB/ASN mmap reload (`component/mmdb/patch_lock.go`), atomic `Stream.dieErr` race fix for AnyTLS, `URLTest` `keepDeadFastNode` & `Fallback` `firstAliveProxy` stability, WebSocket control frame size/FIN bounds check (`transport/vmess/patch_websocket.go`), Tailscale proxied UDP session renewal (`adapter/outbound/patch_tailscale.go`), CNAME hosts resolution in `component/resolver`, full `r.transports` DNS `ResetConnection`, EasyTier/Tailscale multi-instance DNS registry, DoH3/DoQ recovery, and cross-platform DIRECT UDP source-port collision prevention (`patch_direct.go`).
   - **Bettbox / Cattbox App compatibility**: includes kernel-level QUIC Initial blocking toggle (`tunnel/patch_block_quic.go`, off by default), `hub/route.StateChangedCallback` & `provider.OnProxiesUpdated` push callbacks, and `patch_overlay*.go` Tailscale/ZeroTier/EasyTier lifecycle hooks (zero overhead on standalone core) while preserving standalone `updateListeners` / `updateTun` / `updateTunnels` and `!embedMode` `/upgrade/ui`.
3. **Latest `MetaCubeX/mihomo` (`v1.19.35` / `Alpha@af0c8cd6`) fixes**:
   - TUN IPv6 fixes (`sing-tun v0.4.30`), TUIC `ech-opts` per-dial TLS config fix (`#3564`), Snell inbound AEAD deadline sync (`#3597`), preserving outer ALPN for WSS+ECH, Hysteria2 converter IPv6 port-hopping (`#3610`) & URI userinfo decode (`#3575`), Android WASM compiler engine (`wazero`), Sniffer `skipList` zero-byte protection (`#3550`), forgetting in-flight DNS lookups on `ResetConnection` (`#3533`), `xhttp` system-clock panic guard (`#3521`), XHTTP HTTP/2 stream receive window config (`#3331`), Hysteria defragger reset (`#3537`), WebSocket upgrade validation (`#3538`), and `smux` error cleanup (`#3517`).
4. **Restored upstream `mieru` inbound fix (`#3236`)**: Re-applied `inbound.WithInUser` metadata for both TCP and UDP in `listener/mieru/server.go`.
5. **Hardened `ninja` subscription deobfuscation & password fallback**: Restored `AirportR`'s `mihomo-ninja` subscription deobfuscation (`transport/ninja/obf.go`) with strict `#!PASS-INFO` field allowlists, `node_password`/`node-password` support, BaseN validation, `proxy-providers` isolation, and empty `password` -> `node-password` fallback.
6. **Multi-platform CI & Releases**: `.github/workflows/build.yml` runs protocol/core tests and publishes formal `Latest` multi-platform releases (with `with_gvisor`) for Linux, macOS, Windows, Android (NDK), and FreeBSD on version tags following `v<mihomo-version>-F<rev>` (e.g. `v1.19.35-F1`, `v1.19.35-F2`).

## Panabit iWAN (`type: iwan`) Configuration

### Minimal Example

```yaml
proxies:
  - name: "iwan"
    type: iwan
    server: server.example.com
    port: 443
    username: myuser
    password: mypassword
    mtu: 1400
    encrypt: false
```

### Full Example (with UDP, Remote DNS & Power-Saving Options)

```yaml
proxies:
  - name: "iwan-full"
    type: iwan
    server: server.example.com
    port: 443
    username: myuser
    password: mypassword
    mtu: 1400
    encrypt: true
    udp: true
    handshake-timeout: 6
    idle-timeout: 60
    remote-dns-resolve: true
    # dns: [1.1.1.1, 8.8.8.8] # omit to automatically use DNS pushed by OPENACK
    pipe-id: 0
    pipe-idx: 0
    ip-stack: mipstack        # mipstack | gvisor | auto
    # dialer-proxy: "relay"   # standard mihomo BasicOption fields also supported
```

### Field Reference

| Field | Type | Required | Default | Description |
| --- | --- | --- | --- | --- |
| `name` | `string` | Yes | — | Proxy node name. |
| `type` | `string` | Yes | — | Must be `iwan`. |
| `server` | `string` | Yes | — | Panabit iWAN server hostname or IP address. |
| `port` | `int` | Yes | — | Server UDP port (`1`–`65535`). |
| `username` | `string` | Yes | — | iWAN account username (max 253 bytes). |
| `password` | `string` | Yes | — | iWAN account password. Passwords longer than 16 bytes are truncated by the protocol's single AES-128-ECB auth block. |
| `mtu` | `int` | No | `1400` | Tunnel MTU (`68`–`1600`). Automatically clamped down if the server returns a smaller MTU in `OPENACK`. |
| `encrypt` | `bool` | No | `false` | Enable 8-byte repeating XOR data encryption (`PKT_DATA_ENC`, key `MD5(username + password)[:8]`). |
| `udp` | `bool` | No | `false` | Enable UDP relay over the userspace IP stack. |
| `handshake-timeout` | `int` | No | `6` | Handshake timeout in seconds (`PKT_OPEN` is retried every 2s). |
| `idle-timeout` | `int` | No | `60` | Idle auto-disconnect timeout in seconds. After all connections close and stay idle for this duration, sends `PKT_CLOSE` and stops the 2s `ECHO` keepalive until the next dial. Set `0` to disable the auto-timer (still responds to `CloseIdle()`). |
| `remote-dns-resolve` | `bool` | No | `false` | Resolve target domains inside the iWAN tunnel instead of locally. |
| `dns` | `[]string` | No | *(from `OPENACK`)* | DNS server(s) used when `remote-dns-resolve: true`. If omitted, uses the DNS server(s) pushed by the iWAN server (TLV 5 / TLV 6). |
| `pipe-id` | `int` | No | `0` | Optional Panabit pipe ID (`0`–`32767`, sent in TLV `0x0a` when non-zero). |
| `pipe-idx` | `int` | No | `0` | Optional Panabit pipe index (`0` or `1`, sent in TLV `0x0a` when non-zero). |
| `ip-stack` | `string` | No | `mipstack` | Userspace L3 stack (`mipstack`, `gvisor`, or `auto`). |

> **Notes:**
> - **Outbound only**: Acts as a client proxy outbound; no OS TUN privileges or root permissions are needed.
> - **IPv4 tunnel**: Panabit iWAN is an IPv4-only L3 tunnel; IPv6 destinations routed to an `iwan` proxy are rejected.
> - **Standard fields**: Common mihomo options (`dialer-proxy`, `interface-name`, `routing-mark`, `ip-version`) are supported for dialing the upstream UDP server.

## License

This project follows the upstream **GNU General Public License v3.0** (see `LICENSE`). Third-party components retain their respective licenses (e.g. `transport/miu/LICENSE`, MIT).
