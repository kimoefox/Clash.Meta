# mihomo (Custom Alpha Build)

Personal multi-platform build of [MetaCubeX/mihomo](https://github.com/MetaCubeX/mihomo) (`Alpha`), merging the protocol enhancements from [AirportR/mihomo](https://github.com/AirportR/mihomo), the full core patch set from [appshubcc/Bettbox](https://github.com/appshubcc/Bettbox) (`v1.20.3`), and pure-Go **Panabit iWAN (`type: iwan`)** userspace L3 outbound support — with full upstream Git histories preserved.

## Credits & Acknowledgements

This repository stands on the work of the following upstream projects and contributors:

- **[MetaCubeX/mihomo](https://github.com/MetaCubeX/mihomo)** — Official upstream rule-based proxy core (GPL-3.0), synced through `Alpha@faf5a5e0`.
- **[AirportR/mihomo](https://github.com/AirportR/mihomo)** (by `AirportR`, `wangwei354`, and contributors) — Protocol integrations (`x365`, `miu`, `ninja`) and initial Bettbox / FlClash core patch set.
- **[MiuProtocol/Miu](https://github.com/MiuProtocol/Miu)** — Miu protocol specification and reference core (`transport/miu/`, MIT License).
- **[SakurakaiCat/x365-core](https://github.com/SakurakaiCat/x365-core)** — X365 protocol specification.
- **[Ricky-Hao/iwand](https://github.com/Ricky-Hao/iwand)** — Open-source Panabit iWAN SD-WAN protocol reference used to build the pure-Go `transport/iwan` client and userspace L3 outbound.
- **[appshubcc/Bettbox](https://github.com/appshubcc/Bettbox)** (`v1.20.3`, `core/Clash.Meta`) — Power-saving, concurrency, low-memory, and overlay lifecycle core patches.

> **Note:** This is an unofficial personal build. If you encounter bugs or build issues with binaries from this repository, please report them here rather than opening issues on upstream `MetaCubeX/mihomo`, `AirportR/mihomo`, `appshubcc/Bettbox`, or `Ricky-Hao/iwand`.

## Additions & Differences from Upstream

On top of merging the latest `MetaCubeX/mihomo` (`Alpha`) and `AirportR/mihomo` (`Alpha`) trees, this repository includes:

1. **Panabit iWAN (`type: iwan`) userspace L3 outbound**:
   - Pure-Go protocol implementation (`transport/iwan/`) supporting MD5 control packet signing, AES-128-ECB password authentication TLV, optional 8-byte repeating XOR data encryption (`encrypt`), `IPFRAG` reassembly, optional `SEGRT` decrypt, `pipe-id`/`pipe-idx`, and graceful `PKT_CLOSE`.
   - Runs over mihomo's built-in userspace IP stack (`mipstack` / `gVisor`) without OS TUN privileges, supporting TCP & UDP, lazy connect, `handshake-timeout`, `remote-dns-resolve` (falling back to `OPENACK`-pushed DNS when `dns` is unset), and `dialer-proxy` chaining.
   - Power-saving integration: configurable `idle-timeout` (default `60s`, `0` disables auto-timer) and Bettbox `CloseIdle()` support to stop 2s `ECHO` keepalives when idle and transparently reconnect on next dial.
   - See [Panabit iWAN (`type: iwan`) Configuration](#panabit-iwan-type-iwan-configuration) below for the full node schema and field reference.

2. **Full Bettbox `v1.20.3` core patch set (standalone-compatible)**:
   - **Power-saving & idle cleanup**: `CloseIdle()` across Hysteria, Hysteria2, TUIC, gRPC, VLESS-XHTTP, AnyTLS, plus extended to `Miu` and `Iwan`; lazy AnyTLS idle cleanup; deduplicated/batched health checks; TUN IPv6 UDP fast-reject.
   - **Performance & low memory**: segmented hash + merged `IpCidrSet` indexing for `classical` rule-providers (`rules/provider/patch_classical.go`), flat mmap GeoSite & domain rule-set caches, regex cache, lock-free `runtime/metrics` memory stats, compact proxy delay states, and UDP direct source-port collision avoidance.
   - **Concurrency & stability**: `RWMutex` protection around MMDB/ASN mmap reload (`component/mmdb/patch_lock.go`), atomic `Stream.dieErr` race fix for AnyTLS, `URLTest` `keepDeadFastNode` anti-flap stability, full `r.transports` DNS `ResetConnection`, EasyTier/Tailscale multi-instance DNS registry, and DoH3/DoQ recovery.
   - **Bettbox App compatibility**: includes `patch_overlay*.go` Tailscale/ZeroTier/EasyTier lifecycle hooks (zero overhead / zero background goroutines on standalone core) while preserving standalone `updateListeners` / `updateTun` / `updateTunnels` in `hub/executor/executor.go`.
3. **Latest `MetaCubeX/mihomo` (`Alpha`) fixes**:
   - Sniffer `skipList` protection against zero-byte closed/canceled connections (`#3550`), forgetting in-flight DNS lookups on `ResetConnection` (`#3533`), `xhttp` system-clock panic guard (`#3521`), XHTTP HTTP/2 stream receive window config (`#3331`), Hysteria defragger reset (`#3537`), WebSocket upgrade validation (`#3538`), Tailscale `rAddrPort` fix (`#3535`), and `smux` error cleanup (`#3517`).
4. **Restored upstream `mieru` inbound fix (`#3236`)**: Re-applied `inbound.WithInUser` metadata for both TCP and UDP in `listener/mieru/server.go`.
5. **Hardened `ninja` subscription deobfuscation & password fallback**: Restored `AirportR`'s `mihomo-ninja` subscription deobfuscation (`transport/ninja/obf.go`) with strict `#!PASS-INFO` field allowlists, `node_password`/`node-password` support, BaseN validation, `proxy-providers` isolation, and empty `password` -> `node-password` fallback.
6. **Multi-platform CI & Releases**: `.github/workflows/build.yml` runs protocol/core tests and publishes pre-built binaries (with `with_gvisor`) for Linux, macOS, Windows, Android (NDK), and FreeBSD.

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
