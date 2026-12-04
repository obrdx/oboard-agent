# OProto transport development builds

The data plane implements native PSK TCP with multiplexed STREAM and UoT (randomized stealth peer tag + ephemeral X25519 PFS in 0 extra RTT + anti-active-probing silent drain + active PING/PONG keepalive and graceful GOAWAY drain), optional attached native UDP with authenticated path validation and key rotation, and mutually authenticated QUIC STREAM and QUIC DATAGRAM using TLS 1.3. Both transports validate a provisioned peer, grant, route, protocol, and destination policy before routing — supporting fixed targets as well as multi-target/dynamic rules (`targets`, `deny_targets`, `allow_private`) and multi-route policies with `route_tag` propagation. Manually configured native TCP pipelines the challenge handshake with SETTINGS and the first OPEN. QUIC STREAM supports server-first traffic when both peers advertise stream activation. Native TCP and native UDP support dynamic record sizing (enabled by default) and optional bounded padding/pacing traffic shaping.

Native UDP channels use the TCP control link for negotiation and rotation. Channel negotiation and authenticated probe replies advance startup immediately. The maintenance timer covers probe retries and key rotation. Both peers still validate the path and confirm a base MTU before carrying application datagrams. The URI codec validates both draft methods and the demo can import a self-contained PSK share as a native TCP client configuration. The demo and kernel outbound can also import an mTLS reference using a locally provisioned certificate profile.

## Demo configuration

The single binary takes a JSON file. From the kernel module, build using the workspace cache and an explicit output under the workspace root.

```sh
go build -tags with_utls,with_gvisor -o ../../../dist/bin/oproto-demo ./OProto/cmd/oproto
```

The example server accepts an explicitly authorized certificate and forwards only to a local HTTP service at TCP port 8080. Supply a CA, an appropriate server certificate with the configured DNS name as a SAN, and a client-auth certificate issued by the trusted client CA. Set `client_sha256` to the 64-character hex SHA-256 fingerprint of the client's DER leaf certificate. Keep certificate and key files outside the repository.

```json
{
  "mode": "server",
  "listen": "127.0.0.1:9443",
  "tls": {
    "ca_path": "/path/to/client-ca.pem",
    "certificate_path": "/path/to/server.pem",
    "key_path": "/path/to/server.key"
  },
  "peers": [{
    "client_sha256": "<client DER SHA-256>",
    "route_id": 1,
    "grant_ref": 2,
    "target": "127.0.0.1:8080"
  }]
}
```

```json
{
  "mode": "client",
  "listen": "127.0.0.1:10880",
  "server": "127.0.0.1:9443",
  "server_name": "oproto.test",
  "target": "127.0.0.1:8080",
  "route_id": 1,
  "grant_ref": 2,
  "tls": {
    "ca_path": "/path/to/server-ca.pem",
    "certificate_path": "/path/to/client.pem",
    "key_path": "/path/to/client.key"
  }
}
```

Run the binary once for each configuration. With an HTTP service running on the target port, request `http://127.0.0.1:10880/` through the local client.

## oboard-sb configuration

Use `type: "oproto"` in manual kernel JSON. On the inbound use `listen`, `listen_port`, `tls` and `peers` as above. On the outbound use `server`, `server_port`, `server_name`, `tls`, `route_id` and `grant_ref`. TLS paths are local to the respective host. Use existing kernel routing to select the outbound. A relay can receive on an OProto inbound and route to another OProto outbound with separate credentials and a separate grant for that hop.


## Native TCP and UoT

Use `"transport": "tcp"` on both ends. For the server add `"tcp_peers": [{"credential":"<98-character PSK credential token>","target":"127.0.0.1:8080"}]`. The credential token is the userinfo value after `op1-aes128gcm:` in a provisioned OProto share URI. It contains the PSK and is secret. The same token goes in the client's `credential` field. The route and grant come from the token.

To authorize multiple or dynamic destinations on a peer, specify `"targets"` (exact `host:port`, `cidr:port`, `cidr:start-end`, `domain:port`, `*.domain:port`, `*:*`, or portless forms), optional `"deny_targets"` (evaluated before allow rules), and `"allow_private": false` (default — blocks loopback, RFC1918, link-local, and CGNAT destinations on wildcard rules unless explicitly matched or enabled). A single peer credential can also carry `"routes"` entries (`route_id`, `grant_ref`, `route_tag`, `targets`, `deny_targets`, `allow_private`, `allow_tcp`, `allow_udp`, `expires_at`); the matched `route_tag` is propagated into `oboard-sb` `metadata.User` for downstream routing rules.

Set `mux: "off"` to restrict the outbound to a single concurrent flow per link. In default `mux: "auto"` mode, the native client reuses established links and spreads concurrent streams across a bounded pool (`max_links`, default `8`, max `32`; up to `256` flows per link) without holding pool locks across dials. Unconnected UDP `PacketConn` sessions (`ListenPacket`) open a single Full Cone (`PacketAddr`, `OPEN` flag `0x01`) OProto datagram flow per client association with batch packet read/write support, carrying compact per-packet destination/source addresses (IPv4 7 B, IPv6 19 B) with server-side per-packet destination policy authorization so single-hop and multi-hop chains preserve Endpoint-Independent Mapping and Endpoint-Independent Filtering (Full Cone NAT / NAT 1).

On `oboard-sb`, native TCP inbounds support `"managed_users": true` for hot-reloading peers through the `runtime_users` lane (`runtime_users:oproto` capability) without disconnecting unaffected peers, while immediately closing revoked or rotated peer sessions. Live per-inbound/per-outbound pool, flow, native-UDP MTU/health, and shaping counters are exposed over the Unix health API at `GET /oproto/stats` (`oproto_stats_v1`).

Optional `"shaping"` settings control record sizing, bounded padding frames (`0x14`), and pacing on both TCP and native UDP:

```json
{
  "shaping": {
    "dynamic_record": true,
    "min_record_size": 4096,
    "max_record_size": 65400,
    "padding_mode": "off",
    "max_pad_bytes": 128,
    "max_overhead_percent": 15,
    "pacing_max_delay_ms": 0,
    "target_rate_kbps": 0
  }
}
```

Dynamic record sizing is enabled by default (`4 KiB` ramp up to `65400 B` under sustained writes, resetting after `100 ms` idle). Padding (`"random"` or `"bucket"`) and pacing default off and remain bounded by `max_overhead_percent` and MTU.

A demo client can instead set `share_uri` to the PSK share URI and supply a local `target` and loopback `listen`. The application still uses a normal local TCP socket. The server demo can also accept OProto UDP flows, and the kernel adapter exposes UDP outbound support.

For independent native UDP on the same listener port, enable `native_udp: true` on a TCP inbound. The TCP outbound selects it with `udp: "native"` (strict, fails closed on UDP blackout or oversize) or `udp: "auto"` (native-preferred with fast `1260 B` QUIC-friendly MTU probing — carrying 1200-byte RFC 9000 inner QUIC Initials plus IPv4/IPv6 Full Cone packet address headers — falling back to `1232 B` on strict IPv6 paths, ~1s initial failure detection with `5s -> 60s` exponential backoff so subsequent opens fall back to UoT in 0 ms, and seamless mid-flow/oversize TCP UoT fallback with automatic native recovery). `udp: "uot"` uses UoT directly with zero UDP probing; in `mux: "auto"` with `max_links >= 2`, UoT traffic is isolated onto a dedicated TCP carrier away from bulk TCP streams. Optional `quic_mode` (`"allow"` default, `"reject_on_uot"` to reject UDP/443 only when degraded to UoT so browsers fall back to HTTP/2 over TCP while keeping DNS/other UDP on UoT, or `"reject"`) controls proxied QUIC traffic.

QUIC transport (`transport: "quic"`) uses PMTUD up to `1350 B` datagrams (`MaxDatagramFrameSize: 1500`) plus a lazy unidirectional QUIC stream fallback for oversized UDP packets up to `65507 B` (so inner `>= 1200 B` QUIC Initials always succeed). Dual transport (`transport: "auto"`) binds both QUIC (UDP, mTLS) and Native TCP + UoT (TCP, PSK) on the same port and automatically fails over from QUIC to Native TCP + UoT with exponential backoff whenever UDP is blocked, re-probing QUIC after backoff. The kernel selects the configured OProto transport using the existing routing rules.


## mTLS share import

Set `share_uri` and `certificate_profiles` on the demo client or the kernel outbound. Supply the demo's loopback `listen` and fixed `target` separately. The import takes the server address, route and grant from the URI. The entry keyed by the URI's Base64URL profile ID supplies the local TLS files.

```json
{
  "certificate_profiles": {
    "<Base64URL profile ID>": {
      "server_name": "oproto.test",
      "server_id": "<32 lower-case hexadecimal digits>",
      "tls": {
        "ca_path": "/path/to/ca.pem",
        "certificate_path": "/path/to/client.pem",
        "key_path": "/path/to/client.key"
      }
    }
  }
}
```

The server certificate must pass CA and hostname verification and include the URI SAN `urn:oboard:oproto:node:<server_id>`. The local server ID must match the share's `sid`. Missing local profiles produce `CREDENTIAL_PROFILE_NOT_FOUND`.

## QUIC stream activation

Optional SETTINGS item `0x8001=1` enables server-first streams when both peers advertise it. The initiating endpoint sends one zero octet on the bound QUIC business stream immediately after submitting OPEN. The receiver consumes the octet after validating the stream binding and before connecting to the target. This costs one byte per QUIC STREAM and adds no request-response exchange. All remaining bytes are application data.


## Controller-managed TCP links

Set `oproto_links` through the Controller settings API or the MCP `settings.update` Changeset. Provision the links after setting an HTTPS `controller_url`, then deploy both endpoints through the signed Agent configuration workflow.

```json
{
  "oproto_cold_0rtt_enabled": false,
  "oproto_links": [{
    "name": "east-hop",
    "sender_server_id": 4,
    "receiver_server_id": 8,
    "source_port": 18800,
    "source_inbounds": ["socks-in"],
    "receiver": "192.0.2.8:9443",
    "receive_listen": "0.0.0.0",
    "targets": ["*:80", "*:443", "example.com:*"],
    "deny_targets": ["*.internal:*"],
    "allow_private": false,
    "next_link": "exit-hop",
    "mux": "auto",
    "max_links": 8,
    "udp": "auto",
    "quic_mode": "allow",
    "shaping": {
      "dynamic_record": true,
      "padding_mode": "off"
    }
  }]
}
```

A managed link supports fixed-target loopback forwarding (`source_port` + `target`) as well as dynamic multi-target proxy routing (`source_inbounds` without `override_address`, `targets`, `deny_targets`, `allow_private`, and multi-hop chaining via `next_link` or same-node loopback matching). The receiver binds the configured listen IP and receiver port for TCP and native UDP. The sender defaults to `udp: "auto"` (native UDP with 0ms backoff & seamless mid-flow UoT fallback), `quic_mode: "allow"` (optional `"reject_on_uot"` / `"reject"`), and `mux: "auto"` with up to `max_links` pooled links and dedicated UoT carrier isolation. Mixed chains (e.g. Native UDP on hop 1 and UoT on hop 2) work hop-by-hop with automatic limit propagation. The Controller rejects cycles across `next_link` and loopback hops. Each managed link has a separate receiver grant and authority token. The Controller derives the two endpoints' PSK configuration and omits credentials from system settings responses. Saving a link set issues a new generation for that set, so deploy both endpoints after every save. A separately persisted receive-generation floor rejects a rolled-back Controller database. If desired state is restored from an older generation, review and save the links to reissue credentials before deployment.

The panel switch **OProto 链路 → 冷链路 0-RTT** defaults off. Cold-link authority uses background long-poll leases instead of synchronous per-link Controller RPCs: each receiver generates an ephemeral in-memory `boot_epoch` and registers it via background `sync`, receiving a bounded lease (`lease_ttl`) and instant invalidation on policy/toggle/generation change or database rollback; each sender fetches the receiver-bound `link_epoch = HMAC(sessionSecret, controller_epoch || boot_epoch || handle)[:16]` via background `epoch`. On a cold challenge link (pipelined 1.5 RTT: `ServerHello + SETTINGS` followed by `FINISH + SETTINGS + OPEN`) or a cold 0-RTT link (`ClientHello + EarlyRecord`), the receiver verifies the active lease, policy, `link_epoch`, `±30s` timestamp window, and local replay table completely in RAM with zero online Controller RTT. Receiver restart, local wall-clock rollback, Controller restart, toggle changes, or generation/policy changes invalidate the epoch before further admissions. Early errors and ambiguous outcomes end the attempt without an automatic retry. Existing authenticated Mux links reuse their session for new flows without re-handshaking. The setting affects native TCP cold STREAM and UDP/UoT Full Cone PacketAddr opens; QUIC uses its negotiated path.
