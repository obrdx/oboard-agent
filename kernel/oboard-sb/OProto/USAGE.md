# OProto transport development builds

The data plane implements native PSK TCP with multiplexed STREAM and UoT, plus QUIC STREAM and QUIC DATAGRAM using mutually verified TLS 1.3. Both transports validate a provisioned peer, grant, route and exact destination before routing. Manually configured native TCP opens after the authenticated challenge. QUIC STREAM supports server-first traffic when both peers advertise stream activation. Earlier implementations continue to use client-first streams.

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

Use `"transport": "tcp"` on both ends. For the server add `"tcp_peers": [{"credential":"<98-character PSK credential token>","target":"127.0.0.1:8080"}]`. The credential token is the userinfo value after `op1-aes128gcm:` in a provisioned OProto share URI. It contains the PSK and is secret. The same token goes in the client's `credential` field. The route and grant come from the token. Set `mux: "off"` to restrict the outbound to a single concurrent flow per link. The native client reuses established links and opens at most four when existing links reach capacity.

A demo client can instead set `share_uri` to the PSK share URI and supply a local `target` and loopback `listen`. The application still uses a normal local TCP socket. The server demo can also accept OProto UDP flows, and the kernel adapter exposes UDP outbound support.

For independent native UDP on the same listener port, enable `native_udp: true` on a TCP inbound. The TCP outbound selects it with `udp: "native"` and requires successful path validation. `udp: "auto"` allows UoT fallback if native UDP cannot establish a usable path. Existing configurations without an explicit UDP mode retain UoT. A validated channel advertises the smaller of both directions’ confirmed MTU budgets. UDP traffic is never retransmitted by OProto. QUIC links negotiate QUIC DATAGRAM with a conservative maximum of 1150 bytes of business payload before any further path limit. Keep large UDP traffic on paths with an appropriate application MTU. The kernel selects the configured OProto transport using the existing routing rules.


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
    "receiver": "192.0.2.8:9443",
    "receive_listen": "0.0.0.0",
    "target": "127.0.0.1:8080"
  }]
}
```

The sender binds TCP and UDP on `127.0.0.1:source_port` and forwards to the fixed target from the receiver. The receiver binds the configured listen IP and receiver port for TCP and native UDP. The sender prefers native UDP and falls back to UoT. A receiver target matching a managed sender’s loopback entry on the same node is routed in process to that next link, retaining the hop limit. The Controller rejects cycles in the managed links. Each managed link has a separate receiver grant and authority token. The Controller derives the two endpoints' PSK configuration and omits the credentials from system settings responses. Saving a link set issues a new generation for that set, so deploy both endpoints after every such save. A separately persisted receive-generation floor rejects a rolled-back Controller database. If desired state is restored from an older generation, review and save the links to reissue credentials before deployment.

The panel switch **OProto 链路 → 冷链路 0-RTT** defaults off. The sender periodically retrieves the live policy over HTTPS. A sender without a fresh epoch uses the challenge path. With a fresh epoch it can send the first TCP OPEN in the authenticated ClientHello flight. The native TCP wire encodes this with ClientHello flag bit 0 and a single encrypted record holding the 16-byte authority epoch followed by SETTINGS and STREAM OPEN on flow 1. OPEN permits at most 4096 bytes of initial data. The current kernel sends early OPEN and streams application bytes after link setup.

The receiver validates the configured grant and target before asking the Controller to admit the early OPEN. The Controller serializes claims by handle and ClientHello salt within the 30-second timestamp skew window. Restart, switch or generation changes invalidate the epoch before further admissions. The receiver must obtain a successful claim before it acknowledges early execution or routes the flow. Early errors and ambiguous outcomes end the attempt without an automatic retry. Managed cold challenge links also verify the credential generation over HTTPS. Existing authenticated Mux links reuse their session for new flows without contacting the Controller. A relay can forward the upload while a downstream OPEN is pending. It sends its own OPEN_OK before response data or a graceful close. The setting affects native TCP cold STREAM opens. UDP and QUIC use their negotiated paths.
