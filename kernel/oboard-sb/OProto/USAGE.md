# OProto transport development builds

The data plane implements native PSK TCP with multiplexed STREAM and UoT, plus QUIC STREAM and QUIC DATAGRAM using mutually verified TLS 1.3. Both transports validate a provisioned peer, grant, route and exact destination before routing. Native TCP opens after the authenticated challenge. QUIC STREAM retains the client-first restriction. Use native TCP for applications where the target sends first.

Native UDP Channel, production cold-link early execution and its global control-plane switch, managed provisioning, and independent interoperability/security review remain outside this development build. The URI codec validates both draft methods and the demo can import a self-contained PSK share as a native TCP client configuration. The mTLS reference requires a separately provisioned certificate profile before it can be used by an importer.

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

Native UDP carriage through a TCP link uses UoT. QUIC links negotiate QUIC DATAGRAM with a conservative maximum of 1150 bytes of business payload before any further path limit. Keep large UDP traffic on paths with an appropriate application MTU. The kernel selects the configured OProto transport using the existing routing rules.
