# OProto QUIC prototype

This data-plane prototype implements the QUIC STREAM profile of the OProto v1 draft. It uses TLS 1.3 with mutually verified certificates and ALPN `oproto/1`. One authenticated link serves up to 64 client-initiated TCP flows. Stream payload is sent as native QUIC bytes after the control stream carries OPEN. The listener authorizes a client certificate fingerprint, route, grant and exact destination before routing.

The prototype is for client-first traffic such as HTTP or TLS. The current QUIC implementation exposes a new client-initiated stream to the receiver when the client writes or half-closes it. A target that must speak before the client sends bytes is outside this prototype. The currently implemented profile also excludes native TCP PSK, UDP proxying, UoT, QUIC DATAGRAM, the cold-link early-data switch, and share URI import. Use explicit local configuration; Controller-managed provisioning is outside the prototype.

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
