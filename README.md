# ztun: authenticated reverse TCP tunnel in Zig

`ztun` is a reference implementation of a serious but intentionally constrained reverse TCP tunnel for authorized administration and development workflows.

It is designed not to become an open proxy:

- the server accepts exactly one authenticated agent;
- the agent forwards only to one explicit IPv4 target allowlist entry;
- the public listener should normally bind to `127.0.0.1`;
- the pre-shared key must be 32 random bytes encoded as 64 hex characters;
- all multiplexed records are encrypted and authenticated with XChaCha20-Poly1305 after an HMAC-SHA256 challenge-response handshake.

This code is intended for systems and networks you own or are authorized to administer.

## Build

Target Zig 0.16.0 or newer on the same API line:

```sh
zig build
```

The binary will be installed at:

```sh
./zig-out/bin/ztun
```

The code was written against the Zig 0.16 `std.Io` networking style. I could not compile it in this environment because the Zig compiler is not installed here, so treat the exact stdlib calls as a near-complete reference implementation that may need small API adjustments against your exact Zig build.

## Example

On both machines, set the same high-entropy PSK:

```sh
export ZTUN_PSK=$(openssl rand -hex 32)
```

On the server/bastion side:

```sh
./zig-out/bin/ztun server 0.0.0.0:7000 127.0.0.1:9000 demo ZTUN_PSK
```

On the agent/origin side, where `127.0.0.1:5432` is the service being exposed to the server side:

```sh
./zig-out/bin/ztun agent 203.0.113.10:7000 127.0.0.1:5432 demo ZTUN_PSK
```

A client on the server side can now connect to:

```sh
127.0.0.1:9000
```

Traffic is carried over the authenticated encrypted control connection to the agent, then relayed to `127.0.0.1:5432` from the agent side.

## Protocol sketch

Handshake:

1. Server sends `ZTUNH1` + 32-byte server nonce.
2. Client sends `ZTUNA1` + 32-byte client nonce + client ID + HMAC-SHA256 over both nonces and client ID.
3. Server verifies the configured client ID and PSK-derived HMAC.
4. Both sides derive directional AEAD keys and nonce prefixes.

Encrypted record:

```text
uint32 sealed_len_be
XChaCha20-Poly1305(ciphertext(frame), tag)
```

Plain frame before encryption:

```text
uint8  frame_type
uint32 stream_id_be
uint32 payload_len_be
bytes  payload
```

Frame types:

```text
1 OPEN
2 DATA
3 CLOSE
4 PING
5 PONG
```

## What is implemented

- Reverse tunnel topology.
- Challenge-response authentication.
- XChaCha20-Poly1305 AEAD records.
- Directional session keys and nonces.
- Multiplexed streams over one control connection.
- Bounded frame size: 16 KiB payloads.
- Server-side stream cap: 256 streams by default.
- Ref-counted stream objects so the map, pumps, and writers can safely coordinate closure.
- No arbitrary destination selection by the remote peer.

## Production hardening checklist

Before using this beyond a lab or internal prototype, add:

- certificate-based identity or Noise XX/I K handshake instead of PSK-only identity;
- reconnect/backoff with server-side listener handoff;
- per-stream flow-control windows for fairness under many concurrent streams;
- half-close semantics where the underlying socket API exposes `shutdown`;
- metrics, structured logs, and audit logging for opened/closed streams;
- systemd service files or equivalent supervised process management;
- config-file parsing with explicit target aliases;
- integration tests that run a local echo server through the tunnel;
- fuzzing for the frame parser and handshake parser.
