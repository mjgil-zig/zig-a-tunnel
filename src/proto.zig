const std = @import("std");

pub const Io = std.Io;
pub const net = std.Io.net;

const HmacSha256 = std.crypto.auth.hmac.sha2.HmacSha256;
const Aead = std.crypto.aead.chacha_poly.XChaCha20Poly1305;

pub const max_payload: usize = 16 * 1024;
pub const frame_header_len: usize = 1 + 4 + 4;
pub const max_plain: usize = frame_header_len + max_payload;
pub const max_sealed: usize = max_plain + Aead.tag_length;

const hello_magic = [_]u8{ 'Z', 'T', 'U', 'N', 'H', '1', 0, 0 };
const auth_magic = [_]u8{ 'Z', 'T', 'U', 'N', 'A', '1', 0, 0 };
const ok_magic = [_]u8{ 'Z', 'T', 'U', 'N', 'O', '1', 0, 0 };

const nonce_len: usize = 32;
const mac_len: usize = 32;
const client_id_max: usize = 64;

const auth_label = "ztun v1 client authentication";
const root_label = "ztun v1 session root";
const record_ad_label = "ztun v1 encrypted record";

pub const FrameType = struct {
    pub const open: u8 = 1;
    pub const data: u8 = 2;
    pub const close: u8 = 3;
    pub const ping: u8 = 4;
    pub const pong: u8 = 5;
};

pub const Role = enum {
    server,
    client,
};

pub const FrameView = struct {
    typ: u8,
    stream_id: u32,
    payload: []const u8,
};

pub const SecureContext = struct {
    send_key: [32]u8,
    recv_key: [32]u8,
    send_nonce_prefix: [16]u8,
    recv_nonce_prefix: [16]u8,
    send_counter: u64 = 0,
    recv_counter: u64 = 0,

    pub fn init(psk: []const u8, server_nonce: []const u8, client_nonce: []const u8, client_id: []const u8, role: Role) SecureContext {
        var root: [32]u8 = undefined;
        deriveRoot(&root, psk, server_nonce, client_nonce, client_id);
        defer std.crypto.secureZero(u8, &root);

        var c2s_key: [32]u8 = undefined;
        var s2c_key: [32]u8 = undefined;
        var c2s_nonce_material: [32]u8 = undefined;
        var s2c_nonce_material: [32]u8 = undefined;
        hmacOne(&c2s_key, root[0..], "key client-to-server");
        hmacOne(&s2c_key, root[0..], "key server-to-client");
        hmacOne(&c2s_nonce_material, root[0..], "nonce client-to-server");
        hmacOne(&s2c_nonce_material, root[0..], "nonce server-to-client");

        var ctx: SecureContext = undefined;
        switch (role) {
            .client => {
                ctx.send_key = c2s_key;
                ctx.recv_key = s2c_key;
                ctx.send_nonce_prefix = c2s_nonce_material[0..16].*;
                ctx.recv_nonce_prefix = s2c_nonce_material[0..16].*;
            },
            .server => {
                ctx.send_key = s2c_key;
                ctx.recv_key = c2s_key;
                ctx.send_nonce_prefix = s2c_nonce_material[0..16].*;
                ctx.recv_nonce_prefix = c2s_nonce_material[0..16].*;
            },
        }
        ctx.send_counter = 0;
        ctx.recv_counter = 0;

        std.crypto.secureZero(u8, &c2s_key);
        std.crypto.secureZero(u8, &s2c_key);
        std.crypto.secureZero(u8, &c2s_nonce_material);
        std.crypto.secureZero(u8, &s2c_nonce_material);
        return ctx;
    }

    fn nonce(prefix: [16]u8, counter: u64) [Aead.nonce_length]u8 {
        var out: [Aead.nonce_length]u8 = undefined;
        out[0..16].* = prefix;
        std.mem.writeInt(u64, out[16..24], counter, .big);
        return out;
    }

    fn recordAd(counter: u64) [record_ad_label.len + 8]u8 {
        var out: [record_ad_label.len + 8]u8 = undefined;
        @memcpy(out[0..record_ad_label.len], record_ad_label[0..]);
        std.mem.writeInt(u64, out[record_ad_label.len .. record_ad_label.len + 8], counter, .big);
        return out;
    }

    pub fn seal(self: *SecureContext, plaintext: []const u8, sealed_out: []u8) ![]const u8 {
        if (plaintext.len > max_plain) return error.FrameTooLarge;
        if (sealed_out.len < plaintext.len + Aead.tag_length) return error.OutputBufferTooSmall;
        if (self.send_counter == std.math.maxInt(u64)) return error.RecordCounterExhausted;

        const counter = self.send_counter;
        const npub = nonce(self.send_nonce_prefix, counter);
        const ad = recordAd(counter);

        const ct_len = plaintext.len;
        var tag: [Aead.tag_length]u8 = undefined;
        Aead.encrypt(sealed_out[0..ct_len], &tag, plaintext, ad[0..], npub, self.send_key);
        @memcpy(sealed_out[ct_len .. ct_len + Aead.tag_length], tag[0..]);
        std.crypto.secureZero(u8, &tag);
        self.send_counter += 1;
        return sealed_out[0 .. ct_len + Aead.tag_length];
    }

    pub fn open(self: *SecureContext, plaintext_out: []u8, sealed: []const u8) ![]const u8 {
        if (sealed.len < Aead.tag_length) return error.BadRecordLength;
        if (sealed.len > max_sealed) return error.BadRecordLength;
        if (self.recv_counter == std.math.maxInt(u64)) return error.RecordCounterExhausted;

        const ct_len = sealed.len - Aead.tag_length;
        if (plaintext_out.len < ct_len) return error.OutputBufferTooSmall;

        var tag: [Aead.tag_length]u8 = undefined;
        @memcpy(tag[0..], sealed[ct_len .. ct_len + Aead.tag_length]);

        const counter = self.recv_counter;
        const npub = nonce(self.recv_nonce_prefix, counter);
        const ad = recordAd(counter);
        try Aead.decrypt(plaintext_out[0..ct_len], sealed[0..ct_len], tag, ad[0..], npub, self.recv_key);
        std.crypto.secureZero(u8, &tag);
        self.recv_counter += 1;
        return plaintext_out[0..ct_len];
    }
};

pub const Mux = struct {
    io: Io,
    stream: net.Stream,
    secure: SecureContext,
    write_mu: std.Thread.Mutex = .{},
    closed_mu: std.Thread.Mutex = .{},
    closed: bool = false,

    pub fn init(io: Io, stream: net.Stream, secure: SecureContext) Mux {
        return .{ .io = io, .stream = stream, .secure = secure };
    }

    pub fn close(self: *Mux) void {
        self.closed_mu.lock();
        if (self.closed) {
            self.closed_mu.unlock();
            return;
        }
        self.closed = true;
        self.closed_mu.unlock();
        self.stream.close(self.io);
    }

    pub fn sendFrame(self: *Mux, typ: u8, stream_id: u32, payload: []const u8) !void {
        if (payload.len > max_payload) return error.PayloadTooLarge;

        var plain_buf: [max_plain]u8 = undefined;
        const plain_len = frame_header_len + payload.len;
        var plain = plain_buf[0..plain_len];
        plain[0] = typ;
        std.mem.writeInt(u32, plain[1..5], stream_id, .big);
        std.mem.writeInt(u32, plain[5..9], @intCast(payload.len), .big);
        @memcpy(plain[frame_header_len..plain_len], payload);

        var sealed_buf: [max_sealed]u8 = undefined;

        self.write_mu.lock();
        defer self.write_mu.unlock();

        self.closed_mu.lock();
        const is_closed = self.closed;
        self.closed_mu.unlock();
        if (is_closed) return error.MuxClosed;

        const sealed = try self.secure.seal(plain, sealed_buf[0..]);
        var len_buf: [4]u8 = undefined;
        std.mem.writeInt(u32, len_buf[0..4], @intCast(sealed.len), .big);

        try writeAllRaw(self.io, self.stream, len_buf[0..]);
        try writeAllRaw(self.io, self.stream, sealed);
    }

    pub fn recvFrame(self: *Mux, reader: anytype, plain_buf: *[max_plain]u8, sealed_buf: *[max_sealed]u8) !FrameView {
        var len_buf: [4]u8 = undefined;
        try readExact(reader, len_buf[0..]);
        const sealed_len = std.mem.readInt(u32, len_buf[0..4], .big);
        if (sealed_len < Aead.tag_length or sealed_len > max_sealed) return error.BadRecordLength;

        const sealed = sealed_buf[0..sealed_len];
        try readExact(reader, sealed);

        const plain_len = sealed_len - Aead.tag_length;
        const plain = try self.secure.open(plain_buf[0..plain_len], sealed);
        if (plain.len < frame_header_len) return error.BadFrame;

        const typ = plain[0];
        const stream_id = std.mem.readInt(u32, plain[1..5], .big);
        const payload_len = std.mem.readInt(u32, plain[5..9], .big);
        if (payload_len > max_payload) return error.PayloadTooLarge;
        if (plain.len != frame_header_len + payload_len) return error.BadFrame;

        return .{
            .typ = typ,
            .stream_id = stream_id,
            .payload = plain[frame_header_len..],
        };
    }
};

pub fn serverHandshake(io: Io, stream: net.Stream, reader: anytype, psk: []const u8, expected_client_id: []const u8) !SecureContext {
    var server_nonce: [nonce_len]u8 = undefined;
    std.crypto.random.bytes(server_nonce[0..]);

    var hello: [hello_magic.len + nonce_len]u8 = undefined;
    @memcpy(hello[0..hello_magic.len], hello_magic[0..]);
    @memcpy(hello[hello_magic.len..], server_nonce[0..]);
    try writeAllRaw(io, stream, hello[0..]);

    var auth_prefix: [auth_magic.len + nonce_len + 1]u8 = undefined;
    try readExact(reader, auth_prefix[0..]);
    if (!std.mem.eql(u8, auth_prefix[0..auth_magic.len], auth_magic[0..])) return error.BadHandshake;

    var client_nonce: [nonce_len]u8 = undefined;
    @memcpy(client_nonce[0..], auth_prefix[auth_magic.len .. auth_magic.len + nonce_len]);
    const id_len: usize = auth_prefix[auth_magic.len + nonce_len];
    if (id_len == 0 or id_len > client_id_max) return error.BadClientId;

    var client_id_buf: [client_id_max]u8 = undefined;
    try readExact(reader, client_id_buf[0..id_len]);
    const client_id = client_id_buf[0..id_len];
    if (!std.mem.eql(u8, client_id, expected_client_id)) return error.UnauthorizedClient;

    var mac: [mac_len]u8 = undefined;
    try readExact(reader, mac[0..]);

    var expected: [mac_len]u8 = undefined;
    authMac(&expected, psk, server_nonce[0..], client_nonce[0..], client_id);
    defer std.crypto.secureZero(u8, &expected);

    if (!std.crypto.timing_safe.eql([mac_len]u8, expected, mac)) {
        return error.BadAuthentication;
    }

    try writeAllRaw(io, stream, ok_magic[0..]);
    return SecureContext.init(psk, server_nonce[0..], client_nonce[0..], client_id, .server);
}

pub fn clientHandshake(io: Io, stream: net.Stream, reader: anytype, psk: []const u8, client_id: []const u8) !SecureContext {
    if (client_id.len == 0 or client_id.len > client_id_max) return error.BadClientId;

    var hello: [hello_magic.len + nonce_len]u8 = undefined;
    try readExact(reader, hello[0..]);
    if (!std.mem.eql(u8, hello[0..hello_magic.len], hello_magic[0..])) return error.BadHandshake;

    var server_nonce: [nonce_len]u8 = undefined;
    @memcpy(server_nonce[0..], hello[hello_magic.len..]);

    var client_nonce: [nonce_len]u8 = undefined;
    std.crypto.random.bytes(client_nonce[0..]);

    var mac: [mac_len]u8 = undefined;
    authMac(&mac, psk, server_nonce[0..], client_nonce[0..], client_id);
    defer std.crypto.secureZero(u8, &mac);

    var prefix: [auth_magic.len + nonce_len + 1]u8 = undefined;
    @memcpy(prefix[0..auth_magic.len], auth_magic[0..]);
    @memcpy(prefix[auth_magic.len .. auth_magic.len + nonce_len], client_nonce[0..]);
    prefix[auth_magic.len + nonce_len] = @intCast(client_id.len);

    try writeAllRaw(io, stream, prefix[0..]);
    try writeAllRaw(io, stream, client_id);
    try writeAllRaw(io, stream, mac[0..]);

    var ok: [ok_magic.len]u8 = undefined;
    try readExact(reader, ok[0..]);
    if (!std.mem.eql(u8, ok[0..], ok_magic[0..])) return error.HandshakeRejected;

    return SecureContext.init(psk, server_nonce[0..], client_nonce[0..], client_id, .client);
}

pub fn readExact(reader: anytype, dst: []u8) !void {
    var offset: usize = 0;
    while (offset < dst.len) {
        const n = try reader.interface.readSliceShort(dst[offset..]);
        if (n == 0) return error.EndOfStream;
        offset += n;
    }
}

pub fn writeAllRaw(io: Io, stream: net.Stream, bytes: []const u8) !void {
    var write_buf: [8192]u8 = undefined;
    var writer = stream.writer(io, write_buf[0..]);
    try writer.interface.writeAll(bytes);
    try writer.interface.flush();
}

fn authMac(out: *[mac_len]u8, psk: []const u8, server_nonce: []const u8, client_nonce: []const u8, client_id: []const u8) void {
    var ctx = HmacSha256.init(psk);
    ctx.update(auth_label);
    ctx.update(server_nonce);
    ctx.update(client_nonce);
    ctx.update(client_id);
    ctx.final(out);
}

fn deriveRoot(out: *[32]u8, psk: []const u8, server_nonce: []const u8, client_nonce: []const u8, client_id: []const u8) void {
    var ctx = HmacSha256.init(psk);
    ctx.update(root_label);
    ctx.update(server_nonce);
    ctx.update(client_nonce);
    ctx.update(client_id);
    ctx.final(out);
}

fn hmacOne(out: *[32]u8, key: []const u8, label: []const u8) void {
    var ctx = HmacSha256.init(key);
    ctx.update(label);
    ctx.final(out);
}
