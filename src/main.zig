const std = @import("std");
const proto = @import("proto.zig");

const Io = std.Io;
const net = std.Io.net;
const Allocator = std.mem.Allocator;

const Side = enum { server, agent };

const Endpoint = struct {
    host: []const u8,
    port: u16,

    fn parse(text: []const u8) !Endpoint {
        const idx = std.mem.lastIndexOfScalar(u8, text, ':') orelse return error.BadEndpoint;
        if (idx == 0 or idx + 1 >= text.len) return error.BadEndpoint;
        const host = text[0..idx];
        const port = try std.fmt.parseInt(u16, text[idx + 1 ..], 10);
        return .{ .host = host, .port = port };
    }

    fn toAddress(self: Endpoint) !net.IpAddress {
        // This v1 intentionally accepts IPv4 literals only. Keep destinations explicit.
        return net.IpAddress.parseIp4(self.host, self.port);
    }
};

const Config = struct {
    side: Side,
    control_or_server: Endpoint,
    public_bind: ?Endpoint = null,
    target: ?Endpoint = null,
    client_id: []const u8,
    psk_env: []const u8,
};

pub fn main(init: std.process.Init) !void {
    const allocator = init.gpa;
    const io = init.io;

    const cfg = try parseArgs(init);
    var psk = try loadPskFromEnv(allocator, cfg.psk_env);
    defer std.crypto.secureZero(u8, &psk);

    switch (cfg.side) {
        .server => try runServer(allocator, io, cfg.control_or_server, cfg.public_bind.?, cfg.client_id, psk),
        .agent => try runAgent(allocator, io, cfg.control_or_server, cfg.target.?, cfg.client_id, psk),
    }
}

fn parseArgs(init: std.process.Init) !Config {
    var args = init.minimal.args.iterate();
    _ = args.skip();

    const mode = args.next() orelse return usage();
    if (std.mem.eql(u8, mode, "server")) {
        const control = args.next() orelse return usage();
        const public_bind = args.next() orelse return usage();
        const client_id = args.next() orelse return usage();
        const psk_env = args.next() orelse return usage();
        return .{
            .side = .server,
            .control_or_server = try Endpoint.parse(control),
            .public_bind = try Endpoint.parse(public_bind),
            .client_id = client_id,
            .psk_env = psk_env,
        };
    }

    if (std.mem.eql(u8, mode, "agent")) {
        const server_addr = args.next() orelse return usage();
        const target = args.next() orelse return usage();
        const client_id = args.next() orelse return usage();
        const psk_env = args.next() orelse return usage();
        return .{
            .side = .agent,
            .control_or_server = try Endpoint.parse(server_addr),
            .target = try Endpoint.parse(target),
            .client_id = client_id,
            .psk_env = psk_env,
        };
    }

    return usage();
}

fn usage() error{Usage}!void {
    std.debug.print(
        \\ztun: authenticated reverse TCP tunnel for authorized administration
        \\
        \\usage:
        \\  ztun server <control_bind_ip:port> <public_bind_ip:port> <client_id> <psk_env>
        \\  ztun agent  <server_ip:port>       <target_ip:port>      <client_id> <psk_env>
        \\
        \\example:
        \\  export ZTUN_PSK=$(openssl rand -hex 32)
        \\  ztun server 0.0.0.0:7000 127.0.0.1:9000 demo ZTUN_PSK
        \\  ztun agent  203.0.113.10:7000 127.0.0.1:5432 demo ZTUN_PSK
        \\
        \\notes:
        \\  - PSK must be exactly 64 hex chars = 32 random bytes.
        \\  - This v1 accepts IPv4 literals only.
        \\  - Bind public ports to 127.0.0.1 unless you intentionally need broader exposure.
        \\
        , .{});
    return error.Usage;
}

fn runServer(allocator: Allocator, io: Io, control_bind: Endpoint, public_bind: Endpoint, expected_client_id: []const u8, psk: [32]u8) !void {
    const control_addr = try control_bind.toAddress();
    var control_server = try control_addr.listen(io, .{ .reuse_address = true });
    defer control_server.deinit(io);

    std.log.info("control listening on {s}:{d}; public bind will be {s}:{d}", .{ control_bind.host, control_bind.port, public_bind.host, public_bind.port });
    const agent_stream = try control_server.accept(io);
    std.log.info("agent connected; starting handshake", .{});

    var control_read_buf: [8192]u8 = undefined;
    var control_reader = agent_stream.reader(io, control_read_buf[0..]);
    const secure = try proto.serverHandshake(io, agent_stream, &control_reader, psk[0..], expected_client_id);
    std.log.info("agent authenticated as '{s}'", .{expected_client_id});

    var mux = proto.Mux.init(io, agent_stream, secure);
    const ctx = try allocator.create(SideContext);
    ctx.* = SideContext.init(allocator, io, .server, &mux, null);

    const accept_thread = try std.Thread.spawn(.{}, publicAcceptLoop, .{ ctx, public_bind });
    accept_thread.detach();

    try controlLoop(ctx, &control_reader);
}

fn runAgent(allocator: Allocator, io: Io, server_endpoint: Endpoint, target: Endpoint, client_id: []const u8, psk: [32]u8) !void {
    const server_addr = try server_endpoint.toAddress();
    const control_stream = try server_addr.connect(io, .{ .mode = .stream });
    std.log.info("connected to server {s}:{d}; target allowlist is {s}:{d}", .{ server_endpoint.host, server_endpoint.port, target.host, target.port });

    var control_read_buf: [8192]u8 = undefined;
    var control_reader = control_stream.reader(io, control_read_buf[0..]);
    const secure = try proto.clientHandshake(io, control_stream, &control_reader, psk[0..], client_id);
    std.log.info("authenticated to server as '{s}'", .{client_id});

    var mux = proto.Mux.init(io, control_stream, secure);
    const ctx = try allocator.create(SideContext);
    ctx.* = SideContext.init(allocator, io, .agent, &mux, target);

    try controlLoop(ctx, &control_reader);
}

const SideContext = struct {
    allocator: Allocator,
    io: Io,
    side: Side,
    mux: *proto.Mux,
    target: ?Endpoint,
    streams: std.AutoHashMap(u32, *PeerStream),
    streams_mu: std.Thread.Mutex = .{},
    next_id: std.atomic.Value(u32) = std.atomic.Value(u32).init(1),
    running: std.atomic.Value(bool) = std.atomic.Value(bool).init(true),
    max_streams: usize = 256,

    fn init(allocator: Allocator, io: Io, side: Side, mux: *proto.Mux, target: ?Endpoint) SideContext {
        return .{
            .allocator = allocator,
            .io = io,
            .side = side,
            .mux = mux,
            .target = target,
            .streams = std.AutoHashMap(u32, *PeerStream).init(allocator),
        };
    }

    fn insertStream(self: *SideContext, ps: *PeerStream) !void {
        self.streams_mu.lock();
        defer self.streams_mu.unlock();

        if (self.streams.count() >= self.max_streams) return error.TooManyStreams;
        if (self.streams.get(ps.id) != null) return error.DuplicateStream;
        try self.streams.put(ps.id, ps);
        ps.retain(); // map reference
    }

    fn lookupStream(self: *SideContext, id: u32) ?*PeerStream {
        self.streams_mu.lock();
        defer self.streams_mu.unlock();

        if (self.streams.get(id)) |ps| {
            ps.retain();
            return ps;
        }
        return null;
    }

    fn removeStream(self: *SideContext, id: u32) void {
        var victim: ?*PeerStream = null;
        self.streams_mu.lock();
        if (self.streams.get(id)) |ps| {
            victim = ps;
            _ = self.streams.remove(id);
        }
        self.streams_mu.unlock();

        if (victim) |ps| {
            ps.close();
            ps.release(); // map reference
        }
    }

    fn closeAll(self: *SideContext) void {
        self.streams_mu.lock();
        var it = self.streams.iterator();
        while (it.next()) |entry| {
            const ps = entry.value_ptr.*;
            ps.close();
            ps.release(); // map reference
        }
        self.streams.clearRetainingCapacity();
        self.streams_mu.unlock();
    }
};

const PeerStream = struct {
    allocator: Allocator,
    owner: *SideContext,
    io: Io,
    stream: net.Stream,
    id: u32,
    refs: std.atomic.Value(usize) = std.atomic.Value(usize).init(1),
    state_mu: std.Thread.Mutex = .{},
    closed: bool = false,

    fn create(owner: *SideContext, id: u32, stream: net.Stream) !*PeerStream {
        const ps = try owner.allocator.create(PeerStream);
        ps.* = .{
            .allocator = owner.allocator,
            .owner = owner,
            .io = owner.io,
            .stream = stream,
            .id = id,
            .refs = std.atomic.Value(usize).init(1),
            .state_mu = .{},
            .closed = false,
        };
        return ps;
    }

    fn retain(self: *PeerStream) void {
        _ = self.refs.fetchAdd(1, .monotonic);
    }

    fn release(self: *PeerStream) void {
        if (self.refs.fetchSub(1, .acq_rel) == 1) {
            self.allocator.destroy(self);
        }
    }

    fn close(self: *PeerStream) void {
        self.state_mu.lock();
        defer self.state_mu.unlock();

        if (self.closed) return;
        self.closed = true;
        self.stream.close(self.io);
    }

    fn writePayload(self: *PeerStream, payload: []const u8) !void {
        self.state_mu.lock();
        defer self.state_mu.unlock();

        if (self.closed) return error.StreamClosed;
        try proto.writeAllRaw(self.io, self.stream, payload);
    }
};

fn publicAcceptLoop(ctx: *SideContext, public_bind: Endpoint) void {
    const addr = public_bind.toAddress() catch |err| {
        std.log.err("bad public bind {s}:{d}: {}", .{ public_bind.host, public_bind.port, err });
        ctx.running.store(false, .release);
        return;
    };

    var public_server = addr.listen(ctx.io, .{ .reuse_address = true }) catch |err| {
        std.log.err("failed to listen on public bind {s}:{d}: {}", .{ public_bind.host, public_bind.port, err });
        ctx.running.store(false, .release);
        return;
    };
    defer public_server.deinit(ctx.io);

    std.log.info("public listener ready on {s}:{d}", .{ public_bind.host, public_bind.port });

    while (ctx.running.load(.acquire)) {
        const downstream = public_server.accept(ctx.io) catch |err| {
            if (ctx.running.load(.acquire)) std.log.err("public accept failed: {}", .{err});
            continue;
        };

        const id = ctx.next_id.fetchAdd(1, .monotonic);
        const ps = PeerStream.create(ctx, id, downstream) catch |err| {
            std.log.err("stream allocation failed: {}", .{err});
            downstream.close(ctx.io);
            continue;
        };

        ctx.insertStream(ps) catch |err| {
            std.log.err("refusing stream {d}: {}", .{ id, err });
            ps.close();
            ps.release(); // original reference
            continue;
        };

        ctx.mux.sendFrame(proto.FrameType.open, id, &.{}) catch |err| {
            std.log.err("failed to send OPEN for stream {d}: {}", .{ id, err });
            ctx.removeStream(id);
            ps.release();
            continue;
        };

        const th = std.Thread.spawn(.{}, localToMuxPump, .{ps}) catch |err| {
            std.log.err("failed to spawn pump for stream {d}: {}", .{ id, err });
            _ = ctx.mux.sendFrame(proto.FrameType.close, id, &.{}) catch {};
            ctx.removeStream(id);
            ps.release();
            continue;
        };
        th.detach();
    }
}

fn handleAgentOpen(ctx: *SideContext, stream_id: u32) void {
    const target = ctx.target orelse {
        _ = ctx.mux.sendFrame(proto.FrameType.close, stream_id, &.{}) catch {};
        return;
    };

    const target_addr = target.toAddress() catch |err| {
        std.log.err("target address invalid for stream {d}: {}", .{ stream_id, err });
        _ = ctx.mux.sendFrame(proto.FrameType.close, stream_id, &.{}) catch {};
        return;
    };

    const upstream = target_addr.connect(ctx.io, .{ .mode = .stream }) catch |err| {
        std.log.err("target connect failed for stream {d}: {}", .{ stream_id, err });
        _ = ctx.mux.sendFrame(proto.FrameType.close, stream_id, &.{}) catch {};
        return;
    };

    const ps = PeerStream.create(ctx, stream_id, upstream) catch |err| {
        std.log.err("stream allocation failed: {}", .{err});
        upstream.close(ctx.io);
        _ = ctx.mux.sendFrame(proto.FrameType.close, stream_id, &.{}) catch {};
        return;
    };

    ctx.insertStream(ps) catch |err| {
        std.log.err("could not register target stream {d}: {}", .{ stream_id, err });
        ps.close();
        ps.release();
        _ = ctx.mux.sendFrame(proto.FrameType.close, stream_id, &.{}) catch {};
        return;
    };

    const th = std.Thread.spawn(.{}, localToMuxPump, .{ps}) catch |err| {
        std.log.err("failed to spawn target pump for stream {d}: {}", .{ stream_id, err });
        ctx.removeStream(stream_id);
        ps.release();
        _ = ctx.mux.sendFrame(proto.FrameType.close, stream_id, &.{}) catch {};
        return;
    };
    th.detach();
}

fn localToMuxPump(ps: *PeerStream) void {
    defer ps.release(); // pump/original reference
    defer ps.close();
    defer ps.owner.removeStream(ps.id);
    defer {
        _ = ps.owner.mux.sendFrame(proto.FrameType.close, ps.id, &.{}) catch {};
    }

    var stream_read_buf: [8192]u8 = undefined;
    var reader = ps.stream.reader(ps.io, stream_read_buf[0..]);
    var payload_buf: [proto.max_payload]u8 = undefined;

    while (ps.owner.running.load(.acquire)) {
        const n = reader.interface.readSliceShort(payload_buf[0..]) catch |err| {
            std.log.debug("read failed on stream {d}: {}", .{ ps.id, err });
            return;
        };
        if (n == 0) return;

        ps.owner.mux.sendFrame(proto.FrameType.data, ps.id, payload_buf[0..n]) catch |err| {
            std.log.debug("mux send failed on stream {d}: {}", .{ ps.id, err });
            return;
        };
    }
}

fn controlLoop(ctx: *SideContext, control_reader: anytype) !void {
    var plain_buf: [proto.max_plain]u8 = undefined;
    var sealed_buf: [proto.max_sealed]u8 = undefined;

    while (ctx.running.load(.acquire)) {
        const frame = ctx.mux.recvFrame(control_reader, &plain_buf, &sealed_buf) catch |err| {
            std.log.err("control channel closed or invalid: {}", .{err});
            break;
        };

        switch (frame.typ) {
            proto.FrameType.open => {
                if (ctx.side == .agent) {
                    handleAgentOpen(ctx, frame.stream_id);
                } else {
                    std.log.err("unexpected OPEN from agent for stream {d}", .{frame.stream_id});
                    _ = ctx.mux.sendFrame(proto.FrameType.close, frame.stream_id, &.{}) catch {};
                }
            },
            proto.FrameType.data => {
                if (ctx.lookupStream(frame.stream_id)) |ps| {
                    defer ps.release();
                    ps.writePayload(frame.payload) catch |err| {
                        std.log.debug("local write failed on stream {d}: {}", .{ frame.stream_id, err });
                        ctx.removeStream(frame.stream_id);
                        _ = ctx.mux.sendFrame(proto.FrameType.close, frame.stream_id, &.{}) catch {};
                    };
                } else {
                    _ = ctx.mux.sendFrame(proto.FrameType.close, frame.stream_id, &.{}) catch {};
                }
            },
            proto.FrameType.close => {
                ctx.removeStream(frame.stream_id);
            },
            proto.FrameType.ping => {
                _ = ctx.mux.sendFrame(proto.FrameType.pong, 0, &.{}) catch {};
            },
            proto.FrameType.pong => {},
            else => {
                std.log.err("unknown frame type {d}; closing control channel", .{frame.typ});
                break;
            },
        }
    }

    ctx.running.store(false, .release);
    ctx.closeAll();
    ctx.mux.close();
}

fn loadPskFromEnv(allocator: Allocator, env_name: []const u8) ![32]u8 {
    const hex = try std.process.getEnvVarOwned(allocator, env_name);
    defer {
        std.crypto.secureZero(u8, hex);
        allocator.free(hex);
    }

    if (hex.len != 64) return error.PskMustBeExactly64HexChars;

    var out: [32]u8 = undefined;
    for (0..32) |i| {
        const hi = try hexNibble(hex[i * 2]);
        const lo = try hexNibble(hex[i * 2 + 1]);
        out[i] = (hi << 4) | lo;
    }
    return out;
}

fn hexNibble(c: u8) !u8 {
    return switch (c) {
        '0'...'9' => c - '0',
        'a'...'f' => c - 'a' + 10,
        'A'...'F' => c - 'A' + 10,
        else => error.InvalidHex,
    };
}
