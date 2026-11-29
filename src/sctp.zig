const std = @import("std");
const packet = @import("packet.zig");
const cookie_mod = @import("cookie.zig");
const target_mod = @import("target.zig");
const blackrock = @import("blackrock.zig");
const throttle_mod = @import("throttle.zig");
const stats_mod = @import("stats.zig");
const cli = @import("cli.zig");
const platform = @import("platform.zig");
const rx_mod = @import("rx.zig");

pub const IPPROTO_SCTP: u8 = 132;

pub const SctpChunkType = struct {
    pub const INIT: u8 = 1;
    pub const INIT_ACK: u8 = 2;
    pub const ABORT: u8 = 6;
    pub const COOKIE_ECHO: u8 = 10;
    pub const COOKIE_ACK: u8 = 11;
};

pub const SctpHeader = extern struct {
    src_port: u16 align(1) = 0,
    dst_port: u16 align(1) = 0,
    verification_tag: u32 align(1) = 0,
    checksum: u32 align(1) = 0,

    comptime {
        if (@sizeOf(SctpHeader) != 12) @compileError("SctpHeader must be 12 bytes");
    }
};

pub const SctpInitChunk = extern struct {
    chunk_type: u8 = 1,
    flags: u8 = 0,
    length: u16 align(1) = 0,
    initiate_tag: u32 align(1) = 0,
    a_rwnd: u32 align(1) = 0,
    num_outbound_streams: u16 align(1) = 0,
    num_inbound_streams: u16 align(1) = 0,
    initial_tsn: u32 align(1) = 0,

    comptime {
        if (@sizeOf(SctpInitChunk) != 20) @compileError("SctpInitChunk must be 20 bytes");
    }
};

pub const SctpCookieEchoChunk = extern struct {
    chunk_type: u8 = 10,
    flags: u8 = 0,
    length: u16 align(1) = 0,
    cookie: [4]u8 = .{ 0, 0, 0, 0 },

    comptime {
        if (@sizeOf(SctpCookieEchoChunk) != 8) @compileError("SctpCookieEchoChunk must be 8 bytes");
    }
};

pub const INIT_PACKET_SIZE = @sizeOf(packet.Ipv4Header) + @sizeOf(SctpHeader) + @sizeOf(SctpInitChunk);
pub const COOKIE_ECHO_PACKET_SIZE = @sizeOf(packet.Ipv4Header) + @sizeOf(SctpHeader) + @sizeOf(SctpCookieEchoChunk);
pub const MAX_PACKET_SIZE = INIT_PACKET_SIZE;

// CRC32c lookup table (Castagnoli polynomial, reflected form 0x82F63B78)
const crc32c_table: [256]u32 = blk: {
    @setEvalBranchQuota(10000);
    var table: [256]u32 = undefined;
    for (0..256) |i| {
        var crc: u32 = @intCast(i);
        for (0..8) |_| {
            if (crc & 1 != 0) {
                crc = (crc >> 1) ^ 0x82F63B78;
            } else {
                crc = crc >> 1;
            }
        }
        table[i] = crc;
    }
    break :blk table;
};

pub fn crc32c(data: []const u8) u32 {
    var crc: u32 = 0xFFFFFFFF;
    for (data) |byte| {
        crc = crc32c_table[(crc ^ byte) & 0xFF] ^ (crc >> 8);
    }
    return crc ^ 0xFFFFFFFF;
}

pub const SctpTemplate = struct {
    buf: [MAX_PACKET_SIZE]u8,
    pkt_len: usize,
    scan_type: cli.ScanType,

    pub fn init(src_ip: u32, src_port: u16, scan_type: cli.ScanType) SctpTemplate {
        var buf = std.mem.zeroes([MAX_PACKET_SIZE]u8);

        const pkt_len: usize = switch (scan_type) {
            .sctp_init => INIT_PACKET_SIZE,
            .sctp_cookie_echo => COOKIE_ECHO_PACKET_SIZE,
            else => unreachable,
        };

        var ip: *packet.Ipv4Header = @ptrCast(@alignCast(&buf[0]));
        ip.ver_ihl = 0x45;
        ip.total_len = packet.toNet(u16, @intCast(pkt_len));
        ip.flags_frag = packet.toNet(u16, 0x4000);
        ip.ttl = 64;
        ip.protocol = IPPROTO_SCTP;
        ip.src_ip = packet.toNet(u32, src_ip);

        const sctp_off = @sizeOf(packet.Ipv4Header);
        var sctp: *SctpHeader = @ptrCast(@alignCast(&buf[sctp_off]));
        sctp.src_port = packet.toNet(u16, src_port);

        const chunk_off = sctp_off + @sizeOf(SctpHeader);

        switch (scan_type) {
            .sctp_init => {
                sctp.verification_tag = 0;
                var chunk: *SctpInitChunk = @ptrCast(@alignCast(&buf[chunk_off]));
                chunk.chunk_type = SctpChunkType.INIT;
                chunk.flags = 0;
                chunk.length = packet.toNet(u16, @intCast(@sizeOf(SctpInitChunk)));
                chunk.a_rwnd = packet.toNet(u32, 65535);
                chunk.num_outbound_streams = packet.toNet(u16, 1);
                chunk.num_inbound_streams = packet.toNet(u16, 1);
            },
            .sctp_cookie_echo => {
                var chunk: *SctpCookieEchoChunk = @ptrCast(@alignCast(&buf[chunk_off]));
                chunk.chunk_type = SctpChunkType.COOKIE_ECHO;
                chunk.flags = 0;
                chunk.length = packet.toNet(u16, @intCast(@sizeOf(SctpCookieEchoChunk)));
                std.posix.getrandom(&chunk.cookie) catch {
                    chunk.cookie = .{ 0xDE, 0xAD, 0xBE, 0xEF };
                };
            },
            else => unreachable,
        }

        return .{ .buf = buf, .pkt_len = pkt_len, .scan_type = scan_type };
    }

    pub fn patch(self: *SctpTemplate, dst_ip: u32, dst_port: u16, tag: u32) void {
        var ip: *packet.Ipv4Header = @ptrCast(@alignCast(&self.buf[0]));
        ip.dst_ip = packet.toNet(u32, dst_ip);
        ip.checksum = 0;
        ip.checksum = packet.ipChecksum(std.mem.asBytes(ip));

        const sctp_off = @sizeOf(packet.Ipv4Header);
        var sctp: *SctpHeader = @ptrCast(@alignCast(&self.buf[sctp_off]));
        sctp.dst_port = packet.toNet(u16, dst_port);

        switch (self.scan_type) {
            .sctp_init => {
                sctp.verification_tag = 0;
                const chunk_off = sctp_off + @sizeOf(SctpHeader);
                var chunk: *SctpInitChunk = @ptrCast(@alignCast(&self.buf[chunk_off]));
                chunk.initiate_tag = packet.toNet(u32, tag);
                chunk.initial_tsn = packet.toNet(u32, tag);
            },
            .sctp_cookie_echo => {
                sctp.verification_tag = packet.toNet(u32, tag);
            },
            else => unreachable,
        }

        // CRC32c covers the entire SCTP portion (common header + chunks).
        // Stored as the raw CRC32c result (little-endian on x86), not big-endian.
        sctp.checksum = 0;
        sctp.checksum = crc32c(self.buf[sctp_off..self.pkt_len]);
    }
};

pub const SctpTxEngine = struct {
    sock_fd: std.posix.fd_t,
    tmpl: SctpTemplate,
    cookie: *const cookie_mod.SynCookie,
    target_space: *const target_mod.TargetSpace,
    shuffler: blackrock.BlackRock,
    throttle: throttle_mod.Throttle,
    stats: *stats_mod.ScanStats,
    src_ip: u32,
    src_port: u16,
    shard_id: ?u16,
    shard_total: ?u16,
    start_index: u64,
    scan_type: cli.ScanType,

    pub fn init(
        cookie: *const cookie_mod.SynCookie,
        target_space: *const target_mod.TargetSpace,
        stats: *stats_mod.ScanStats,
        src_ip: u32,
        src_port: u16,
        rate: u64,
        seed: u64,
        shard_id: ?u16,
        shard_total: ?u16,
        start_index: u64,
        scan_type: cli.ScanType,
    ) !SctpTxEngine {
        const fd = try openRawSocket();
        return .{
            .sock_fd = fd,
            .tmpl = SctpTemplate.init(src_ip, src_port, scan_type),
            .cookie = cookie,
            .target_space = target_space,
            .shuffler = blackrock.BlackRock.init(target_space.total_targets, seed),
            .throttle = throttle_mod.Throttle.init(rate),
            .stats = stats,
            .src_ip = src_ip,
            .src_port = src_port,
            .shard_id = shard_id,
            .shard_total = shard_total,
            .start_index = start_index,
            .scan_type = scan_type,
        };
    }

    pub fn deinit(self: *SctpTxEngine) void {
        std.posix.close(self.sock_fd);
    }

    pub fn run(self: *SctpTxEngine) void {
        var index: u64 = self.start_index;

        while (index < self.target_space.total_targets) {
            if (self.stats.isDone()) break;

            const batch = self.throttle.nextBatch();
            var sent_this_batch: u64 = 0;

            for (0..batch.count) |_| {
                if (index >= self.target_space.total_targets) break;

                if (self.shard_total) |total| {
                    if ((index % @as(u64, total)) != @as(u64, (self.shard_id orelse 1) - 1)) {
                        index += 1;
                        continue;
                    }
                }

                const shuffled = self.shuffler.shuffle(index);
                const t = self.target_space.targetAt(shuffled);

                const base_tag = self.cookie.generate(
                    self.src_ip,
                    self.src_port,
                    t.ip,
                    t.port,
                );
                const tag: u32 = switch (self.scan_type) {
                    .sctp_init => base_tag,
                    .sctp_cookie_echo => base_tag | 1,
                    else => unreachable,
                };

                self.tmpl.patch(t.ip, t.port, tag);
                self.sendPacket() catch {};

                sent_this_batch += 1;
                index += 1;
            }

            if (sent_this_batch > 0) {
                self.stats.addSent(sent_this_batch);
            }

            if (batch.sleep_ns > 0) {
                std.time.sleep(batch.sleep_ns);
            }
        }
    }

    fn sendPacket(self: *SctpTxEngine) !void {
        const dest = std.posix.sockaddr.in{
            .family = std.posix.AF.INET,
            .port = 0,
            .addr = @bitCast(self.tmpl.buf[16..20].*),
        };

        _ = std.posix.sendto(
            self.sock_fd,
            self.tmpl.buf[0..self.tmpl.pkt_len],
            0,
            @ptrCast(&dest),
            @sizeOf(std.posix.sockaddr.in),
        ) catch |err| {
            if (err == error.NetworkUnreachable or err == error.PermissionDenied) return err;
        };
    }
};

pub const SctpRxEngine = struct {
    sock_fd: std.posix.fd_t,
    cookie: *const cookie_mod.SynCookie,
    stats: *stats_mod.ScanStats,
    results: rx_mod.ResultStore,
    src_port: u16,
    scan_type: cli.ScanType,
    drain_ns: u64,

    pub fn init(
        allocator: std.mem.Allocator,
        cookie: *const cookie_mod.SynCookie,
        stats: *stats_mod.ScanStats,
        src_port: u16,
        scan_type: cli.ScanType,
        drain_secs: u64,
    ) !SctpRxEngine {
        const fd = try openSctpCaptureSocket();
        return .{
            .sock_fd = fd,
            .cookie = cookie,
            .stats = stats,
            .results = rx_mod.ResultStore.init(allocator),
            .src_port = src_port,
            .scan_type = scan_type,
            .drain_ns = drain_secs * std.time.ns_per_s,
        };
    }

    pub fn deinit(self: *SctpRxEngine) void {
        std.posix.close(self.sock_fd);
        self.results.deinit();
    }

    pub fn run(self: *SctpRxEngine) void {
        var recv_buf: [1540]u8 = undefined;

        while (!self.stats.isDone()) {
            const n = std.posix.recvfrom(
                self.sock_fd,
                &recv_buf,
                platform.MSG_DONTWAIT,
                null,
                null,
            ) catch |err| {
                if (err == error.WouldBlock) {
                    std.time.sleep(10_000);
                    continue;
                }
                continue;
            };

            const min_sctp = @sizeOf(packet.Ipv4Header) + @sizeOf(SctpHeader) + 4;
            if (n < min_sctp) continue;

            self.processPacket(recv_buf[0..n]);
        }

        self.drainRemaining(&recv_buf);
    }

    pub fn processPacket(self: *SctpRxEngine, data: []const u8) void {
        const ip: *const packet.Ipv4Header = @ptrCast(@alignCast(data.ptr));

        if (ip.protocol != IPPROTO_SCTP) return;

        const ihl: usize = @as(usize, ip.ver_ihl & 0x0F) * 4;
        if (ihl < 20 or data.len < ihl + @sizeOf(SctpHeader) + 4) return;

        const sctp: *const SctpHeader = @ptrCast(@alignCast(data.ptr + ihl));

        if (packet.fromNet(u16, sctp.dst_port) != self.src_port) return;

        const src_ip = packet.fromNet(u32, ip.src_ip);
        const src_port = packet.fromNet(u16, sctp.src_port);
        const vtag = packet.fromNet(u32, sctp.verification_tag);

        const chunk_offset = ihl + @sizeOf(SctpHeader);
        if (data.len <= chunk_offset) return;
        const chunk_type = data[chunk_offset];

        const base_tag = self.cookie.generate(
            packet.fromNet(u32, ip.dst_ip),
            self.src_port,
            src_ip,
            src_port,
        );
        const expected_tag: u32 = switch (self.scan_type) {
            .sctp_init => base_tag,
            .sctp_cookie_echo => base_tag | 1,
            else => return,
        };

        if (vtag != expected_tag) return;

        switch (self.scan_type) {
            .sctp_init => {
                if (chunk_type == SctpChunkType.INIT_ACK) {
                    self.stats.addRecv(1);
                    const key = resultKey(src_ip, src_port);
                    if (!self.results.seen(key)) {
                        self.results.mark(key, src_ip, src_port);
                        self.stats.addOpen();
                    }
                } else if (chunk_type == SctpChunkType.ABORT) {
                    self.stats.addRecv(1);
                    self.stats.addClosed();
                }
            },
            .sctp_cookie_echo => {
                if (chunk_type == SctpChunkType.ABORT) {
                    self.stats.addRecv(1);
                    self.stats.addClosed();
                }
            },
            else => {},
        }
    }

    fn drainRemaining(self: *SctpRxEngine, buf: *[1540]u8) void {
        const deadline = std.time.nanoTimestamp() + @as(i128, self.drain_ns);
        while (std.time.nanoTimestamp() < deadline) {
            const n = std.posix.recvfrom(
                self.sock_fd,
                buf,
                platform.MSG_DONTWAIT,
                null,
                null,
            ) catch break;

            const min_sctp = @sizeOf(packet.Ipv4Header) + @sizeOf(SctpHeader) + 4;
            if (n < min_sctp) continue;
            self.processPacket(buf[0..n]);
        }
    }
};

fn resultKey(ip: u32, port: u16) u64 {
    return @as(u64, ip) << 16 | @as(u64, port);
}

fn openRawSocket() !std.posix.fd_t {
    const fd = try std.posix.socket(
        std.posix.AF.INET,
        std.posix.SOCK.RAW,
        platform.IPPROTO_RAW,
    );
    errdefer std.posix.close(fd);

    const hdr_incl: c_int = 1;
    try std.posix.setsockopt(
        fd,
        std.posix.IPPROTO.IP,
        platform.IP_HDRINCL,
        std.mem.asBytes(&hdr_incl),
    );

    return fd;
}

fn openSctpCaptureSocket() !std.posix.fd_t {
    return try std.posix.socket(
        std.posix.AF.INET,
        std.posix.SOCK.RAW,
        132,
    );
}

pub fn protocolName(scan_type: cli.ScanType) []const u8 {
    return switch (scan_type) {
        .sctp_init, .sctp_cookie_echo => "sctp",
        .udp => "udp",
        else => "tcp",
    };
}

test "SctpHeader size" {
    try std.testing.expectEqual(@as(usize, 12), @sizeOf(SctpHeader));
}

test "SctpInitChunk size" {
    try std.testing.expectEqual(@as(usize, 20), @sizeOf(SctpInitChunk));
}

test "SctpCookieEchoChunk size" {
    try std.testing.expectEqual(@as(usize, 8), @sizeOf(SctpCookieEchoChunk));
}

test "packet sizes" {
    try std.testing.expectEqual(@as(usize, 52), INIT_PACKET_SIZE);
    try std.testing.expectEqual(@as(usize, 40), COOKIE_ECHO_PACKET_SIZE);
}

test "crc32c known vector" {
    const result = crc32c("123456789");
    try std.testing.expectEqual(@as(u32, 0xE3069283), result);
}

test "crc32c empty input" {
    const result = crc32c("");
    try std.testing.expectEqual(@as(u32, 0x00000000), result);
}

test "crc32c single byte" {
    const data = [_]u8{0x01};
    const result = crc32c(&data);
    try std.testing.expect(result != 0);
    const result2 = crc32c(&data);
    try std.testing.expectEqual(result, result2);
}

test "crc32c different inputs differ" {
    const a = crc32c("hello");
    const b = crc32c("world");
    try std.testing.expect(a != b);
}

test "SctpTemplate INIT builds valid packet" {
    var tmpl = SctpTemplate.init(0xC0A80001, 12345, .sctp_init);
    tmpl.patch(0xC0A80002, 9999, 0xAABBCCDD);

    try std.testing.expectEqual(@as(usize, 52), tmpl.pkt_len);

    const ip: *const packet.Ipv4Header = @ptrCast(@alignCast(&tmpl.buf[0]));
    try std.testing.expectEqual(@as(u8, 0x45), ip.ver_ihl);
    try std.testing.expectEqual(@as(u8, 64), ip.ttl);
    try std.testing.expectEqual(IPPROTO_SCTP, ip.protocol);
    try std.testing.expectEqual(packet.toNet(u32, 0xC0A80002), ip.dst_ip);
    try std.testing.expectEqual(packet.toNet(u16, 52), ip.total_len);

    const sctp_off = @sizeOf(packet.Ipv4Header);
    const sctp: *const SctpHeader = @ptrCast(@alignCast(&tmpl.buf[sctp_off]));
    try std.testing.expectEqual(packet.toNet(u16, 12345), sctp.src_port);
    try std.testing.expectEqual(packet.toNet(u16, 9999), sctp.dst_port);
    try std.testing.expectEqual(@as(u32, 0), sctp.verification_tag);

    const chunk_off = sctp_off + @sizeOf(SctpHeader);
    const chunk: *const SctpInitChunk = @ptrCast(@alignCast(&tmpl.buf[chunk_off]));
    try std.testing.expectEqual(SctpChunkType.INIT, chunk.chunk_type);
    try std.testing.expectEqual(packet.toNet(u32, 0xAABBCCDD), chunk.initiate_tag);
    try std.testing.expectEqual(packet.toNet(u32, 0xAABBCCDD), chunk.initial_tsn);
    try std.testing.expectEqual(packet.toNet(u32, 65535), chunk.a_rwnd);
    try std.testing.expectEqual(packet.toNet(u16, 1), chunk.num_outbound_streams);
    try std.testing.expectEqual(packet.toNet(u16, 1), chunk.num_inbound_streams);

    try std.testing.expect(sctp.checksum != 0);

    // Verify CRC32c correctness by recomputing
    var verify_buf: [52]u8 = undefined;
    @memcpy(&verify_buf, tmpl.buf[0..52]);
    verify_buf[sctp_off + 8] = 0;
    verify_buf[sctp_off + 9] = 0;
    verify_buf[sctp_off + 10] = 0;
    verify_buf[sctp_off + 11] = 0;
    const expected_crc = crc32c(verify_buf[sctp_off..52]);
    try std.testing.expectEqual(expected_crc, sctp.checksum);
}

test "SctpTemplate COOKIE-ECHO builds valid packet" {
    var tmpl = SctpTemplate.init(0xC0A80001, 12345, .sctp_cookie_echo);
    tmpl.patch(0xC0A80002, 8080, 0x12345678);

    try std.testing.expectEqual(@as(usize, 40), tmpl.pkt_len);

    const ip: *const packet.Ipv4Header = @ptrCast(@alignCast(&tmpl.buf[0]));
    try std.testing.expectEqual(IPPROTO_SCTP, ip.protocol);
    try std.testing.expectEqual(packet.toNet(u16, 40), ip.total_len);

    const sctp_off = @sizeOf(packet.Ipv4Header);
    const sctp: *const SctpHeader = @ptrCast(@alignCast(&tmpl.buf[sctp_off]));
    try std.testing.expectEqual(packet.toNet(u16, 8080), sctp.dst_port);
    try std.testing.expectEqual(packet.toNet(u32, 0x12345678), sctp.verification_tag);

    const chunk_off = sctp_off + @sizeOf(SctpHeader);
    try std.testing.expectEqual(SctpChunkType.COOKIE_ECHO, tmpl.buf[chunk_off]);

    try std.testing.expect(sctp.checksum != 0);
}

test "INIT verification_tag must be zero" {
    var tmpl = SctpTemplate.init(0xC0A80001, 12345, .sctp_init);
    tmpl.patch(0xC0A80002, 80, 0xFFFFFFFF);

    const sctp_off = @sizeOf(packet.Ipv4Header);
    const sctp: *const SctpHeader = @ptrCast(@alignCast(&tmpl.buf[sctp_off]));
    try std.testing.expectEqual(@as(u32, 0), sctp.verification_tag);
}

test "SctpTemplate patch updates checksums" {
    var tmpl = SctpTemplate.init(0xC0A80001, 12345, .sctp_init);

    tmpl.patch(0xC0A80002, 80, 0x11111111);
    const sctp_off = @sizeOf(packet.Ipv4Header);
    const sctp1: *const SctpHeader = @ptrCast(@alignCast(&tmpl.buf[sctp_off]));
    const crc1 = sctp1.checksum;
    const ip1: *const packet.Ipv4Header = @ptrCast(@alignCast(&tmpl.buf[0]));
    const ipcrc1 = ip1.checksum;

    tmpl.patch(0xC0A80003, 443, 0x22222222);
    const sctp2: *const SctpHeader = @ptrCast(@alignCast(&tmpl.buf[sctp_off]));
    const crc2 = sctp2.checksum;
    const ip2: *const packet.Ipv4Header = @ptrCast(@alignCast(&tmpl.buf[0]));
    const ipcrc2 = ip2.checksum;

    try std.testing.expect(crc1 != crc2);
    try std.testing.expect(ipcrc1 != ipcrc2);
}

test "chunk type parsing from raw bytes" {
    const init_ack_type = SctpChunkType.INIT_ACK;
    const abort_type = SctpChunkType.ABORT;
    try std.testing.expectEqual(@as(u8, 2), init_ack_type);
    try std.testing.expectEqual(@as(u8, 6), abort_type);
}

test "protocolName" {
    try std.testing.expectEqualStrings("sctp", protocolName(.sctp_init));
    try std.testing.expectEqualStrings("sctp", protocolName(.sctp_cookie_echo));
    try std.testing.expectEqualStrings("tcp", protocolName(.syn));
    try std.testing.expectEqualStrings("udp", protocolName(.udp));
}
