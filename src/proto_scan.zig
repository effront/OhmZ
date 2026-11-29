const std = @import("std");
const packet = @import("packet.zig");
const target_mod = @import("target.zig");
const blackrock = @import("blackrock.zig");
const throttle_mod = @import("throttle.zig");
const stats_mod = @import("stats.zig");
const cli = @import("cli.zig");
const platform = @import("platform.zig");
const rx_mod = @import("rx.zig");

pub const ProtoResult = struct {
    ip: u32,
    proto: u8,
    status: ProtoStatus,
};

pub const ProtoStatus = enum {
    open,
    closed,
    filtered,
    open_filtered,
};

pub const ProtoResultStore = struct {
    dedup: std.AutoHashMap(u64, ProtoStatus),
    open_list: std.ArrayList(rx_mod.OpenPort),

    pub fn init(allocator: std.mem.Allocator) ProtoResultStore {
        return .{
            .dedup = std.AutoHashMap(u64, ProtoStatus).init(allocator),
            .open_list = std.ArrayList(rx_mod.OpenPort).init(allocator),
        };
    }

    pub fn deinit(self: *ProtoResultStore) void {
        self.dedup.deinit();
        self.open_list.deinit();
    }

    pub fn seen(self: *ProtoResultStore, key: u64) bool {
        return self.dedup.contains(key);
    }

    pub fn markStatus(self: *ProtoResultStore, key: u64, ip: u32, proto: u8, status: ProtoStatus) void {
        self.dedup.put(key, status) catch {};
        if (status == .open) {
            self.open_list.append(.{ .ip = ip, .port = @as(u16, proto) }) catch {};
        }
    }
};

fn protoResultKey(ip: u32, proto: u8) u64 {
    return @as(u64, ip) << 16 | @as(u64, proto);
}

pub const ProtoTxEngine = struct {
    sock_fd: std.posix.fd_t,
    tmpl: packet.ProtoProbeTemplate,
    target_space: *const target_mod.TargetSpace,
    shuffler: blackrock.BlackRock,
    throttle: throttle_mod.Throttle,
    stats: *stats_mod.ScanStats,
    src_ip: u32,
    src_port: u16,
    shard_id: ?u16,
    shard_total: ?u16,
    start_index: u64,

    pub fn init(
        target_space: *const target_mod.TargetSpace,
        stats: *stats_mod.ScanStats,
        src_ip: u32,
        src_port: u16,
        rate: u64,
        seed: u64,
        shard_id: ?u16,
        shard_total: ?u16,
        start_index: u64,
    ) !ProtoTxEngine {
        const fd = try openRawSocket();
        return .{
            .sock_fd = fd,
            .tmpl = packet.ProtoProbeTemplate.init(src_ip),
            .target_space = target_space,
            .shuffler = blackrock.BlackRock.init(target_space.total_targets, seed),
            .throttle = throttle_mod.Throttle.init(rate),
            .stats = stats,
            .src_ip = src_ip,
            .src_port = src_port,
            .shard_id = shard_id,
            .shard_total = shard_total,
            .start_index = start_index,
        };
    }

    pub fn deinit(self: *ProtoTxEngine) void {
        std.posix.close(self.sock_fd);
    }

    pub fn run(self: *ProtoTxEngine) void {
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
                const proto_num: u8 = @intCast(t.port & 0xFF);

                const probe_data = self.tmpl.buildProbe(t.ip, proto_num, self.src_port);

                const dest = std.posix.sockaddr.in{
                    .family = std.posix.AF.INET,
                    .port = 0,
                    .addr = @bitCast(self.tmpl.buf[16..20].*),
                };

                _ = std.posix.sendto(
                    self.sock_fd,
                    probe_data,
                    0,
                    @ptrCast(&dest),
                    @sizeOf(std.posix.sockaddr.in),
                ) catch {};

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
};

pub const ProtoRxEngine = struct {
    sock_fd: std.posix.fd_t,
    stats: *stats_mod.ScanStats,
    results: ProtoResultStore,
    target_ips: std.AutoHashMap(u32, void),
    drain_ns: u64,

    pub fn init(
        allocator: std.mem.Allocator,
        stats: *stats_mod.ScanStats,
        drain_secs: u64,
        target_space: *const target_mod.TargetSpace,
    ) !ProtoRxEngine {
        const fd = try openCaptureSocket();
        var target_ips = std.AutoHashMap(u32, void).init(allocator);
        var i: u64 = 0;
        while (i < target_space.total_ips) : (i += 1) {
            const ip = target_space.ipAtIndex(i);
            target_ips.put(ip, {}) catch {};
        }
        return .{
            .sock_fd = fd,
            .stats = stats,
            .results = ProtoResultStore.init(allocator),
            .target_ips = target_ips,
            .drain_ns = drain_secs * std.time.ns_per_s,
        };
    }

    pub fn deinit(self: *ProtoRxEngine) void {
        std.posix.close(self.sock_fd);
        self.results.deinit();
        self.target_ips.deinit();
    }

    pub fn run(self: *ProtoRxEngine) void {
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

            if (n < @sizeOf(packet.Ipv4Header)) continue;
            self.processPacket(recv_buf[0..n]);
        }

        self.drainRemaining(&recv_buf);
    }

    pub fn processPacket(self: *ProtoRxEngine, data: []const u8) void {
        const ip: *const packet.Ipv4Header = @ptrCast(@alignCast(data.ptr));
        const ihl: usize = @as(usize, ip.ver_ihl & 0x0F) * 4;
        if (ihl < 20 or data.len < ihl) return;

        const src_ip = packet.fromNet(u32, ip.src_ip);

        if (ip.protocol == packet.IPPROTO_ICMP) {
            self.processIcmp(data, ihl, src_ip);
        } else {
            if (!self.target_ips.contains(src_ip)) return;
            self.stats.addRecv(1);
            const key = protoResultKey(src_ip, ip.protocol);
            if (!self.results.seen(key)) {
                self.results.markStatus(key, src_ip, ip.protocol, .open);
                self.stats.addOpen();
            }
        }
    }

    fn processIcmp(self: *ProtoRxEngine, data: []const u8, ihl: usize, src_ip: u32) void {
        const min_icmp_with_orig = ihl + @sizeOf(packet.IcmpHeader) + @sizeOf(packet.Ipv4Header);
        if (data.len < min_icmp_with_orig) return;

        const icmp: *const packet.IcmpHeader = @ptrCast(@alignCast(data.ptr + ihl));

        if (icmp.icmp_type != packet.ICMP_DEST_UNREACH) return;

        const orig_ip_offset = ihl + @sizeOf(packet.IcmpHeader);
        const orig_ip: *const packet.Ipv4Header = @ptrCast(@alignCast(data.ptr + orig_ip_offset));
        const orig_dst_ip = packet.fromNet(u32, orig_ip.dst_ip);
        const orig_proto = orig_ip.protocol;

        if (!self.target_ips.contains(orig_dst_ip)) return;

        self.stats.addRecv(1);
        const key = protoResultKey(orig_dst_ip, orig_proto);
        if (self.results.seen(key)) return;

        if (icmp.code == packet.ICMP_CODE_PROTO_UNREACH) {
            self.results.markStatus(key, orig_dst_ip, orig_proto, .closed);
            self.stats.addClosed();
        } else if (icmp.code == 0 or icmp.code == 1 or icmp.code == 3 or
            icmp.code == 9 or icmp.code == 10 or icmp.code == 13)
        {
            self.results.markStatus(key, orig_dst_ip, orig_proto, .filtered);
        }

        _ = src_ip;
    }

    fn drainRemaining(self: *ProtoRxEngine, buf: *[1540]u8) void {
        const deadline = std.time.nanoTimestamp() + @as(i128, self.drain_ns);
        while (std.time.nanoTimestamp() < deadline) {
            const n = std.posix.recvfrom(
                self.sock_fd,
                buf,
                platform.MSG_DONTWAIT,
                null,
                null,
            ) catch break;

            if (n < @sizeOf(packet.Ipv4Header)) continue;
            self.processPacket(buf[0..n]);
        }
    }
};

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

fn openCaptureSocket() !std.posix.fd_t {
    // AF_PACKET + ETH_P_IP captures all inbound IP packets
    return try std.posix.socket(
        std.posix.AF.PACKET,
        std.posix.SOCK.DGRAM,
        packet.toNet(u16, packet.ETH_P_IP),
    );
}

test "protoResultKey uniqueness" {
    const k1 = protoResultKey(0xC0A80001, 6);
    const k2 = protoResultKey(0xC0A80001, 17);
    const k3 = protoResultKey(0xC0A80002, 6);
    try std.testing.expect(k1 != k2);
    try std.testing.expect(k1 != k3);
}

test "ProtoResultStore tracks status" {
    var store = ProtoResultStore.init(std.testing.allocator);
    defer store.deinit();

    const key = protoResultKey(0xC0A80001, 6);
    try std.testing.expect(!store.seen(key));
    store.markStatus(key, 0xC0A80001, 6, .open);
    try std.testing.expect(store.seen(key));
    try std.testing.expectEqual(@as(usize, 1), store.open_list.items.len);
}

test "processPacket handles ICMP protocol unreachable" {
    var stats = stats_mod.ScanStats.init(100);
    var target_ips = std.AutoHashMap(u32, void).init(std.testing.allocator);
    defer target_ips.deinit();
    target_ips.put(0xC0A80002, {}) catch {};

    var rx = ProtoRxEngine{
        .sock_fd = -1,
        .stats = &stats,
        .results = ProtoResultStore.init(std.testing.allocator),
        .target_ips = target_ips,
        .drain_ns = 0,
    };
    defer rx.results.deinit();

    var pkt: [60]u8 align(4) = std.mem.zeroes([60]u8);

    var outer_ip: *packet.Ipv4Header = @ptrCast(@alignCast(&pkt[0]));
    outer_ip.ver_ihl = 0x45;
    outer_ip.total_len = packet.toNet(u16, 60);
    outer_ip.protocol = packet.IPPROTO_ICMP;
    outer_ip.src_ip = packet.toNet(u32, 0xC0A80001);
    outer_ip.dst_ip = packet.toNet(u32, 0xC0A80099);

    var icmp: *packet.IcmpHeader = @ptrCast(@alignCast(&pkt[20]));
    icmp.icmp_type = packet.ICMP_DEST_UNREACH;
    icmp.code = packet.ICMP_CODE_PROTO_UNREACH;

    var orig_ip: *packet.Ipv4Header = @ptrCast(@alignCast(&pkt[28]));
    orig_ip.ver_ihl = 0x45;
    orig_ip.protocol = 47;
    orig_ip.src_ip = packet.toNet(u32, 0xC0A80099);
    orig_ip.dst_ip = packet.toNet(u32, 0xC0A80002);

    rx.processPacket(&pkt);

    const key = protoResultKey(0xC0A80002, 47);
    try std.testing.expect(rx.results.seen(key));
    try std.testing.expectEqual(ProtoStatus.closed, rx.results.dedup.get(key).?);
}

test "processPacket handles ICMP filtered codes" {
    var stats = stats_mod.ScanStats.init(100);
    var target_ips = std.AutoHashMap(u32, void).init(std.testing.allocator);
    defer target_ips.deinit();
    target_ips.put(0xC0A80002, {}) catch {};

    var rx = ProtoRxEngine{
        .sock_fd = -1,
        .stats = &stats,
        .results = ProtoResultStore.init(std.testing.allocator),
        .target_ips = target_ips,
        .drain_ns = 0,
    };
    defer rx.results.deinit();

    var pkt: [60]u8 align(4) = std.mem.zeroes([60]u8);

    var outer_ip: *packet.Ipv4Header = @ptrCast(@alignCast(&pkt[0]));
    outer_ip.ver_ihl = 0x45;
    outer_ip.total_len = packet.toNet(u16, 60);
    outer_ip.protocol = packet.IPPROTO_ICMP;
    outer_ip.src_ip = packet.toNet(u32, 0xC0A80001);
    outer_ip.dst_ip = packet.toNet(u32, 0xC0A80099);

    var icmp: *packet.IcmpHeader = @ptrCast(@alignCast(&pkt[20]));
    icmp.icmp_type = packet.ICMP_DEST_UNREACH;
    icmp.code = 13;

    var orig_ip: *packet.Ipv4Header = @ptrCast(@alignCast(&pkt[28]));
    orig_ip.ver_ihl = 0x45;
    orig_ip.protocol = 50;
    orig_ip.src_ip = packet.toNet(u32, 0xC0A80099);
    orig_ip.dst_ip = packet.toNet(u32, 0xC0A80002);

    rx.processPacket(&pkt);

    const key = protoResultKey(0xC0A80002, 50);
    try std.testing.expect(rx.results.seen(key));
    try std.testing.expectEqual(ProtoStatus.filtered, rx.results.dedup.get(key).?);
}

test "processPacket handles direct response as open" {
    var stats = stats_mod.ScanStats.init(100);
    var target_ips = std.AutoHashMap(u32, void).init(std.testing.allocator);
    defer target_ips.deinit();
    target_ips.put(0xC0A80001, {}) catch {};

    var rx = ProtoRxEngine{
        .sock_fd = -1,
        .stats = &stats,
        .results = ProtoResultStore.init(std.testing.allocator),
        .target_ips = target_ips,
        .drain_ns = 0,
    };
    defer rx.results.deinit();

    var pkt: [40]u8 align(4) = std.mem.zeroes([40]u8);
    var ip: *packet.Ipv4Header = @ptrCast(@alignCast(&pkt[0]));
    ip.ver_ihl = 0x45;
    ip.total_len = packet.toNet(u16, 40);
    ip.protocol = packet.IPPROTO_TCP;
    ip.src_ip = packet.toNet(u32, 0xC0A80001);
    ip.dst_ip = packet.toNet(u32, 0xC0A80099);

    rx.processPacket(&pkt);

    const key = protoResultKey(0xC0A80001, packet.IPPROTO_TCP);
    try std.testing.expect(rx.results.seen(key));
    try std.testing.expectEqual(ProtoStatus.open, rx.results.dedup.get(key).?);
}
