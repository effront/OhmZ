const std = @import("std");
const packet = @import("packet.zig");
const cookie_mod = @import("cookie.zig");
const target_mod = @import("target.zig");
const blackrock = @import("blackrock.zig");
const throttle_mod = @import("throttle.zig");
const stats_mod = @import("stats.zig");
const cli = @import("cli.zig");
const platform = @import("platform.zig");

pub const TxEngine = struct {
    sock_fd: std.posix.fd_t,
    tmpl: packet.TcpTemplate,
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
    config: *const cli.ScanConfig,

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
        config: *const cli.ScanConfig,
    ) !TxEngine {
        const fd = try openRawSocket();
        const flags = packet.TcpTemplate.flagsForScanType(scan_type);
        return .{
            .sock_fd = fd,
            .tmpl = packet.TcpTemplate.initWithFlags(src_ip, src_port, flags, config.ttl, config.bad_checksum, config.data_length),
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
            .config = config,
        };
    }

    pub fn deinit(self: *TxEngine) void {
        std.posix.close(self.sock_fd);
    }

    pub fn run(self: *TxEngine) void {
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

                const seq = self.cookie.generate(
                    self.src_ip,
                    self.src_port,
                    t.ip,
                    t.port,
                );

                self.tmpl.patch(t.ip, t.port, seq);

                if (self.config.fragment) {
                    self.sendFragmented() catch {};
                } else {
                    self.sendPacket() catch {};
                }

                self.sendDecoys(t.ip, t.port, seq);

                if (self.config.scan_delay_ms) |delay| {
                    std.time.sleep(@as(u64, delay) * std.time.ns_per_ms);
                }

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

    pub fn currentIndex(self: *const TxEngine) u64 {
        _ = self;
        return 0;
    }

    fn sendDecoys(self: *TxEngine, dst_ip: u32, dst_port: u16, seq: u32) void {
        const decoys = self.config.decoys.items;
        if (decoys.len == 0) return;

        const me_index = self.config.decoy_me_index;
        const ip_off = @offsetOf(packet.Ipv4Header, "src_ip");

        var saved_src: [4]u8 = undefined;
        @memcpy(&saved_src, self.tmpl.buf[ip_off .. ip_off + 4]);

        for (decoys, 0..) |decoy_ip, i| {
            if (me_index != null and me_index.? == i) {
                @memcpy(self.tmpl.buf[ip_off .. ip_off + 4], &saved_src);
                self.recomputeChecksums();
                self.sendPacket() catch {};
            }

            const net_decoy = packet.toNet(u32, decoy_ip);
            @memcpy(self.tmpl.buf[ip_off .. ip_off + 4], std.mem.asBytes(&net_decoy));
            self.recomputeChecksums();
            self.sendPacket() catch {};
        }

        if (me_index == null) {
            @memcpy(self.tmpl.buf[ip_off .. ip_off + 4], &saved_src);
            self.recomputeChecksums();
            self.sendPacket() catch {};
        } else if (me_index.? >= decoys.len) {
            @memcpy(self.tmpl.buf[ip_off .. ip_off + 4], &saved_src);
            self.recomputeChecksums();
            self.sendPacket() catch {};
        }

        @memcpy(self.tmpl.buf[ip_off .. ip_off + 4], &saved_src);
        _ = dst_ip;
        _ = dst_port;
        _ = seq;
    }

    fn recomputeChecksums(self: *TxEngine) void {
        var ip: *packet.Ipv4Header = @ptrCast(@alignCast(&self.tmpl.buf[0]));
        ip.checksum = 0;
        ip.checksum = packet.ipChecksum(std.mem.asBytes(ip));

        const tcp_len = self.tmpl.total_len - @sizeOf(packet.Ipv4Header);
        var tcp: *packet.TcpHeader = @ptrCast(@alignCast(&self.tmpl.buf[@sizeOf(packet.Ipv4Header)]));
        tcp.checksum = 0;
        tcp.checksum = packet.tcpChecksum(ip, self.tmpl.buf[@sizeOf(packet.Ipv4Header) .. @sizeOf(packet.Ipv4Header) + tcp_len]);

        if (self.tmpl.bad_checksum) {
            tcp.checksum ^= 0xFFFF;
        }
    }

    fn sendFragmented(self: *TxEngine) !void {
        const frag_mtu = self.config.mtu orelse 8;
        const ip_hdr_size = @sizeOf(packet.Ipv4Header);
        const payload = self.tmpl.buf[ip_hdr_size..self.tmpl.total_len];
        var offset: u16 = 0;
        var remaining = payload.len;
        var frag_buf: [packet.PACKET_SIZE + packet.MAX_DATA_LENGTH]u8 = undefined;

        while (remaining > 0) {
            const chunk: u16 = @intCast(@min(frag_mtu, remaining));
            const more_frags: bool = (remaining - chunk) > 0;

            @memcpy(frag_buf[0..ip_hdr_size], self.tmpl.buf[0..ip_hdr_size]);
            @memcpy(frag_buf[ip_hdr_size .. ip_hdr_size + chunk], payload[offset .. offset + chunk]);

            var ip: *packet.Ipv4Header = @ptrCast(@alignCast(&frag_buf[0]));
            ip.total_len = packet.toNet(u16, ip_hdr_size + chunk);

            const frag_off_units = offset / 8;
            if (more_frags) {
                ip.flags_frag = packet.toNet(u16, 0x2000 | frag_off_units);
            } else {
                ip.flags_frag = packet.toNet(u16, frag_off_units);
            }
            ip.checksum = 0;
            ip.checksum = packet.ipChecksum(frag_buf[0..ip_hdr_size]);

            const dest = std.posix.sockaddr.in{
                .family = std.posix.AF.INET,
                .port = 0,
                .addr = @bitCast(frag_buf[16..20].*),
            };
            _ = std.posix.sendto(
                self.sock_fd,
                frag_buf[0 .. ip_hdr_size + chunk],
                0,
                @ptrCast(&dest),
                @sizeOf(std.posix.sockaddr.in),
            ) catch |err| {
                if (err == error.NetworkUnreachable or err == error.PermissionDenied) return err;
            };

            offset += chunk;
            remaining -= chunk;
        }
    }

    fn sendPacket(self: *TxEngine) !void {
        const dest = std.posix.sockaddr.in{
            .family = std.posix.AF.INET,
            .port = 0,
            .addr = @bitCast(self.tmpl.buf[16..20].*),
        };

        _ = std.posix.sendto(
            self.sock_fd,
            self.tmpl.buf[0..self.tmpl.total_len],
            0,
            @ptrCast(&dest),
            @sizeOf(std.posix.sockaddr.in),
        ) catch |err| {
            if (err == error.NetworkUnreachable or err == error.PermissionDenied) return err;
        };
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

pub fn getLocalIp(dst_ip: u32) u32 {
    const fd = std.posix.socket(std.posix.AF.INET, std.posix.SOCK.DGRAM, 0) catch return 0;
    defer std.posix.close(fd);

    var dest = std.posix.sockaddr.in{
        .family = std.posix.AF.INET,
        .port = std.mem.nativeToBig(u16, 80),
        .addr = std.mem.nativeToBig(u32, dst_ip),
    };

    std.posix.connect(fd, @ptrCast(&dest), @sizeOf(std.posix.sockaddr.in)) catch return 0;

    var local: std.posix.sockaddr.in = undefined;
    var len: std.posix.socklen_t = @sizeOf(std.posix.sockaddr.in);
    std.posix.getsockname(fd, @ptrCast(&local), &len) catch return 0;

    return std.mem.bigToNative(u32, local.addr);
}
