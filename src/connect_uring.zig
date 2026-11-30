const std = @import("std");
const target_mod = @import("target.zig");
const blackrock = @import("blackrock.zig");
const stats_mod = @import("stats.zig");
const rx_mod = @import("rx.zig");

const linux = std.os.linux;
const posix = std.posix;
const IoUring = linux.IoUring;

const CONNECT_TIMEOUT_MS: i64 = 1500;
const MAX_INFLIGHT: usize = 4096;
const MAX_BURST: f64 = 100.0;
const RING_ENTRIES: u16 = 8192;

const OpTag = enum(u8) {
    connect,
    link_timeout,
    close,
};

const SlotState = enum {
    free,
    connecting,
    closing,
};

pub const ConnectUringEngine = struct {
    target_space: *const target_mod.TargetSpace,
    shuffler: blackrock.BlackRock,
    stats: *stats_mod.ScanStats,
    results: rx_mod.ResultStore,
    rate: u64,
    shard_id: ?u16,
    shard_total: ?u16,
    start_index: u64,
    ring: IoUring,

    slot_ips: [MAX_INFLIGHT]u32,
    slot_ports: [MAX_INFLIGHT]u16,
    slot_fds: [MAX_INFLIGHT]posix.fd_t,
    slot_states: [MAX_INFLIGHT]SlotState,
    slot_addrs: [MAX_INFLIGHT]posix.sockaddr.in,
    timeouts: [MAX_INFLIGHT]linux.kernel_timespec,

    active: usize,
    free_stack: [MAX_INFLIGHT]u16,
    free_count: usize,

    pub const InitError = error{
        SystemOutdated,
        SystemResources,
        PermissionDenied,
        ProcessFdQuotaExceeded,
        SystemFdQuotaExceeded,
        ArgumentsInvalid,
        ParamsOutsideAccessibleAddressSpace,
        Unexpected,
    };

    pub fn init(
        allocator: std.mem.Allocator,
        target_space: *const target_mod.TargetSpace,
        stats: *stats_mod.ScanStats,
        rate: u64,
        seed: u64,
        shard_id: ?u16,
        shard_total: ?u16,
        start_index: u64,
    ) InitError!ConnectUringEngine {
        const ring = IoUring.init(RING_ENTRIES, 0) catch |err| {
            return switch (err) {
                error.SystemOutdated => error.SystemOutdated,
                error.SystemResources => error.SystemResources,
                error.PermissionDenied => error.PermissionDenied,
                error.ProcessFdQuotaExceeded => error.ProcessFdQuotaExceeded,
                error.SystemFdQuotaExceeded => error.SystemFdQuotaExceeded,
                error.ArgumentsInvalid => error.ArgumentsInvalid,
                error.ParamsOutsideAccessibleAddressSpace => error.ParamsOutsideAccessibleAddressSpace,
                else => error.Unexpected,
            };
        };

        var engine = ConnectUringEngine{
            .target_space = target_space,
            .shuffler = blackrock.BlackRock.init(target_space.total_targets, seed),
            .stats = stats,
            .results = rx_mod.ResultStore.init(allocator),
            .rate = rate,
            .shard_id = shard_id,
            .shard_total = shard_total,
            .start_index = start_index,
            .ring = ring,
            .slot_ips = undefined,
            .slot_ports = undefined,
            .slot_fds = undefined,
            .slot_states = undefined,
            .slot_addrs = undefined,
            .timeouts = undefined,
            .active = 0,
            .free_stack = undefined,
            .free_count = MAX_INFLIGHT,
        };

        for (0..MAX_INFLIGHT) |i| {
            engine.slot_states[i] = .free;
            engine.free_stack[i] = @intCast(i);
        }

        return engine;
    }

    pub fn deinit(self: *ConnectUringEngine) void {
        for (0..MAX_INFLIGHT) |i| {
            if (self.slot_states[i] != .free) {
                posix.close(self.slot_fds[i]);
            }
        }
        self.ring.deinit();
        self.results.deinit();
    }

    pub fn run(self: *ConnectUringEngine) void {
        var index: u64 = self.start_index;
        var tokens: f64 = 0;
        var last_refill_ns: i128 = std.time.nanoTimestamp();
        const rate_f: f64 = @floatFromInt(self.rate);
        var cqes: [256]linux.io_uring_cqe = undefined;

        while (index < self.target_space.total_targets or self.active > 0) {
            if (self.stats.isDone()) break;

            const now_ns = std.time.nanoTimestamp();
            const elapsed_ns = now_ns - last_refill_ns;
            if (elapsed_ns > 0) {
                tokens += @as(f64, @floatFromInt(elapsed_ns)) * rate_f / 1_000_000_000.0;
                tokens = @min(tokens, MAX_BURST);
                last_refill_ns = now_ns;
            }

            var submitted: u32 = 0;

            while (tokens >= 1.0 and self.free_count > 0 and index < self.target_space.total_targets) {
                if (self.shard_total) |total| {
                    if ((index % @as(u64, total)) != @as(u64, (self.shard_id orelse 1) - 1)) {
                        index += 1;
                        continue;
                    }
                }

                const shuffled = self.shuffler.shuffle(index);
                const t = self.target_space.targetAt(shuffled);

                const fd = posix.socket(
                    posix.AF.INET,
                    posix.SOCK.STREAM | posix.SOCK.NONBLOCK | posix.SOCK.CLOEXEC,
                    0,
                ) catch break;

                self.free_count -= 1;
                const slot: u16 = self.free_stack[self.free_count];

                self.slot_ips[slot] = t.ip;
                self.slot_ports[slot] = t.port;
                self.slot_fds[slot] = fd;
                self.slot_states[slot] = .connecting;

                self.slot_addrs[slot] = .{
                    .family = posix.AF.INET,
                    .port = std.mem.nativeToBig(u16, t.port),
                    .addr = std.mem.nativeToBig(u32, t.ip),
                };

                self.timeouts[slot] = .{
                    .sec = 0,
                    .nsec = CONNECT_TIMEOUT_MS * 1_000_000,
                };

                const connect_data = encodeUserData(.connect, slot);
                const timeout_data = encodeUserData(.link_timeout, slot);

                const connect_sqe = self.ring.connect(
                    connect_data,
                    fd,
                    @ptrCast(&self.slot_addrs[slot]),
                    @sizeOf(posix.sockaddr.in),
                ) catch break;
                connect_sqe.flags |= linux.IOSQE_IO_LINK;

                _ = self.ring.link_timeout(
                    timeout_data,
                    &self.timeouts[slot],
                    0,
                ) catch {
                    connect_sqe.flags &= ~@as(u8, linux.IOSQE_IO_LINK);
                    break;
                };

                index += 1;
                tokens -= 1.0;
                self.active += 1;
                self.stats.addSent(1);
                submitted += 2;
            }

            if (submitted > 0) {
                _ = self.ring.submit() catch {};
            }

            const wait_nr: u32 = if (tokens >= 1.0 and self.free_count > 0 and index < self.target_space.total_targets) 0 else if (self.active > 0) 1 else 0;

            const count = self.ring.copy_cqes(&cqes, wait_nr) catch 0;

            for (cqes[0..count]) |cqe| {
                self.processCqe(cqe);
            }

            if (self.active == 0 and count == 0 and submitted == 0) {
                std.time.sleep(1_000_000);
            }
        }

        self.drainActive();
        self.stats.markDone();
    }

    fn processCqe(self: *ConnectUringEngine, cqe: linux.io_uring_cqe) void {
        const tag = decodeTag(cqe.user_data);
        const slot = decodeSlot(cqe.user_data);

        switch (tag) {
            .connect => {
                if (self.slot_states[slot] != .connecting) return;

                if (cqe.res == 0) {
                    self.markOpen(self.slot_ips[slot], self.slot_ports[slot]);
                } else {
                    self.stats.addRecv(1);
                    self.stats.addClosed();
                }

                self.submitClose(slot);
            },
            .link_timeout => {
                // -EALREADY means the connect finished first (normal).
                // -ETIME means we cancelled the connect (handled by connect CQE with -ECANCELED).
                // Either way, nothing to do here.
            },
            .close => {
                if (self.slot_states[slot] == .free) return;
                self.slot_states[slot] = .free;
                self.free_stack[self.free_count] = slot;
                self.free_count += 1;
                self.active -= 1;
            },
        }
    }

    fn submitClose(self: *ConnectUringEngine, slot: u16) void {
        self.slot_states[slot] = .closing;
        const close_data = encodeUserData(.close, slot);
        _ = self.ring.close(close_data, self.slot_fds[slot]) catch {
            posix.close(self.slot_fds[slot]);
            self.slot_states[slot] = .free;
            self.free_stack[self.free_count] = slot;
            self.free_count += 1;
            self.active -= 1;
            return;
        };
        _ = self.ring.submit() catch {};
    }

    fn drainActive(self: *ConnectUringEngine) void {
        var cqes: [64]linux.io_uring_cqe = undefined;
        while (self.active > 0) {
            const count = self.ring.copy_cqes(&cqes, 1) catch break;
            if (count == 0) break;
            for (cqes[0..count]) |cqe| {
                self.processCqe(cqe);
            }
        }

        for (0..MAX_INFLIGHT) |i| {
            if (self.slot_states[i] != .free) {
                self.stats.addRecv(1);
                self.stats.addClosed();
                posix.close(self.slot_fds[i]);
                self.slot_states[i] = .free;
            }
        }
    }

    fn markOpen(self: *ConnectUringEngine, ip: u32, port: u16) void {
        self.stats.addRecv(1);
        const key = @as(u64, ip) << 16 | @as(u64, port);
        if (!self.results.seen(key)) {
            self.results.mark(key, ip, port);
            self.stats.addOpen();
        }
    }
};

fn encodeUserData(tag: OpTag, slot: u16) u64 {
    return @as(u64, @intFromEnum(tag)) << 48 | @as(u64, slot);
}

fn decodeTag(user_data: u64) OpTag {
    return @enumFromInt(@as(u8, @truncate(user_data >> 48)));
}

fn decodeSlot(user_data: u64) u16 {
    return @truncate(user_data);
}

test "io_uring engine init and deinit" {
    const allocator = std.testing.allocator;

    var ip_ranges = std.ArrayList(target_mod.IpRange).init(allocator);
    defer ip_ranges.deinit();
    try ip_ranges.append(.{ .start = 0x7f000001, .end = 0x7f000001 });

    const cli = @import("cli.zig");
    var port_ranges = std.ArrayList(cli.PortRange).init(allocator);
    defer port_ranges.deinit();
    try port_ranges.append(.{ .start = 80, .end = 80 });

    var ts = target_mod.TargetSpace{
        .ip_ranges = ip_ranges,
        .port_ranges = port_ranges,
        .total_ips = 1,
        .total_ports = 1,
        .total_targets = 1,
    };

    var scan_stats = stats_mod.ScanStats.init(1);

    var engine = ConnectUringEngine.init(
        allocator,
        &ts,
        &scan_stats,
        1000,
        42,
        null,
        null,
        0,
    ) catch |err| {
        if (err == error.SystemOutdated or err == error.PermissionDenied) {
            return;
        }
        return err;
    };
    defer engine.deinit();

    try std.testing.expect(engine.active == 0);
    try std.testing.expect(engine.free_count == MAX_INFLIGHT);
    _ = &ts;
}

test "user_data encoding roundtrip" {
    const tags = [_]OpTag{ .connect, .link_timeout, .close };
    const slots = [_]u16{ 0, 1, 42, 4095 };

    for (tags) |tag| {
        for (slots) |slot| {
            const encoded = encodeUserData(tag, slot);
            try std.testing.expectEqual(tag, decodeTag(encoded));
            try std.testing.expectEqual(slot, decodeSlot(encoded));
        }
    }
}
