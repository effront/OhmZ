const std = @import("std");
const common = @import("common.zig");

pub const meta = common.PluginMeta{
    .name = "mysql-info",
    .ports = &.{ 3306, 33060 },
};

pub fn run(ip: u32, port: u16, hs: *common.HostScripts) void {
    const fd = common.openSocket(ip, port) orelse return;
    defer std.posix.close(fd);

    var buf: [1024]u8 = undefined;
    const n = std.posix.read(fd, &buf) catch return;
    if (n < 5) return;

    const payload_len: usize = @as(usize, buf[0]) | (@as(usize, buf[1]) << 8) | (@as(usize, buf[2]) << 16);
    if (4 + payload_len > n) return;

    const payload = buf[4 .. 4 + payload_len];
    if (payload.len < 2) return;

    const proto_ver = payload[0];
    if (proto_ver != 10 and proto_ver != 9) return;

    const ver_end = std.mem.indexOfScalar(u8, payload[1..], 0) orelse return;
    const version_str = payload[1 .. 1 + ver_end];

    const caps_offset = 1 + ver_end + 1 + 4 + 8 + 1;
    if (caps_offset + 2 > payload.len) {
        var out_buf: [128]u8 = undefined;
        const out = std.fmt.bufPrint(&out_buf, "MySQL {s} proto:{d}", .{ version_str, proto_ver }) catch return;
        hs.add("mysql-info", out);
        return;
    }

    const caps_lo: u16 = @as(u16, payload[caps_offset]) | (@as(u16, payload[caps_offset + 1]) << 8);

    var caps_hi: u16 = 0;
    const ext_offset = caps_offset + 2 + 1 + 2;
    if (ext_offset + 2 <= payload.len) {
        caps_hi = @as(u16, payload[ext_offset]) | (@as(u16, payload[ext_offset + 1]) << 8);
    }

    const caps: u32 = @as(u32, caps_lo) | (@as(u32, caps_hi) << 16);

    var out_buf: [256]u8 = undefined;
    var out_len: usize = 0;

    const prefix = std.fmt.bufPrint(out_buf[0..], "MySQL {s} caps:", .{version_str}) catch return;
    out_len = prefix.len;

    const cap_names = [_]struct { flag: u32, name: []const u8 }{
        .{ .flag = 0x00000800, .name = "SSL" },
        .{ .flag = 0x00000020, .name = "COMPRESS" },
        .{ .flag = 0x00008000, .name = "SECURE_CONNECTION" },
        .{ .flag = 0x00080000, .name = "PLUGIN_AUTH" },
        .{ .flag = 0x00200000, .name = "MULTI_STATEMENTS" },
        .{ .flag = 0x00400000, .name = "MULTI_RESULTS" },
    };

    var first = true;
    for (cap_names) |c| {
        if (caps & c.flag != 0) {
            if (!first and out_len < out_buf.len) {
                out_buf[out_len] = ',';
                out_len += 1;
            }
            const copy_len = @min(c.name.len, out_buf.len - out_len);
            if (copy_len == 0) break;
            @memcpy(out_buf[out_len .. out_len + copy_len], c.name[0..copy_len]);
            out_len += copy_len;
            first = false;
        }
    }

    hs.add("mysql-info", out_buf[0..out_len]);
}
