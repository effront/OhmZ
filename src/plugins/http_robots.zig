const std = @import("std");
const common = @import("common.zig");

pub const meta = common.PluginMeta{
    .name = "http-robots",
    .ports = &.{ 80, 8080, 8888, 3000, 5000, 8000, 9090 },
};

pub fn run(ip: u32, port: u16, hs: *common.HostScripts) void {
    const fd = common.openSocket(ip, port) orelse return;
    defer std.posix.close(fd);

    var ip_buf: [16]u8 = undefined;
    const ip_str = common.formatIp(&ip_buf, ip);

    var req_buf: [160]u8 = undefined;
    const request = std.fmt.bufPrint(&req_buf, "GET /robots.txt HTTP/1.1\r\nHost: {s}\r\nConnection: close\r\n\r\n", .{ip_str}) catch return;
    _ = std.posix.write(fd, request) catch return;

    var buf: [4096]u8 = undefined;
    const total = common.readAll(fd, &buf);
    if (total == 0) return;

    const data = buf[0..total];

    if (std.mem.indexOf(u8, data, "HTTP/1.")) |_| {
        if (data.len >= 12) {
            const status = data[9..12];
            if (std.mem.eql(u8, status, "200")) {
                var count: u16 = 0;
                var pos: usize = 0;
                while (pos < total) {
                    if (common.findCaseInsensitive(data[pos..], "disallow:")) |off| {
                        count += 1;
                        pos += off + 9;
                    } else break;
                }
                var out_buf: [48]u8 = undefined;
                const out = std.fmt.bufPrint(&out_buf, "{d} disallowed entries", .{count}) catch return;
                hs.add("http-robots", out);
            }
        }
    }
}
