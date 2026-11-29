const std = @import("std");
const common = @import("common.zig");

pub const meta = common.PluginMeta{
    .name = "http-title",
    .ports = &.{ 80, 8080, 8888, 3000, 5000, 8000, 9090 },
    .fallback_probe = true,
};

pub fn run(ip: u32, port: u16, hs: *common.HostScripts) void {
    const fd = common.openSocket(ip, port) orelse return;
    defer std.posix.close(fd);

    var ip_buf: [16]u8 = undefined;
    const ip_str = common.formatIp(&ip_buf, ip);

    var req_buf: [128]u8 = undefined;
    const request = std.fmt.bufPrint(&req_buf, "GET / HTTP/1.1\r\nHost: {s}\r\nConnection: close\r\n\r\n", .{ip_str}) catch return;
    _ = std.posix.write(fd, request) catch return;

    var buf: [4096]u8 = undefined;
    const total = common.readAll(fd, &buf);
    if (total == 0) return;

    const title = common.findTitle(buf[0..total]) orelse return;
    if (title.len > 0) {
        hs.add("http-title", title);
    }
}
