const std = @import("std");
const common = @import("common.zig");

pub const meta = common.PluginMeta{
    .name = "http-docs",
    .ports = &.{ 80, 8080, 8888, 3000, 5000, 8000, 9090 },
    .extended = true,
};

pub fn run(ip: u32, port: u16, hs: *common.HostScripts) void {
    const fd = common.openSocket(ip, port) orelse return;
    defer std.posix.close(fd);

    var ip_buf: [16]u8 = undefined;
    const ip_str = common.formatIp(&ip_buf, ip);
    var req_buf: [160]u8 = undefined;
    const request = std.fmt.bufPrint(&req_buf, "GET /docs HTTP/1.1\r\nHost: {s}\r\nConnection: close\r\n\r\n", .{ip_str}) catch return;
    _ = std.posix.write(fd, request) catch return;

    var buf: [4096]u8 = undefined;
    const total = common.readAll(fd, &buf);
    if (total < 15) return;

    const data = buf[0..total];
    if (!std.mem.startsWith(u8, data, "HTTP/1.")) return;
    if (!std.mem.eql(u8, data[9..12], "200")) return;

    if (common.findCaseInsensitive(data, "swagger-ui") != null) {
        hs.add("http-docs", "Swagger UI");
    } else if (common.findCaseInsensitive(data, "redoc") != null) {
        hs.add("http-docs", "ReDoc");
    }
}
