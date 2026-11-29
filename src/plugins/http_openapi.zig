const std = @import("std");
const common = @import("common.zig");

pub const meta = common.PluginMeta{
    .name = "http-openapi",
    .ports = &.{ 80, 8080, 8888, 3000, 5000, 8000, 9090 },
    .extended = true,
    .fallback_secondary = true,
};

pub fn run(ip: u32, port: u16, hs: *common.HostScripts) void {
    const fd = common.openSocket(ip, port) orelse return;
    defer std.posix.close(fd);

    var ip_buf: [16]u8 = undefined;
    const ip_str = common.formatIp(&ip_buf, ip);
    var req_buf: [160]u8 = undefined;
    const request = std.fmt.bufPrint(&req_buf, "GET /openapi.json HTTP/1.1\r\nHost: {s}\r\nConnection: close\r\n\r\n", .{ip_str}) catch return;
    _ = std.posix.write(fd, request) catch return;

    var buf: [4096]u8 = undefined;
    const total = common.readAll(fd, &buf);
    if (total < 15) return;

    const data = buf[0..total];
    if (!std.mem.startsWith(u8, data, "HTTP/1.")) return;
    if (!std.mem.eql(u8, data[9..12], "200")) return;

    if (std.mem.indexOf(u8, data, "\"openapi\"") != null or std.mem.indexOf(u8, data, "\"swagger\"") != null) {
        var out_buf: [128]u8 = undefined;
        if (common.findJsonStringValue(data, "\"title\"")) |title| {
            const out = std.fmt.bufPrint(&out_buf, "OpenAPI: {s}", .{title}) catch "OpenAPI spec found";
            hs.add("http-openapi", out);
        } else {
            hs.add("http-openapi", "OpenAPI spec found");
        }
    }
}
