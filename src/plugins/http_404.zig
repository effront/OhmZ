const std = @import("std");
const common = @import("common.zig");

pub const meta = common.PluginMeta{
    .name = "http-404",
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
    const request = std.fmt.bufPrint(&req_buf, "GET /asd404ohmz HTTP/1.1\r\nHost: {s}\r\nConnection: close\r\n\r\n", .{ip_str}) catch return;
    _ = std.posix.write(fd, request) catch return;

    var buf: [4096]u8 = undefined;
    const total = common.readAll(fd, &buf);
    if (total < 15) return;

    const data = buf[0..total];
    if (!std.mem.startsWith(u8, data, "HTTP/1.")) return;

    const body_start = if (std.mem.indexOf(u8, data, "\r\n\r\n")) |p| p + 4 else total;
    const body = if (body_start < total) data[body_start..] else "";

    if (std.mem.indexOf(u8, body, "Cannot GET") != null) {
        hs.add("http-404", "Express.js");
    } else if (std.mem.indexOf(u8, body, "{\"detail\":\"Not Found\"}") != null) {
        hs.add("http-404", "FastAPI");
    } else if (std.mem.indexOf(u8, body, "Whitelabel Error Page") != null) {
        hs.add("http-404", "Spring Boot");
    } else if (common.findCaseInsensitive(body, "<address>apache") != null) {
        hs.add("http-404", "Apache");
    } else if (common.findCaseInsensitive(body, "nginx") != null and std.mem.indexOf(u8, body, "404") != null) {
        hs.add("http-404", "nginx");
    }
}
