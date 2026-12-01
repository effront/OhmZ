const std = @import("std");
const common = @import("common.zig");

pub const meta = common.PluginMeta{
    .name = "http-proxy",
    .ports = &.{ 80, 8080, 8888, 3000, 5000, 8000, 9090 },
    .extended = true,
};

pub fn run(ip: u32, port: u16, hs: *common.HostScripts) void {
    const fd = common.openSocket(ip, port) orelse return;
    defer std.posix.close(fd);

    var req_buf: [128]u8 = undefined;
    const request = std.fmt.bufPrint(&req_buf, "GET / HTTP/1.1\r\nHost: invalid.ohmz.test\r\nConnection: close\r\n\r\n", .{}) catch return;
    _ = std.posix.write(fd, request) catch return;

    var buf: [2048]u8 = undefined;
    const n = std.posix.read(fd, &buf) catch return;
    if (n < 15) return;

    const data = buf[0..n];
    if (!std.mem.startsWith(u8, data, "HTTP/1.")) return;

    if (common.findCaseInsensitive(data, "traefik") != null) {
        hs.add("http-proxy", "Traefik reverse proxy");
    } else if (common.findCaseInsensitive(data, "haproxy") != null) {
        hs.add("http-proxy", "HAProxy");
    } else if (common.findCaseInsensitive(data, "envoy") != null) {
        hs.add("http-proxy", "Envoy proxy");
    } else if (common.findCaseInsensitive(data, "caddy") != null) {
        hs.add("http-proxy", "Caddy");
    }
}
