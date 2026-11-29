const std = @import("std");
const common = @import("common.zig");

pub const meta = common.PluginMeta{
    .name = "socks-auth-info",
    .ports = &.{ 1080, 7777 },
};

pub fn run(ip: u32, port: u16, hs: *common.HostScripts) void {
    const fd = common.openSocket(ip, port) orelse return;
    defer std.posix.close(fd);

    const hello = [_]u8{
        0x05, // SOCKS5
        0x02, // 2 methods
        0x00, // no auth
        0x02, // username/password
    };
    _ = std.posix.write(fd, &hello) catch return;

    var buf: [4]u8 = undefined;
    const n = std.posix.read(fd, &buf) catch return;
    if (n < 2) return;

    if (buf[0] == 0x05) {
        const auth_str: []const u8 = switch (buf[1]) {
            0x00 => "No authentication",
            0x02 => "Username/password required",
            0xFF => "No acceptable methods",
            else => "Unknown method",
        };
        hs.add("socks-auth-info", auth_str);
    } else if (buf[0] == 0x04) {
        hs.add("socks-auth-info", "SOCKS4 (no SOCKS5 support)");
    }
}
