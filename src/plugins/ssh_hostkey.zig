const std = @import("std");
const common = @import("common.zig");

pub const meta = common.PluginMeta{
    .name = "ssh-hostkey",
    .ports = &.{ 22, 2222 },
};

pub fn run(ip: u32, port: u16, hs: *common.HostScripts) void {
    const fd = common.openSocket(ip, port) orelse return;
    defer std.posix.close(fd);

    var buf: [512]u8 = undefined;
    const n = std.posix.read(fd, &buf) catch return;
    if (n < 4) return;

    const data = buf[0..n];
    if (!std.mem.startsWith(u8, data, "SSH-")) return;

    const line_end = std.mem.indexOfAny(u8, data, "\r\n") orelse n;
    const banner = data[0..line_end];
    if (banner.len > 0) {
        hs.add("ssh-hostkey", banner);
    }
}
