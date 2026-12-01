const std = @import("std");
const common = @import("common.zig");

pub const meta = common.PluginMeta{
    .name = "smtp-commands",
    .ports = &.{ 25, 587 },
};

pub fn run(ip: u32, port: u16, hs: *common.HostScripts) void {
    const fd = common.openSocket(ip, port) orelse return;
    defer std.posix.close(fd);

    var buf: [2048]u8 = undefined;
    const greeting_n = std.posix.read(fd, &buf) catch return;
    if (greeting_n < 3) return;

    if (!std.mem.startsWith(u8, buf[0..greeting_n], "220")) return;

    _ = std.posix.write(fd, "EHLO ohmz\r\n") catch return;

    var total: usize = 0;
    while (total < buf.len) {
        const n = std.posix.read(fd, buf[total..]) catch break;
        if (n == 0) break;
        total += n;
        if (std.mem.indexOf(u8, buf[0..total], "\r\n250 ") != null) break;
        if (total > 3 and buf[total - 1] == '\n') {
            const last_line_start = common.findLastLineStart(buf[0..total]);
            if (total - last_line_start >= 4 and buf[last_line_start + 3] == ' ') break;
        }
    }
    if (total == 0) return;

    _ = std.posix.write(fd, "QUIT\r\n") catch {};

    const data = buf[0..total];
    var out_buf: [256]u8 = undefined;
    var out_len: usize = 0;

    var line_it = std.mem.splitSequence(u8, data, "\r\n");
    while (line_it.next()) |line| {
        if (line.len < 4) continue;
        if (!std.mem.startsWith(u8, line, "250")) continue;
        if (line[3] != '-' and line[3] != ' ') continue;

        const ext = std.mem.trim(u8, line[4..], " ");
        if (ext.len == 0) continue;

        const ext_name = blk: {
            const space_idx = std.mem.indexOfScalar(u8, ext, ' ');
            break :blk if (space_idx) |si| ext[0..si] else ext;
        };
        if (ext_name.len == 0) continue;

        if (out_len > 0 and out_len + 1 < out_buf.len) {
            out_buf[out_len] = ',';
            out_len += 1;
        }
        const copy_len = @min(ext_name.len, out_buf.len - out_len);
        if (copy_len == 0) break;
        @memcpy(out_buf[out_len .. out_len + copy_len], ext_name[0..copy_len]);
        out_len += copy_len;
    }

    if (out_len > 0) {
        hs.add("smtp-commands", out_buf[0..out_len]);
    }
}
