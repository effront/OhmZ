const std = @import("std");
const common = @import("common.zig");

pub const meta = common.PluginMeta{
    .name = "xmpp-info",
    .ports = &.{ 5222, 5269 },
};

pub fn run(ip: u32, port: u16, hs: *common.HostScripts) void {
    const fd = common.openSocket(ip, port) orelse return;
    defer std.posix.close(fd);

    const ns: []const u8 = if (port == 5269) "jabber:server" else "jabber:client";
    var req_buf: [256]u8 = undefined;
    const request = std.fmt.bufPrint(&req_buf, "<?xml version='1.0'?><stream:stream xmlns='{s}' xmlns:stream='http://etherx.jabber.org/streams' to='unknown' version='1.0'>", .{ns}) catch return;
    _ = std.posix.write(fd, request) catch return;

    var buf: [4096]u8 = undefined;
    var total: usize = 0;
    while (total < buf.len) {
        const rd = std.posix.read(fd, buf[total..]) catch break;
        if (rd == 0) break;
        total += rd;
        if (total > 50 and common.findCaseInsensitive(buf[0..total], "</stream:features>") != null) break;
        if (total > 50 and common.findCaseInsensitive(buf[0..total], "</stream:error>") != null) break;
    }
    if (total == 0) return;

    const data = buf[0..total];
    var out_buf: [256]u8 = undefined;
    var out_len: usize = 0;

    if (common.findCaseInsensitive(data, "<starttls") != null) {
        const written = std.fmt.bufPrint(out_buf[out_len..], "STARTTLS ", .{}) catch return;
        out_len += written.len;
    }

    if (common.findCaseInsensitive(data, "PLAIN") != null) {
        const written = std.fmt.bufPrint(out_buf[out_len..], "AUTH:PLAIN ", .{}) catch return;
        out_len += written.len;
    }
    if (common.findCaseInsensitive(data, "SCRAM-SHA-1") != null) {
        const written = std.fmt.bufPrint(out_buf[out_len..], "AUTH:SCRAM ", .{}) catch return;
        out_len += written.len;
    }

    var from_pos = common.findCaseInsensitive(data, "from='");
    var delim: u8 = '\'';
    if (from_pos == null) {
        from_pos = common.findCaseInsensitive(data, "from=\"");
        delim = '"';
    }
    if (from_pos) |fpos| {
        const start = fpos + 6;
        if (start < data.len) {
            const end = std.mem.indexOfScalarPos(u8, data, start, delim) orelse @min(start + 64, data.len);
            if (end > start) {
                const from_val = data[start..end];
                const written = std.fmt.bufPrint(out_buf[out_len..], "server={s}", .{from_val}) catch return;
                out_len += written.len;
            }
        }
    }

    if (out_len > 0) {
        hs.add("xmpp-info", out_buf[0..out_len]);
    } else if (common.findCaseInsensitive(data, "<stream:stream") != null) {
        hs.add("xmpp-info", "XMPP stream");
    }

    _ = std.posix.write(fd, "</stream:stream>") catch {};
}
