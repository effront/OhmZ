const std = @import("std");
const common = @import("common.zig");

pub const meta = common.PluginMeta{
    .name = "rdp-ntlm-info",
    .ports = &.{3389},
};

pub fn run(ip: u32, port: u16, hs: *common.HostScripts) void {
    const fd = common.openSocket(ip, port) orelse return;
    defer std.posix.close(fd);

    const cr = [_]u8{
        0x03, 0x00, 0x00, 0x13,
        0x0E,
        0xE0,
        0x00, 0x00,
        0x00, 0x00,
        0x00,
        0x01,
        0x00,
        0x08, 0x00,
        0x03, 0x00, 0x00, 0x00,
    };
    _ = std.posix.write(fd, &cr) catch return;

    var buf: [256]u8 = undefined;
    const n = std.posix.read(fd, &buf) catch return;
    if (n < 11) return;
    if (buf[5] != 0xD0) return;

    var out_buf: [128]u8 = undefined;
    var out_len: usize = 0;

    const x224_len: usize = buf[4];
    if (x224_len >= 14) {
        const neg_offset: usize = 5 + x224_len - 8;
        if (neg_offset + 8 <= n and neg_offset >= 5) {
            const neg_type = buf[neg_offset];
            if (neg_type == 0x02) {
                const proto = buf[neg_offset + 4];
                const proto_name: []const u8 = if (proto & 0x02 != 0)
                    "NLA (CredSSP)"
                else if (proto & 0x01 != 0)
                    "TLS"
                else
                    "Standard RDP Security";
                const written = std.fmt.bufPrint(&out_buf, "Protocol: {s}", .{proto_name}) catch return;
                out_len = written.len;
            } else if (neg_type == 0x03) {
                const written = std.fmt.bufPrint(&out_buf, "Negotiation failed", .{}) catch return;
                out_len = written.len;
            }
        }
    }

    if (out_len == 0) {
        const written = std.fmt.bufPrint(&out_buf, "Microsoft Terminal Services", .{}) catch return;
        out_len = written.len;
    }

    hs.add("rdp-ntlm-info", out_buf[0..out_len]);
}
