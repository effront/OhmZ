const std = @import("std");
const common = @import("common.zig");

pub const meta = common.PluginMeta{
    .name = "smb2-security-mode",
    .ports = &.{445},
};

pub fn run(ip: u32, port: u16, hs: *common.HostScripts) void {
    const fd = common.openSocket(ip, port) orelse return;
    defer std.posix.close(fd);

    var pkt: [128]u8 = .{0} ** 128;
    var pos: usize = 4;

    @memcpy(pkt[pos .. pos + 4], "\xfeSMB");
    pos += 4;
    std.mem.writeInt(u16, pkt[pos..][0..2], 64, .little);
    pos += 2;
    pos += 2;
    pos += 4;
    pos += 2;
    std.mem.writeInt(u16, pkt[pos..][0..2], 1, .little);
    pos += 2;
    pos += 4;
    pos += 4;
    pos += 8;
    pos += 4;
    pos += 4;
    pos += 8;
    pos += 16;

    std.mem.writeInt(u16, pkt[pos..][0..2], 36, .little);
    pos += 2;
    std.mem.writeInt(u16, pkt[pos..][0..2], 2, .little);
    pos += 2;
    pos += 2;
    pos += 2;
    pos += 4;
    pos += 16;
    pos += 8;
    std.mem.writeInt(u16, pkt[pos..][0..2], 0x0202, .little);
    pos += 2;
    std.mem.writeInt(u16, pkt[pos..][0..2], 0x0311, .little);
    pos += 2;

    const nb_len: u32 = @intCast(pos - 4);
    std.mem.writeInt(u32, pkt[0..4], nb_len, .big);
    pkt[0] = 0;

    _ = std.posix.write(fd, pkt[0..pos]) catch return;

    var buf: [512]u8 = undefined;
    const n = std.posix.read(fd, &buf) catch return;
    if (n < 72) return;
    if (!std.mem.eql(u8, buf[4..8], "\xfeSMB")) return;

    var out_buf: [128]u8 = undefined;
    var out_len: usize = 0;

    if (n >= 74) {
        const sec_mode = buf[70];
        const signing: []const u8 = if (sec_mode & 0x02 != 0)
            "signing enabled and required"
        else if (sec_mode & 0x01 != 0)
            "signing enabled"
        else
            "signing not required";

        const dialect = std.mem.readInt(u16, buf[72..74], .little);
        const dialect_str: []const u8 = switch (dialect) {
            0x0202 => "2.0.2",
            0x0210 => "2.1",
            0x0300 => "3.0",
            0x0302 => "3.0.2",
            0x0311 => "3.1.1",
            else => "unknown",
        };

        const written = std.fmt.bufPrint(&out_buf, "SMBv{s}: {s}", .{ dialect_str, signing }) catch return;
        out_len = written.len;
    }

    if (out_len > 0) {
        hs.add("smb2-security-mode", out_buf[0..out_len]);
    }
}
