const std = @import("std");
const common = @import("common.zig");

pub const meta = common.PluginMeta{
    .name = "ldap-rootdse",
    .ports = &.{ 389, 3268 },
};

pub fn run(ip: u32, port: u16, hs: *common.HostScripts) void {
    const fd = common.openSocket(ip, port) orelse return;
    defer std.posix.close(fd);

    const ldap_search = [_]u8{
        0x30, 0x25,
        0x02, 0x01,
        0x01, 0x63,
        0x20, 0x04,
        0x00, 0x0A,
        0x01, 0x00,
        0x0A, 0x01,
        0x00, 0x02,
        0x01, 0x00,
        0x02, 0x01,
        0x00, 0x01,
        0x01, 0x00,
        0x87, 0x0B,
        'o',  'b',
        'j',  'e',
        'c',  't',
        'C',  'l',
        'a',  's',
        's',  0x30,
        0x00,
    };
    _ = std.posix.write(fd, &ldap_search) catch return;

    var buf: [4096]u8 = undefined;
    const n = std.posix.read(fd, &buf) catch return;
    if (n < 10) return;

    const data = buf[0..n];

    var out_buf: [256]u8 = undefined;
    var out_len: usize = 0;

    if (common.findLdapString(data, "defaultNamingContext")) |val| {
        const written = std.fmt.bufPrint(&out_buf, "Domain: {s}", .{val}) catch return;
        out_len = written.len;
    } else if (common.findLdapString(data, "dnsHostName")) |val| {
        const written = std.fmt.bufPrint(&out_buf, "Host: {s}", .{val}) catch return;
        out_len = written.len;
    } else if (common.findLdapString(data, "domainFunctionality")) |val| {
        const written = std.fmt.bufPrint(&out_buf, "DomainFunc: {s}", .{val}) catch return;
        out_len = written.len;
    } else {
        for (data) |b| {
            if (b == 0x64) {
                hs.add("ldap-rootdse", "LDAP directory service");
                return;
            }
        }
        return;
    }

    if (out_len > 0) {
        hs.add("ldap-rootdse", out_buf[0..out_len]);
    }
}
