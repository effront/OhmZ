const std = @import("std");
const common = @import("common.zig");
const tls_mod = @import("../tls.zig");

pub const meta = common.PluginMeta{
    .name = "ssl-cert",
    .ports = &.{ 443, 465, 636, 993, 995, 3269, 7443, 8443, 9091 },
};

pub fn run(ip: u32, port: u16, hs: *common.HostScripts) void {
    const tls_info = tls_mod.probe(ip, port);
    if (!tls_info.valid) return;

    var out_buf: [256]u8 = undefined;
    var out_len: usize = 0;

    const cn = tls_info.subjectCn();
    if (cn.len > 0) {
        const written = std.fmt.bufPrint(out_buf[out_len..], "CN={s}", .{cn}) catch return;
        out_len += written.len;
    }

    const san = tls_info.sans();
    if (san.len > 0) {
        const san_trunc = san[0..@min(san.len, 80)];
        const written = std.fmt.bufPrint(out_buf[out_len..], " SAN={s}", .{san_trunc}) catch return;
        out_len += written.len;
    }

    const issuer = tls_info.issuerCn();
    if (issuer.len > 0) {
        const written = std.fmt.bufPrint(out_buf[out_len..], " Issuer={s}", .{issuer}) catch return;
        out_len += written.len;
    }

    const expiry = tls_info.notAfter();
    if (expiry.len > 0) {
        const written = std.fmt.bufPrint(out_buf[out_len..], " Exp={s}", .{expiry}) catch return;
        out_len += written.len;
    }

    if (out_len > 0) {
        hs.add("ssl-cert", out_buf[0..out_len]);
    }
}
