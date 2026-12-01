const std = @import("std");
const rx_mod = @import("rx.zig");
const common = @import("plugins/common.zig");

pub const ScriptResult = common.ScriptResult;
pub const HostScripts = common.HostScripts;

const MAX_WORKERS: usize = 32;

const plugins = .{
    @import("plugins/http_title.zig"),
    @import("plugins/http_robots.zig"),
    @import("plugins/http_openapi.zig"),
    @import("plugins/http_docs.zig"),
    @import("plugins/http_404.zig"),
    @import("plugins/http_proxy.zig"),
    @import("plugins/ssh_hostkey.zig"),
    @import("plugins/smtp_commands.zig"),
    @import("plugins/mysql_info.zig"),
    @import("plugins/rdp_ntlm.zig"),
    @import("plugins/ssl_cert.zig"),
    @import("plugins/smb2_security.zig"),
    @import("plugins/ldap_rootdse.zig"),
    @import("plugins/xmpp_info.zig"),
    @import("plugins/socks_auth.zig"),
};

// ---------------------------------------------------------------------------
// Public API
// ---------------------------------------------------------------------------

pub fn runDefault(ip: u32, port: u16) HostScripts {
    return runScripts(ip, port, false);
}

pub fn runScripts(ip: u32, port: u16, extended: bool) HostScripts {
    var hs = HostScripts{};
    var port_known = false;

    inline for (plugins) |P| {
        var matched = false;
        inline for (P.meta.ports) |p| {
            if (p == port) matched = true;
        }
        if (matched) {
            port_known = true;
            if (!P.meta.extended or extended) {
                P.run(ip, port, &hs);
            }
        }
    }

    if (!port_known and extended) {
        inline for (plugins) |P| {
            if (P.meta.fallback_probe) {
                P.run(ip, port, &hs);
            }
        }
        if (hs.count > 0) {
            inline for (plugins) |P| {
                if (P.meta.fallback_secondary) {
                    P.run(ip, port, &hs);
                }
            }
        }
    }

    return hs;
}

pub fn runAll(
    ports: []const rx_mod.OpenPort,
    results: []HostScripts,
    num_workers: usize,
) void {
    runAllEx(ports, results, num_workers, false);
}

pub fn runAllEx(
    ports: []const rx_mod.OpenPort,
    results: []HostScripts,
    num_workers: usize,
    extended: bool,
) void {
    if (ports.len == 0) return;

    if (ports.len == 1 or num_workers <= 1) {
        for (ports, 0..) |p, i| {
            results[i] = runScripts(p.ip, p.port, extended);
        }
        return;
    }

    var next_idx = std.atomic.Value(usize).init(0);

    const Ctx = struct {
        ports: []const rx_mod.OpenPort,
        results: []HostScripts,
        next: *std.atomic.Value(usize),
        ext: bool,
    };

    var ctx = Ctx{
        .ports = ports,
        .results = results,
        .next = &next_idx,
        .ext = extended,
    };

    const actual = @min(num_workers, @min(ports.len, MAX_WORKERS));
    var threads: [MAX_WORKERS]?std.Thread = .{null} ** MAX_WORKERS;

    for (0..actual) |w| {
        threads[w] = std.Thread.spawn(.{}, struct {
            fn run(c: *Ctx) void {
                while (true) {
                    const i = c.next.fetchAdd(1, .monotonic);
                    if (i >= c.ports.len) break;
                    c.results[i] = runScripts(c.ports[i].ip, c.ports[i].port, c.ext);
                }
            }
        }.run, .{&ctx}) catch null;
    }

    for (&threads) |*t| {
        if (t.*) |handle| {
            handle.join();
            t.* = null;
        }
    }
}

// ---------------------------------------------------------------------------
// Tests
// ---------------------------------------------------------------------------

test "HostScripts - add and retrieve" {
    var hs = HostScripts{};
    try std.testing.expectEqual(@as(u8, 0), hs.count);

    hs.add("test-script", "test output");
    try std.testing.expectEqual(@as(u8, 1), hs.count);
    try std.testing.expectEqualStrings("test-script", hs.results[0].id());
    try std.testing.expectEqualStrings("test output", hs.results[0].output());
}

test "HostScripts - max 12 results" {
    var hs = HostScripts{};
    for (0..15) |_| {
        hs.add("s", "o");
    }
    try std.testing.expectEqual(@as(u8, 12), hs.count);
}

test "findCaseInsensitive - basic match" {
    const data = "Hello World";
    try std.testing.expectEqual(@as(?usize, 0), common.findCaseInsensitive(data, "hello"));
    try std.testing.expectEqual(@as(?usize, 6), common.findCaseInsensitive(data, "WORLD"));
    try std.testing.expectEqual(@as(?usize, null), common.findCaseInsensitive(data, "xyz"));
}

test "findCaseInsensitive - empty needle" {
    const data = "test";
    try std.testing.expectEqual(@as(?usize, 0), common.findCaseInsensitive(data, ""));
}

test "findTitle - extracts title" {
    const data = "HTTP/1.1 200 OK\r\n\r\n<html><title>My Page</title></html>";
    const title = common.findTitle(data);
    try std.testing.expect(title != null);
    try std.testing.expectEqualStrings("My Page", title.?);
}

test "findTitle - no title" {
    const data = "HTTP/1.1 200 OK\r\n\r\n<html><body>Hello</body></html>";
    try std.testing.expectEqual(@as(?[]const u8, null), common.findTitle(data));
}

test "findLdapString - finds attribute value" {
    const data = [_]u8{
        0x30, 0x20, 0x04, 0x15,
        'd',  'e',  'f',  'a',
        'u',  'l',  't',  'N',
        'a',  'm',  'i',  'n',
        'g',  'C',  'o',  'n',
        't',  'e',  'x',  't',
        0x00, 0x31, 0x0F, 0x04,
        0x0D, 'D',  'C',  '=',
        't',  'e',  's',  't',
        ',',  'D',  'C',  '=',
        'c',  'o',
    };

    const result = common.findLdapString(&data, "defaultNamingContext");
    try std.testing.expect(result != null);
    try std.testing.expect(result.?.len > 0);
}

test "findLdapString - not found" {
    const data = [_]u8{ 0x30, 0x05, 0x02, 0x01, 0x01, 0x04, 0x00 };
    const result = common.findLdapString(&data, "nonExistentAttr");
    try std.testing.expectEqual(@as(?[]const u8, null), result);
}

test "findLdapString - non-printable value skipped" {
    const data = [_]u8{
        'd',  'n',  's',  'H',  'o',  's', 't', 'N', 'a', 'm', 'e',
        0x04, 0x03, 0x01, 0x02, 0x03,
    };
    const result = common.findLdapString(&data, "dnsHostName");
    try std.testing.expectEqual(@as(?[]const u8, null), result);
}

test "formatIp - basic" {
    var buf: [16]u8 = undefined;
    const result = common.formatIp(&buf, 0xC0A80001);
    try std.testing.expectEqualStrings("192.168.0.1", result);
}

test "toLower - letters and non-letters" {
    try std.testing.expectEqual(@as(u8, 'a'), common.toLower('A'));
    try std.testing.expectEqual(@as(u8, 'z'), common.toLower('Z'));
    try std.testing.expectEqual(@as(u8, 'a'), common.toLower('a'));
    try std.testing.expectEqual(@as(u8, '1'), common.toLower('1'));
}
