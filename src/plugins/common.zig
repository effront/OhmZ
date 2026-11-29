const std = @import("std");

const SO_RCVTIMEO = 20;
const SO_SNDTIMEO = 21;
pub const IO_TIMEOUT_SECS: isize = 3;

pub const PluginMeta = struct {
    name: []const u8,
    ports: []const u16,
    extended: bool = false,
    fallback_probe: bool = false,
    fallback_secondary: bool = false,
};

pub const ScriptResult = struct {
    id_buf: [32]u8 = .{0} ** 32,
    id_len: u8 = 0,
    output_buf: [256]u8 = .{0} ** 256,
    output_len: u16 = 0,

    pub fn id(self: *const ScriptResult) []const u8 {
        return self.id_buf[0..self.id_len];
    }

    pub fn output(self: *const ScriptResult) []const u8 {
        return self.output_buf[0..self.output_len];
    }

    pub fn setId(self: *ScriptResult, text: []const u8) void {
        const len: u8 = @intCast(@min(text.len, self.id_buf.len));
        @memcpy(self.id_buf[0..len], text[0..len]);
        self.id_len = len;
    }

    pub fn setOutput(self: *ScriptResult, text: []const u8) void {
        const len: u16 = @intCast(@min(text.len, self.output_buf.len));
        @memcpy(self.output_buf[0..len], text[0..len]);
        self.output_len = len;
    }
};

pub const HostScripts = struct {
    results: [12]ScriptResult = .{ScriptResult{}} ** 12,
    count: u8 = 0,

    pub fn add(self: *HostScripts, script_id: []const u8, output_text: []const u8) void {
        if (self.count >= 12) return;
        self.results[self.count].setId(script_id);
        self.results[self.count].setOutput(output_text);
        self.count += 1;
    }
};

// ---------------------------------------------------------------------------
// Socket helpers
// ---------------------------------------------------------------------------

pub fn openSocket(ip: u32, port: u16) ?std.posix.fd_t {
    const fd = std.posix.socket(std.posix.AF.INET, std.posix.SOCK.STREAM, 0) catch return null;
    setTimeout(fd);

    var dest = std.posix.sockaddr.in{
        .family = std.posix.AF.INET,
        .port = std.mem.nativeToBig(u16, port),
        .addr = std.mem.nativeToBig(u32, ip),
    };
    std.posix.connect(fd, @ptrCast(&dest), @sizeOf(std.posix.sockaddr.in)) catch {
        std.posix.close(fd);
        return null;
    };

    return fd;
}

fn setTimeout(fd: std.posix.fd_t) void {
    const Timeval = extern struct { sec: isize, usec: isize };
    const tv = Timeval{ .sec = IO_TIMEOUT_SECS, .usec = 0 };
    const bytes = std.mem.asBytes(&tv);
    std.posix.setsockopt(fd, std.posix.SOL.SOCKET, SO_RCVTIMEO, bytes) catch {};
    std.posix.setsockopt(fd, std.posix.SOL.SOCKET, SO_SNDTIMEO, bytes) catch {};
}

pub fn formatIp(buf: []u8, ip: u32) []const u8 {
    const b = [4]u8{
        @intCast((ip >> 24) & 0xFF),
        @intCast((ip >> 16) & 0xFF),
        @intCast((ip >> 8) & 0xFF),
        @intCast(ip & 0xFF),
    };
    return std.fmt.bufPrint(buf, "{d}.{d}.{d}.{d}", .{ b[0], b[1], b[2], b[3] }) catch "?.?.?.?";
}

pub fn readAll(fd: std.posix.fd_t, buf: []u8) usize {
    var total: usize = 0;
    while (total < buf.len) {
        const n = std.posix.read(fd, buf[total..]) catch break;
        if (n == 0) break;
        total += n;
    }
    return total;
}

// ---------------------------------------------------------------------------
// String helpers
// ---------------------------------------------------------------------------

pub fn findCaseInsensitive(haystack: []const u8, needle: []const u8) ?usize {
    if (needle.len > haystack.len) return null;
    const end = haystack.len - needle.len + 1;
    var i: usize = 0;
    while (i < end) : (i += 1) {
        var matched = true;
        for (needle, 0..) |nc, j| {
            if (toLower(haystack[i + j]) != toLower(nc)) {
                matched = false;
                break;
            }
        }
        if (matched) return i;
    }
    return null;
}

pub fn toLower(c: u8) u8 {
    if (c >= 'A' and c <= 'Z') return c + 32;
    return c;
}

pub fn findTitle(data: []const u8) ?[]const u8 {
    const open_tag = findCaseInsensitive(data, "<title>") orelse return null;
    const after = open_tag + 7;
    if (after >= data.len) return null;
    const close_tag = findCaseInsensitive(data[after..], "</title>") orelse return null;
    const raw = data[after .. after + close_tag];
    const trimmed = std.mem.trim(u8, raw, " \t\r\n");
    if (trimmed.len == 0) return null;
    return trimmed;
}

pub fn findJsonStringValue(data: []const u8, key_with_quote: []const u8) ?[]const u8 {
    const key_pos = std.mem.indexOf(u8, data, key_with_quote) orelse return null;
    var pos = key_pos + key_with_quote.len;
    while (pos < data.len and (data[pos] == ':' or data[pos] == ' ' or data[pos] == '"')) : (pos += 1) {}
    if (pos == 0) return null;
    pos -= 1;
    if (pos >= data.len or data[pos] != '"') return null;
    pos += 1;
    const end_pos = std.mem.indexOfScalarPos(u8, data, pos, '"') orelse return null;
    if (end_pos <= pos) return null;
    return data[pos..end_pos];
}

pub fn findLdapString(data: []const u8, attr_name: []const u8) ?[]const u8 {
    const pos = findCaseInsensitive(data, attr_name) orelse return null;
    var search_start = pos + attr_name.len;

    while (search_start + 2 < data.len) : (search_start += 1) {
        if (data[search_start] == 0x04) {
            const vlen: usize = data[search_start + 1];
            if (vlen > 0 and vlen < 128 and search_start + 2 + vlen <= data.len) {
                const val = data[search_start + 2 .. search_start + 2 + vlen];
                var printable = true;
                for (val) |c| {
                    if (c < 0x20 or c > 0x7E) {
                        printable = false;
                        break;
                    }
                }
                if (printable and val.len > 0) return val;
            }
        }
    }
    return null;
}

pub fn findLastLineStart(data: []const u8) usize {
    if (data.len < 2) return 0;
    var i: usize = data.len - 2;
    while (i > 0) : (i -= 1) {
        if (data[i] == '\n') return i + 1;
    }
    return 0;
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
    try std.testing.expectEqual(@as(?usize, 0), findCaseInsensitive(data, "hello"));
    try std.testing.expectEqual(@as(?usize, 6), findCaseInsensitive(data, "WORLD"));
    try std.testing.expectEqual(@as(?usize, null), findCaseInsensitive(data, "xyz"));
}

test "findCaseInsensitive - empty needle" {
    const data = "test";
    try std.testing.expectEqual(@as(?usize, 0), findCaseInsensitive(data, ""));
}

test "findTitle - extracts title" {
    const data = "HTTP/1.1 200 OK\r\n\r\n<html><title>My Page</title></html>";
    const title = findTitle(data);
    try std.testing.expect(title != null);
    try std.testing.expectEqualStrings("My Page", title.?);
}

test "findTitle - no title" {
    const data = "HTTP/1.1 200 OK\r\n\r\n<html><body>Hello</body></html>";
    try std.testing.expectEqual(@as(?[]const u8, null), findTitle(data));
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

    const result = findLdapString(&data, "defaultNamingContext");
    try std.testing.expect(result != null);
    try std.testing.expect(result.?.len > 0);
}

test "findLdapString - not found" {
    const data = [_]u8{ 0x30, 0x05, 0x02, 0x01, 0x01, 0x04, 0x00 };
    const result = findLdapString(&data, "nonExistentAttr");
    try std.testing.expectEqual(@as(?[]const u8, null), result);
}

test "findLdapString - non-printable value skipped" {
    const data = [_]u8{
        'd',  'n',  's',  'H',  'o',  's', 't', 'N', 'a', 'm', 'e',
        0x04, 0x03, 0x01, 0x02, 0x03,
    };
    const result = findLdapString(&data, "dnsHostName");
    try std.testing.expectEqual(@as(?[]const u8, null), result);
}

test "formatIp - basic" {
    var buf: [16]u8 = undefined;
    const result = formatIp(&buf, 0xC0A80001);
    try std.testing.expectEqualStrings("192.168.0.1", result);
}

test "toLower - letters and non-letters" {
    try std.testing.expectEqual(@as(u8, 'a'), toLower('A'));
    try std.testing.expectEqual(@as(u8, 'z'), toLower('Z'));
    try std.testing.expectEqual(@as(u8, 'a'), toLower('a'));
    try std.testing.expectEqual(@as(u8, '1'), toLower('1'));
}
