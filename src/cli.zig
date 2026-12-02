const std = @import("std");

pub const ScanType = enum {
    syn,
    connect,
    fin,
    xmas,
    null_scan,
    ack,
    window,
    udp,
    protocol_scan,
    sctp_init,
    sctp_cookie_echo,
};

pub const TimingTemplate = enum(u3) {
    paranoid = 0,
    sneaky = 1,
    polite = 2,
    normal = 3,
    aggressive = 4,
    insane = 5,

    pub fn defaultRate(self: TimingTemplate) u64 {
        return switch (self) {
            .paranoid => 1,
            .sneaky => 10,
            .polite => 100,
            .normal => 1_000,
            .aggressive => 10_000,
            .insane => 100_000,
        };
    }
};

pub const OutputFormat = enum {
    json,
    xml,
    grepable,
    normal,
    ndjson,
    binary,
};

pub const OutputSpec = struct {
    format: OutputFormat,
    path: []const u8,
};

pub const PortRange = struct {
    start: u16,
    end: u16,
};

pub const ScanConfig = struct {
    scan_type: ScanType = .syn,
    targets: std.ArrayList([]const u8),
    target_file: ?[]const u8 = null,
    excludes: std.ArrayList([]const u8),
    exclude_file: ?[]const u8 = null,
    ports: std.ArrayList(PortRange),
    top_ports: ?u16 = null,
    rate: ?u64 = null,
    timing: TimingTemplate = .normal,
    max_retries: u8 = 2,
    outputs: std.ArrayList(OutputSpec),
    output_all_prefix: ?[]const u8 = null,
    banner_grab: bool = false,
    script_scan: bool = false,
    os_detect: bool = false,
    traceroute: bool = false,
    skip_discovery: bool = false,
    shard_id: ?u16 = null,
    shard_total: ?u16 = null,
    resume_file: ?[]const u8 = null,
    show_stats: bool = false,
    verbosity: u8 = 0,
    ipv6: bool = false,

    source_port: ?u16 = null,
    ttl: ?u8 = null,
    bad_checksum: bool = false,
    scan_delay_ms: ?u32 = null,
    decoys: std.ArrayList(u32),
    decoy_me_index: ?usize = null,
    data_length: ?u16 = null,
    fragment: bool = false,
    mtu: ?u16 = null,

    pub fn effectiveRate(self: *const ScanConfig) u64 {
        return self.rate orelse self.timing.defaultRate();
    }

    pub fn totalPorts(self: *const ScanConfig) u32 {
        if (self.ports.items.len == 0) {
            if (self.top_ports) |n| return @as(u32, n);
            return 1000;
        }
        var total: u32 = 0;
        for (self.ports.items) |r| {
            total += @as(u32, r.end - r.start) + 1;
        }
        return total;
    }

    pub fn deinit(self: *ScanConfig) void {
        self.targets.deinit();
        self.excludes.deinit();
        self.ports.deinit();
        self.outputs.deinit();
        self.decoys.deinit();
    }
};

pub const ParseError = error{
    MissingTarget,
    InvalidPort,
    InvalidShard,
    InvalidTimingTemplate,
    InvalidDecoy,
    InvalidMtu,
    UnknownFlag,
    MissingArgValue,
};

pub fn parse(allocator: std.mem.Allocator) (ParseError || std.mem.Allocator.Error)!ScanConfig {
    var config = ScanConfig{
        .targets = std.ArrayList([]const u8).init(allocator),
        .excludes = std.ArrayList([]const u8).init(allocator),
        .ports = std.ArrayList(PortRange).init(allocator),
        .outputs = std.ArrayList(OutputSpec).init(allocator),
        .decoys = std.ArrayList(u32).init(allocator),
    };
    errdefer config.deinit();

    var args = std.process.args();
    _ = args.skip();

    while (args.next()) |arg| {
        if (std.mem.eql(u8, arg, "-sS")) {
            config.scan_type = .syn;
        } else if (std.mem.eql(u8, arg, "-sT")) {
            config.scan_type = .connect;
        } else if (std.mem.eql(u8, arg, "-sU")) {
            config.scan_type = .udp;
        } else if (std.mem.eql(u8, arg, "-sF")) {
            config.scan_type = .fin;
        } else if (std.mem.eql(u8, arg, "-sX")) {
            config.scan_type = .xmas;
        } else if (std.mem.eql(u8, arg, "-sN")) {
            config.scan_type = .null_scan;
        } else if (std.mem.eql(u8, arg, "-sA")) {
            config.scan_type = .ack;
        } else if (std.mem.eql(u8, arg, "-sW")) {
            config.scan_type = .window;
        } else if (std.mem.eql(u8, arg, "-sO")) {
            config.scan_type = .protocol_scan;
        } else if (std.mem.eql(u8, arg, "-sY")) {
            config.scan_type = .sctp_init;
        } else if (std.mem.eql(u8, arg, "-sZ")) {
            config.scan_type = .sctp_cookie_echo;
        } else if (std.mem.eql(u8, arg, "-sV")) {
            config.banner_grab = true;
        } else if (std.mem.eql(u8, arg, "-sC")) {
            config.script_scan = true;
        } else if (std.mem.eql(u8, arg, "-O")) {
            config.os_detect = true;
        } else if (std.mem.eql(u8, arg, "--traceroute")) {
            config.traceroute = true;
        } else if (std.mem.eql(u8, arg, "-A")) {
            config.banner_grab = true;
            config.script_scan = true;
            config.os_detect = true;
            config.traceroute = true;
        } else if (std.mem.eql(u8, arg, "-Pn")) {
            config.skip_discovery = true;
        } else if (std.mem.eql(u8, arg, "-F")) {
            config.top_ports = 100;
        } else if (std.mem.eql(u8, arg, "-6")) {
            config.ipv6 = true;
        } else if (std.mem.eql(u8, arg, "--stats")) {
            config.show_stats = true;
        } else if (std.mem.eql(u8, arg, "-v")) {
            config.verbosity = @min(config.verbosity + 1, 3);
        } else if (std.mem.eql(u8, arg, "-vv")) {
            config.verbosity = 2;
        } else if (std.mem.eql(u8, arg, "-vvv")) {
            config.verbosity = 3;
        } else if (std.mem.eql(u8, arg, "-p")) {
            const val = args.next() orelse return ParseError.MissingArgValue;
            try parsePorts(&config.ports, val);
        } else if (std.mem.startsWith(u8, arg, "-p")) {
            try parsePorts(&config.ports, arg[2..]);
        } else if (std.mem.eql(u8, arg, "--top-ports")) {
            const val = args.next() orelse return ParseError.MissingArgValue;
            config.top_ports = std.fmt.parseInt(u16, val, 10) catch return ParseError.InvalidPort;
        } else if (std.mem.eql(u8, arg, "--rate")) {
            const val = args.next() orelse return ParseError.MissingArgValue;
            config.rate = std.fmt.parseInt(u64, val, 10) catch return ParseError.InvalidPort;
        } else if (std.mem.eql(u8, arg, "--max-retries")) {
            const val = args.next() orelse return ParseError.MissingArgValue;
            config.max_retries = std.fmt.parseInt(u8, val, 10) catch return ParseError.InvalidPort;
        } else if (arg.len == 3 and arg[0] == '-' and arg[1] == 'T') {
            const level = std.fmt.parseInt(u3, arg[2..3], 10) catch return ParseError.InvalidTimingTemplate;
            config.timing = @enumFromInt(level);
        } else if (std.mem.eql(u8, arg, "-iL")) {
            config.target_file = args.next() orelse return ParseError.MissingArgValue;
        } else if (std.mem.eql(u8, arg, "--exclude")) {
            const val = args.next() orelse return ParseError.MissingArgValue;
            try config.excludes.append(val);
        } else if (std.mem.eql(u8, arg, "--excludefile")) {
            config.exclude_file = args.next() orelse return ParseError.MissingArgValue;
        } else if (std.mem.eql(u8, arg, "--resume")) {
            config.resume_file = args.next() orelse return ParseError.MissingArgValue;
        } else if (std.mem.eql(u8, arg, "--shard")) {
            const val = args.next() orelse return ParseError.MissingArgValue;
            const slash = std.mem.indexOfScalar(u8, val, '/') orelse return ParseError.InvalidShard;
            config.shard_id = std.fmt.parseInt(u16, val[0..slash], 10) catch return ParseError.InvalidShard;
            config.shard_total = std.fmt.parseInt(u16, val[slash + 1 ..], 10) catch return ParseError.InvalidShard;
            if (config.shard_id.? < 1 or config.shard_id.? > config.shard_total.?) return ParseError.InvalidShard;
        } else if (std.mem.eql(u8, arg, "-oJ")) {
            const val = args.next() orelse return ParseError.MissingArgValue;
            try config.outputs.append(.{ .format = .json, .path = val });
        } else if (std.mem.eql(u8, arg, "-oX")) {
            const val = args.next() orelse return ParseError.MissingArgValue;
            try config.outputs.append(.{ .format = .xml, .path = val });
        } else if (std.mem.eql(u8, arg, "-oG")) {
            const val = args.next() orelse return ParseError.MissingArgValue;
            try config.outputs.append(.{ .format = .grepable, .path = val });
        } else if (std.mem.eql(u8, arg, "-oN")) {
            const val = args.next() orelse return ParseError.MissingArgValue;
            try config.outputs.append(.{ .format = .normal, .path = val });
        } else if (std.mem.eql(u8, arg, "-oB")) {
            const val = args.next() orelse return ParseError.MissingArgValue;
            try config.outputs.append(.{ .format = .binary, .path = val });
        } else if (std.mem.eql(u8, arg, "-oA")) {
            config.output_all_prefix = args.next() orelse return ParseError.MissingArgValue;
        } else if (std.mem.eql(u8, arg, "-g") or std.mem.eql(u8, arg, "--source-port")) {
            const val = args.next() orelse return ParseError.MissingArgValue;
            config.source_port = std.fmt.parseInt(u16, val, 10) catch return ParseError.InvalidPort;
        } else if (std.mem.eql(u8, arg, "--ttl")) {
            const val = args.next() orelse return ParseError.MissingArgValue;
            config.ttl = std.fmt.parseInt(u8, val, 10) catch return ParseError.InvalidPort;
        } else if (std.mem.eql(u8, arg, "--badsum")) {
            config.bad_checksum = true;
        } else if (std.mem.eql(u8, arg, "--scan-delay")) {
            const val = args.next() orelse return ParseError.MissingArgValue;
            config.scan_delay_ms = std.fmt.parseInt(u32, val, 10) catch return ParseError.InvalidPort;
        } else if (std.mem.eql(u8, arg, "-D")) {
            const val = args.next() orelse return ParseError.MissingArgValue;
            try parseDecoys(&config, val);
        } else if (std.mem.eql(u8, arg, "--data-length")) {
            const val = args.next() orelse return ParseError.MissingArgValue;
            config.data_length = std.fmt.parseInt(u16, val, 10) catch return ParseError.InvalidPort;
        } else if (std.mem.eql(u8, arg, "-f")) {
            config.fragment = true;
        } else if (std.mem.eql(u8, arg, "--mtu")) {
            const val = args.next() orelse return ParseError.MissingArgValue;
            const mtu_val = std.fmt.parseInt(u16, val, 10) catch return ParseError.InvalidMtu;
            if (mtu_val < 8 or mtu_val % 8 != 0) return ParseError.InvalidMtu;
            config.mtu = mtu_val;
            config.fragment = true;
        } else if (arg[0] == '-') {
            return ParseError.UnknownFlag;
        } else {
            try config.targets.append(arg);
        }
    }

    if (config.targets.items.len == 0 and config.target_file == null and config.resume_file == null) {
        return ParseError.MissingTarget;
    }

    if (config.scan_type == .protocol_scan) {
        if (config.ports.items.len == 0 and config.top_ports == null) {
            const common = [_]u16{ 1, 2, 6, 17, 41, 47, 50, 51, 58, 89, 103, 108, 132 };
            for (common) |p| {
                config.ports.append(.{ .start = p, .end = p }) catch return error.OutOfMemory;
            }
        }
    } else {
        if (config.ports.items.len == 0 and config.top_ports == null) {
            config.top_ports = 1000;
        }
    }

    return config;
}

fn parseDecoys(config: *ScanConfig, spec: []const u8) (ParseError || std.mem.Allocator.Error)!void {
    const target_mod = @import("target.zig");
    var it = std.mem.splitScalar(u8, spec, ',');
    while (it.next()) |token| {
        if (std.mem.eql(u8, token, "ME")) {
            config.decoy_me_index = config.decoys.items.len;
        } else {
            const ip = target_mod.parseIpv4(token) catch return ParseError.InvalidDecoy;
            try config.decoys.append(ip);
        }
    }
}

fn parsePorts(ports: *std.ArrayList(PortRange), spec: []const u8) ParseError!void {
    var it = std.mem.splitScalar(u8, spec, ',');
    while (it.next()) |token| {
        if (std.mem.indexOfScalar(u8, token, '-')) |dash| {
            const start = std.fmt.parseInt(u16, token[0..dash], 10) catch return ParseError.InvalidPort;
            const end = std.fmt.parseInt(u16, token[dash + 1 ..], 10) catch return ParseError.InvalidPort;
            if (start > end) return ParseError.InvalidPort;
            ports.append(.{ .start = start, .end = end }) catch return ParseError.InvalidPort;
        } else {
            const port = std.fmt.parseInt(u16, token, 10) catch return ParseError.InvalidPort;
            ports.append(.{ .start = port, .end = port }) catch return ParseError.InvalidPort;
        }
    }
}

pub fn printUsage(writer: anytype) void {
    writer.writeAll(
        \\Usage: ohmz [scan_type] [options] <target(s)>
        \\
        \\SCAN TYPES:
        \\  -sS             TCP SYN (default)
        \\  -sT             TCP Connect
        \\  -sU             UDP
        \\  -sO             IP Protocol scan
        \\  -sF/-sX/-sN     FIN / XMAS / NULL
        \\  -sA/-sW         ACK / Window
        \\  -sY             SCTP INIT
        \\  -sZ             SCTP COOKIE-ECHO
        \\
        \\PORTS:
        \\  -p <range>      Ports (e.g. -p 22,80,443 or -p 1-65535)
        \\                  For -sO: protocol numbers (e.g. -p 0-255)
        \\  -F              Fast scan (top 100 ports)
        \\  --top-ports <n> Most common N ports
        \\
        \\OUTPUT:
        \\  -oN <file>      Normal text output
        \\  -oX <file>      XML output
        \\  -oG <file>      Grepable output
        \\  -oJ <file>      JSON output
        \\  -oA <prefix>    All formats at once
        \\
        \\PERFORMANCE:
        \\  --rate <pps>    Packets per second
        \\  --max-retries <n> Retransmit probes N times (default: 2)
        \\  -T0 to -T5     Timing template
        \\
        \\DETECTION:
        \\  -sV             Service/version detection
        \\  -sC             Default script scanning
        \\  -O              OS fingerprinting
        \\  --traceroute    Trace hop path to target
        \\  -A              Aggressive (-sV -sC -O --traceroute)
        \\
        \\EVASION:
        \\  -g/--source-port <port>  Spoof source port
        \\  --ttl <value>            Set IP time-to-live
        \\  --badsum                 Send packets with bad TCP checksum
        \\  --scan-delay <ms>        Delay between probes (milliseconds)
        \\  -D <d1,d2,ME,...>        Decoy scan (ME = real IP position)
        \\  --data-length <bytes>    Pad packets with random data
        \\  -f                       Fragment packets (8-byte MTU)
        \\  --mtu <bytes>            Fragment with custom MTU (multiple of 8)
        \\
        \\OPTIONS:
        \\  -Pn             Skip host discovery
        \\  -iL <file>      Target list file
        \\  --exclude <t>   Exclude target
        \\  --shard <N/M>   Distributed sharding
        \\  --resume <file> Resume scan
        \\  --stats         Show real-time stats
        \\  -v/-vv/-vvv     Verbosity
        \\  -6              IPv6 mode
        \\
    ) catch {};
}
