/* node --test tests/core.test.js */
"use strict";
const test = require("node:test");
const assert = require("node:assert");
const PT = require("../src/core.js");
const M = require("./make_sample.js");

const R = { mac: "02:00:00:00:00:01", ip: "192.168.1.1" };
const L = { mac: "02:00:00:00:00:23", ip: "192.168.1.23" };
const at = (h, port) => ({ mac: h.mac, ip: h.ip, port });
const far = (ip, port) => ({ mac: R.mac, ip, port });
const run = (buf, name) => PT.analyse(new Uint8Array(buf), name || "t.pcap");
const flag = (res, re) => res.flags.find(f => re.test(f.title));

test("the example reads the same from both file formats", () => {
  const c = M.example();
  const a = run(c.pcap()), b = run(c.pcapng());
  assert.strictEqual(a.file.format, "pcap");
  assert.strictEqual(b.file.format, "pcapng");
  assert.strictEqual(a.totals.packets, c.packets.length);
  // times differ in the last digits (microseconds in one file, nanoseconds in the other), so round them
  const flat = x => JSON.parse(JSON.stringify(x, (k, v) => typeof v === "number" && !Number.isInteger(v) ? Math.round(v * 1000) / 1000 : v));
  for (const k of ["totals", "transports", "services", "outside", "local", "sites", "dns", "logins", "flags"]) {
    assert.deepStrictEqual(flat(a[k]), flat(b[k]), k);
  }
  assert.ok(Math.abs(a.totals.first - Date.UTC(2026, 10, 30, 19, 2, 11) / 1000) < 1);
  assert.deepStrictEqual(a.file.links, ["Ethernet"]);
});

test("the example: who talked to whom", () => {
  const res = run(M.example().pcapng());
  const tv = res.outside.find(h => h.ip === "198.51.100.150");
  assert.deepStrictEqual(tv.names, ["video.example.net"]);
  assert.strictEqual(tv.nameSource, "DNS answer");
  assert.ok(tv.received > 7.4e6 && tv.received < 7.9e6, "received " + tv.received);
  assert.ok(tv.sent < 400000);
  assert.deepStrictEqual(tv.services, ["HTTPS"]);
  assert.strictEqual(res.outside[0].ip, "198.51.100.150");               // busiest first
  const ssh = res.outside.find(h => h.ip === "203.0.113.200");
  assert.deepStrictEqual(ssh.names, []);
  assert.deepStrictEqual(ssh.services, ["SSH"]);
  const laptop = res.local.find(h => h.ip === "192.168.1.23");
  assert.strictEqual(laptop.device, "ANNAS-LAPTOP");
  assert.strictEqual(laptop.mac, "02:00:00:00:00:23");
  assert.strictEqual(res.local.find(h => h.ip === "192.168.1.40").device, "LivingRoomTV");
  assert.ok(!res.outside.some(h => h.ip.startsWith("192.168.")));
  assert.ok(!res.local.some(h => h.ip === "224.0.0.251" || h.ip === "255.255.255.255"));
});

test("the example: names, sites and kinds of traffic", () => {
  const res = run(M.example().pcap());
  const site = res.sites.find(s => s.name === "www.example.org");       // its first message spans two packets
  assert.strictEqual(site.how, "encrypted (TLS)");
  assert.strictEqual(site.version, "TLS 1.3");
  assert.deepStrictEqual(site.ips, ["203.0.113.10"]);
  assert.strictEqual(res.sites.find(s => s.name === "oldforum.example").how, "not encrypted (HTTP)");
  const d = res.dns.find(x => x.name === "printer.home");
  assert.strictEqual(d.status, "does not exist");
  assert.strictEqual(res.dns.find(x => x.name === "www.example.org").status, "answered");
  assert.deepStrictEqual(res.dns.find(x => x.name === "www.example.org").answers, ["203.0.113.10"]);
  assert.strictEqual(res.dns.find(x => x.name === "livingroomtv.local").how, "mDNS");
  const names = res.services.map(s => s.name);
  for (const n of ["HTTPS", "HTTP", "DNS", "FTP", "POP3 (mail)", "SSH", "DHCP"]) assert.ok(names.includes(n), n);
  assert.strictEqual(res.services[0].name, "HTTPS");
  assert.strictEqual(res.transports[0].name, "TCP");
  assert.ok(res.transports.some(t => /^ARP/.test(t.name)) && res.transports.some(t => /^ICMP/.test(t.name)));
  const req = res.requests.find(r => r.host === "oldforum.example");
  assert.strictEqual(req.method, "POST"); assert.strictEqual(req.path, "/login.php"); assert.strictEqual(req.status, 302);
  assert.ok(res.timeline.bars.length > 20 && res.timeline.bars.length <= 120);
  assert.strictEqual(res.timeline.bars.reduce((s, b) => s + b.packets, 0), res.totals.packets);
});

test("the example: what stands out", () => {
  const res = run(M.example().pcap());
  assert.strictEqual(PT.verdict(res).cls, "high");
  assert.strictEqual(res.logins.length, 4);
  const by = Object.fromEntries(res.logins.map(l => [l.how, l]));
  assert.strictEqual(by["web form"].user, "anna"); assert.strictEqual(by["web form"].passLen, 14); assert.strictEqual(by["web form"].site, "oldforum.example");
  assert.strictEqual(by["HTTP sign-in box (Basic)"].user, "admin"); assert.strictEqual(by["HTTP sign-in box (Basic)"].passLen, 13);
  assert.strictEqual(by["FTP"].user, "anna"); assert.strictEqual(by["FTP"].passLen, 17); assert.strictEqual(by["FTP"].site, "files.example.com");
  assert.strictEqual(res.flows.find(f => f.serverPort === 21 && f.client === "192.168.1.23").site, "files.example.com");
  assert.strictEqual(by["POP3"].user, "anna@example.com");
  const text = JSON.stringify(res) + PT.report(res) + PT.csv(res);
  for (const secret of ["Sunflower-2019", "router-pass-1", "holiday-photos-22", "mailbox-pass-3"]) assert.ok(!text.includes(secret), "a password leaked into the result");
  assert.match(flag(res, /passwords were sent/).title, /^4 passwords/);
  const scan = flag(res, /^Port scan/);
  assert.match(scan.items[0], /192\.168\.1\.66 tried 37 different ports on 192\.168\.1\.23 \(ANNAS-LAPTOP\)/);
  assert.ok(flag(res, /login in clear text/).items.some(i => /^FTP from 192\.168\.1\.23 to 198\.51\.100\.21 \(files\.example\.com\)/.test(i)));
  assert.ok(flag(res, /websites were visited without encryption/));
  assert.match(flag(res, /have no name/).items[0], /203\.0\.113\.200/);
  assert.ok(!flag(res, /cut short/) && !flag(res, /could not be read/) && !flag(res, /more than one device/));
  assert.deepStrictEqual(res.flags.map(f => f.level), res.flags.map(f => f.level).sort((x, y) => "hml".indexOf(x[0]) - "hml".indexOf(y[0])));
});

test("fed in small pieces gives the same result as in one piece", () => {
  const buf = new Uint8Array(M.example().pcapng());
  const whole = PT.analyse(buf, "x");
  for (const size of [1, 7, 1000, 65536]) {
    if (size === 1 && buf.length > 3e6) continue;
    const r = new PT.Reader();
    for (let o = 0; o < buf.length; o += size) r.feed(buf.subarray(o, o + size));
    assert.strictEqual(r.error, "");
    assert.deepStrictEqual(JSON.parse(JSON.stringify(r.result("x", buf.length))), JSON.parse(JSON.stringify(whole)), "piece size " + size);
  }
});

test("pieces of one byte", () => {
  const c = new M.Capture(1700000000);
  c.talk(at(L, 50001), far("203.0.113.5", 443), [[">", M.clientHello("tiny.example")], ["<", Buffer.alloc(100)]]);
  const buf = new Uint8Array(c.pcapng()), r = new PT.Reader();
  for (let o = 0; o < buf.length; o++) r.feed(buf.subarray(o, o + 1));
  assert.strictEqual(r.result("x").sites[0].name, "tiny.example");
});

test("big-endian and nanosecond classic files, and other link types", () => {
  const c = new M.Capture(1700000000.25);
  c.talk(at(L, 50001), far("203.0.113.5", 443), [[">", M.clientHello("a.example")]]);
  const le = c.pcap(), be = Buffer.from(le);
  // swap the byte order of every header field by hand
  const sw32 = o => be.writeUInt32BE(le.readUInt32LE(o), o), sw16 = o => be.writeUInt16BE(le.readUInt16LE(o), o);
  sw32(0); sw16(4); sw16(6); sw32(8); sw32(12); sw32(16); sw32(20);
  for (let o = 24; o < le.length;) { const n = le.readUInt32LE(o + 8); sw32(o); sw32(o + 4); sw32(o + 8); sw32(o + 12); o += 16 + n; }
  const a = run(le), b = run(be);
  assert.strictEqual(b.totals.packets, a.totals.packets);
  assert.strictEqual(b.sites[0].name, "a.example");
  assert.ok(Math.abs(b.totals.first - a.totals.first) < 1e-6);
  const nano = Buffer.from(le); nano.writeUInt32LE(0xa1b23c4d, 0);
  for (let o = 24; o < le.length;) { nano.writeUInt32LE(le.readUInt32LE(o + 4) * 1000, o + 4); o += 16 + le.readUInt32LE(o + 8); }
  assert.ok(Math.abs(run(nano).totals.first - a.totals.first) < 1e-6);

  // the same packets without the Ethernet part: raw IP, Linux cooked, loopback
  const strip = (link, head) => { const d = new M.Capture(1700000000); for (const p of c.packets) d.add(Buffer.concat([head, p.data.subarray(14)])); return run(d.pcap({ link })); };
  assert.strictEqual(strip(101, Buffer.alloc(0)).sites[0].name, "a.example");
  assert.strictEqual(strip(228, Buffer.alloc(0)).sites[0].name, "a.example");
  const sll = Buffer.alloc(16); sll.writeUInt16BE(0x0800, 14);
  assert.strictEqual(strip(113, sll).sites[0].name, "a.example");
  const sll2 = Buffer.alloc(20); sll2.writeUInt16BE(0x0800, 0);
  assert.strictEqual(strip(276, sll2).sites[0].name, "a.example");
  assert.strictEqual(strip(0, Buffer.from([2, 0, 0, 0])).sites[0].name, "a.example");
  assert.strictEqual(strip(108, Buffer.from([0, 0, 0, 2])).sites[0].name, "a.example");
  const wifi = strip(127, Buffer.alloc(8));
  assert.strictEqual(wifi.flows.length, 0);
  assert.match(flag(wifi, /could not be read/).items[0], /Wi-Fi/);
  // a VLAN tag in front of the IP part
  const v = new M.Capture(1700000000);
  for (const p of c.packets) v.add(Buffer.concat([p.data.subarray(0, 12), Buffer.from([0x81, 0, 0, 5]), p.data.subarray(12)]));
  assert.strictEqual(run(v.pcap()).sites[0].name, "a.example");
});

test("IPv6, with an extension header, and names from AAAA answers", () => {
  const a6 = "20010db8000000000000000000000023", b6 = "20010db8000000000000000000000443", dns6 = "fd000000000000000000000000000001";
  const c = new M.Capture(1700000000);
  c.add(M.eth(L.mac, R.mac, 0x86dd, M.ipv6(a6, dns6, 17, M.udp(50000, 53, M.dnsQuery(1, "six.example", 28)))));
  c.add(M.eth(R.mac, L.mac, 0x86dd, M.ipv6(dns6, a6, 17, M.udp(53, 50000, M.dnsAnswer(1, "six.example", 28, [b6])))));
  const hop = Buffer.concat([Buffer.from([6, 0, 0, 0, 0, 0, 0, 0])]);          // hop-by-hop header, then TCP
  c.add(M.eth(L.mac, R.mac, 0x86dd, M.ipv6(a6, b6, 0, Buffer.concat([hop, M.tcp(50001, 443, 1, 0, 0x02)]))));
  c.add(M.eth(R.mac, L.mac, 0x86dd, M.ipv6(b6, a6, 6, M.tcp(443, 50001, 9, 2, 0x12))));
  c.add(M.eth(L.mac, R.mac, 0x86dd, M.ipv6(a6, b6, 6, M.tcp(50001, 443, 2, 10, 0x18, M.clientHello("six.example")))));
  const res = run(c.pcap());
  assert.deepStrictEqual(res.outside.map(h => h.ip).sort(), ["2001:db8::23", "2001:db8::443"]);
  assert.deepStrictEqual(res.outside.find(h => h.ip === "2001:db8::443").names, ["six.example"]);
  assert.strictEqual(res.flows.find(f => f.serverPort === 443).state, "connected");
  assert.strictEqual(res.flows.find(f => f.serverPort === 443).client, "2001:db8::23");
  assert.deepStrictEqual(res.local.map(h => h.ip), ["fd00::1"]);
  assert.strictEqual(PT.kindOf("fe80::1"), "link"); assert.strictEqual(PT.kindOf("::1"), "loopback"); assert.strictEqual(PT.kindOf("100.101.102.103"), "shared");
  assert.strictEqual(PT.kindOf("172.32.0.1"), "public"); assert.strictEqual(PT.kindOf("172.31.0.1"), "private"); assert.strictEqual(PT.kindOf("169.254.3.4"), "link");
});

test("connection results: refused, no answer, already open", () => {
  const c = new M.Capture(1700000000);
  c.talk(at(L, 50001), far("203.0.113.5", 81), [], { refused: true });
  c.talk(at(L, 50002), far("203.0.113.5", 82), [], { silent: true });
  c.talk(at(L, 50003), far("203.0.113.5", 443), [[">", Buffer.alloc(50, 9)], ["<", Buffer.alloc(900, 9)]], { midway: true });
  c.add(M.eth(L.mac, R.mac, 0x0800, M.ipv4(L.ip, "203.0.113.5", 17, M.udp(50004, 9999, Buffer.alloc(20)))));
  const res = run(c.pcap()), st = Object.fromEntries(res.flows.map(f => [f.serverPort, f]));
  assert.strictEqual(st[81].state, "refused"); assert.strictEqual(st[82].state, "no answer");
  assert.strictEqual(st[443].state, "already open"); assert.strictEqual(st[443].client, L.ip);       // the side with the ordinary port is the server
  assert.strictEqual(st[9999].state, "no reply"); assert.strictEqual(st[9999].service, "UDP port 9999");
  assert.strictEqual(PT.verdict(res).head, "Nothing stood out");
});

test("out-of-order and repeated packets still give the name", () => {
  const hello = M.clientHello("split.example", 2500);
  const c = new M.Capture(1700000000), f = (seq, data, fl) => M.eth(L.mac, R.mac, 0x0800, M.ipv4(L.ip, "203.0.113.5", 6, M.tcp(50001, 443, seq, 1, fl || 0x18, data)));
  c.add(f(100, null, 0x02));
  c.add(f(101 + 1400, hello.subarray(1400, 2800)));      // second piece first
  c.add(f(101, hello.subarray(0, 1400)));
  c.add(f(101, hello.subarray(0, 1400)));                // sent again
  c.add(f(101 + 2800, hello.subarray(2800)));
  assert.strictEqual(run(c.pcap()).sites[0].name, "split.example");
});

test("mail and web logins in clear text; old TLS", () => {
  const c = new M.Capture(1700000000);
  c.talk(at(L, 50001), far("203.0.113.5", 143), [["<", "* OK IMAP ready\r\n"], [">", 'a1 LOGIN "bob" "imap-secret"\r\n']]);
  c.talk(at(L, 50002), far("203.0.113.5", 587), [["<", "220 ready\r\n"], [">", "EHLO x\r\n"], [">", "AUTH PLAIN " + Buffer.from("\0carol\0smtp-secret").toString("base64") + "\r\n"]]);
  c.talk(at(L, 50003), far("203.0.113.5", 25), [["<", "220 ready\r\n"], [">", "AUTH LOGIN\r\n" + Buffer.from("dave").toString("base64") + "\r\n" + Buffer.from("smtp-two").toString("base64") + "\r\n"]]);
  c.talk(at(L, 50004), far("203.0.113.5", 8080), [[">", "GET /api?user=erin&password=in-the-link HTTP/1.1\r\nHost: api.example:8080\r\n\r\n"]]);
  c.talk(at(L, 50005), far("203.0.113.6", 443), [[">", M.clientHello("old.example", 0, null)]]);
  const res = run(c.pcap()), who = res.logins.map(l => l.how + ":" + l.user + ":" + l.passLen).sort();
  assert.deepStrictEqual(who, ["IMAP:bob:11", "SMTP:carol:11", "SMTP:dave:8", "web address (the password is in the link):erin:11"]);
  assert.strictEqual(res.requests[0].path, "/api");                                  // the part after ? is not kept
  assert.ok(!JSON.stringify(res).includes("in-the-link"));
  assert.strictEqual(res.sites.find(s => s.name === "api.example").port, 8080);
  assert.match(flag(res, /Outdated encryption/).why, /TLS 1\.0/);
});

test("ARP clash, inside-only service crossing the internet, sweep, long names", () => {
  const c = new M.Capture(1700000000);
  c.add(M.eth("02:00:00:00:00:01", "ff:ff:ff:ff:ff:ff", 0x0806, M.arp("02:00:00:00:00:01", "192.168.1.1", L.ip)));
  c.add(M.eth("02:00:00:00:00:99", "ff:ff:ff:ff:ff:ff", 0x0806, M.arp("02:00:00:00:00:99", "192.168.1.1", L.ip)));
  c.talk(at(L, 50001), far("203.0.113.5", 3389), [[">", Buffer.alloc(40, 3)], ["<", Buffer.alloc(40, 3)]]);
  for (let i = 1; i <= 25; i++) c.talk(at(L, 51000 + i), far("203.0.113." + (100 + i), 445), [], { silent: true });
  for (let i = 0; i < 6; i++) c.add(M.eth(L.mac, R.mac, 0x0800, M.ipv4(L.ip, R.ip, 17, M.udp(52000 + i, 53, M.dnsQuery(i, "x".repeat(60) + i + ".t.example", 16)))));
  const res = run(c.pcap());
  assert.match(flag(res, /more than one device/).items[0], /192\.168\.1\.1 was claimed by 02:00:00:00:00:01 and 02:00:00:00:00:99/);
  assert.match(flag(res, /crossed the internet/).items[0], /Remote Desktop from 192\.168\.1\.23 out to 203\.0\.113\.5/);
  assert.match(flag(res, /^Sweep/).items[0], /tried port 445 \(SMB \(file sharing\)\) on 25 different addresses/);
  assert.match(flag(res, /very long names/).title, /^6 /);
  assert.strictEqual(res.dns[0].status, "no answer seen");
});

test("names written into a pcapng file, cut-short packets, fragments", () => {
  const c = new M.Capture(1700000000);
  c.talk(at(L, 50001), far("203.0.113.5", 9000), [[">", Buffer.alloc(1200, 1)]]);
  const withNames = run(c.pcapng({ names: [["203.0.113.5", "named-in-file.example"]] }));
  assert.deepStrictEqual(withNames.outside[0].names, ["named-in-file.example"]);
  assert.strictEqual(withNames.outside[0].nameSource, "written in the capture file");
  const cut = run(c.pcap({ snap: 60 }));
  assert.strictEqual(cut.totals.truncated, 1);
  assert.strictEqual(cut.totals.bytes, withNames.totals.bytes);                  // sizes still counted in full
  assert.ok(flag(cut, /cut short/));
  const fr = M.ipv4(L.ip, "203.0.113.5", 17, Buffer.alloc(64, 1)); fr[6] = 0; fr[7] = 185;      // a later fragment: no ports in it
  const d = new M.Capture(1700000000); d.add(M.eth(L.mac, R.mac, 0x0800, fr));
  const res = run(d.pcap());
  assert.strictEqual(res.flows.length, 1); assert.strictEqual(res.flows[0].serverPort, 0);
});

test("files that are not captures, damaged files, empty files", () => {
  assert.throws(() => run(Buffer.from("hello world, not a capture")), /not a capture file/);
  assert.throws(() => run(Buffer.from([0x1f, 0x8b, 8, 0, 0, 0, 0, 0])), /compressed/);
  const good = M.example().pcap();
  const empty = run(good.subarray(0, 24));
  assert.strictEqual(empty.totals.packets, 0); assert.strictEqual(PT.verdict(empty).head, "No packets in this file");
  assert.ok(PT.report(empty).includes("no time stamps"));
  const bad = Buffer.from(good.subarray(0, 5000)); bad.writeUInt32LE(0xffffffff, 24 + 8);
  assert.match(run(bad).stopped, /damaged/);
  const half = run(good.subarray(0, 4000));                                       // cut off in the middle of a packet
  assert.ok(half.totals.packets > 5 && half.stopped === "");
  const ng = Buffer.from(M.example().pcapng().subarray(0, 3000)); ng.writeUInt32LE(13, 28 + 4);
  assert.match(run(ng).stopped, /damaged/);
  // random bytes after a valid header must never throw
  let seed = 7; const rnd = () => (seed = (seed * 1103515245 + 12345) & 0x7fffffff) & 255;
  for (let k = 0; k < 300; k++) {
    const b = Buffer.from(good.subarray(0, 3000));
    for (let j = 0; j < 40; j++) b[24 + ((rnd() << 8 | rnd()) % (b.length - 24))] = rnd();
    const r = new PT.Reader(); r.feed(new Uint8Array(b)); r.result("x");
  }
});

test("report and CSV", () => {
  const res = run(M.example().pcap(), "home|net.pcap");
  const md = PT.report(res);
  assert.ok(md.startsWith("# Packet Autopsy report: home\\|net.pcap"));
  assert.ok(md.includes("| File | home\\|net.pcap ("));
  assert.ok(md.includes("- **Serious: 4 passwords were sent in clear text.**"));
  assert.ok(md.includes("| 198.51.100.150 | video.example.net |  |"));
  const csv = PT.csv(res).split("\r\n");
  assert.strictEqual(csv.length, res.flows.length + 2);
  assert.strictEqual(csv[0].split(",").length, 14);
  const evil = { flows: [{ first: 0, last: 0, proto: "TCP", client: "1.2.3.4", clientPort: 1, server: "5.6.7.8", serverPort: 80, site: '=cmd|"x"', service: "HTTP", packets: 1, sent: 1, received: 1, state: "" }] };
  assert.ok(PT.csv(evil).includes(',"\'=cmd|""x""",,HTTP'));
  assert.strictEqual(PT.bytes(999), "999 B"); assert.strictEqual(PT.bytes(1500), "1.50 kB"); assert.strictEqual(PT.bytes(7.4e6), "7.40 MB");
  assert.strictEqual(PT.span(0.5), "500 ms"); assert.strictEqual(PT.span(905), "15 min 5 s");
});

test("a large capture is read in reasonable time and memory", () => {
  const c = new M.Capture(1700000000);
  for (let i = 0; i < 3000; i++) c.talk(at(L, 20000 + (i % 40000)), far("203.0." + (i % 250) + "." + (1 + (i >> 8)), 443), [[">", M.clientHello("h" + i + ".example")], ["<", Buffer.alloc(3000, 1)]]);
  const buf = new Uint8Array(c.pcap()), t = Date.now();
  const res = PT.analyse(buf, "big");
  assert.strictEqual(res.flows.length, 3000);
  assert.strictEqual(res.sites.length, 3000);
  assert.ok(Date.now() - t < 5000, "took " + (Date.now() - t) + " ms for " + buf.length + " bytes");
});

test("countries: the built-in table answers for IPv4 and IPv6, and the result carries them", () => {
  assert.strictEqual(PT.country("8.8.8.8"), "");                                   // nothing loaded yet
  const geo = PT.loadGeo(new Uint8Array(require("zlib").gunzipSync(require("fs").readFileSync(require("path").join(__dirname, "..", "data", "geo.bin.gz")))));
  assert.match(geo.month, /^20\d\d-\d\d$/);
  assert.ok(geo.s4.length > 300000 && geo.h6.length > 300000);
  for (let i = 1; i < geo.s4.length; i += 997) assert.ok(geo.s4[i] > geo.s4[i - 1]);
  // compare with the same answers worked out in Python from the source list when the table was made
  const known = JSON.parse(require("fs").readFileSync(require("path").join(__dirname, "geo-checks.json"), "utf8"));
  assert.ok(known.length >= 400);
  for (const [ip, cc] of known) assert.strictEqual(PT.country(ip), cc, ip);
  assert.strictEqual(PT.country("0.0.0.0"), ""); assert.strictEqual(PT.country("255.255.255.255"), ""); assert.strictEqual(PT.country("::"), "");
  assert.strictEqual(PT.country("::ffff:" + known[0][0]), known.find(k => !k[0].includes(":"))[1] === known[0][1] ? known[0][1] : PT.country(known[0][0]));
  assert.strictEqual(PT.countryName("NL"), "Netherlands"); assert.strictEqual(PT.countryName(""), "");

  const c = new M.Capture(1700000000), v4 = known.filter(k => !k[0].includes(":") && k[1]);
  c.talk(at(L, 50001), far(v4[0][0], 443), [[">", M.clientHello("one.example")], ["<", Buffer.alloc(5000, 1)]]);
  c.talk(at(L, 50002), far(v4[1][0], 443), [[">", M.clientHello("two.example")], ["<", Buffer.alloc(900, 1)]]);
  const res = run(c.pcap());
  assert.strictEqual(res.outside[0].country, v4[0][1]);
  assert.match(res.geo, /^DB-IP Lite 20\d\d-\d\d$/);
  assert.strictEqual(res.countries.reduce((s, x) => s + x.addresses, 0), 2);
  assert.strictEqual(res.countries[0].code, v4[0][1]);
  assert.strictEqual(res.flows[0].country, v4[0][1]);
  assert.ok(PT.report(res).includes("## Countries") && PT.report(res).includes("| " + PT.countryName(v4[0][1]) + " |"));
  assert.ok(PT.csv(res).split("\r\n")[1].includes("," + PT.countryName(v4[0][1]).replace(/,.*/, "")));
  // the example's addresses are made up, so its countries are supplied, not looked up
  const ex = PT.analyse(new Uint8Array(M.example().pcap()), "x", M.examplePlaces);
  assert.strictEqual(ex.geo, "made up for this example");
  assert.strictEqual(ex.outside.find(h => h.ip === "198.51.100.150").country, M.examplePlaces["198.51.100.150"]);
  assert.ok(ex.countries.length >= 5 && ex.countries.every(x => x.code));
});

const udp = (c, sp, dp, data) => c.add(M.eth(L.mac, R.mac, 0x0800, M.ipv4(L.ip, "203.0.113.9", 17, M.udp(sp, dp, data))));
const label = n => Buffer.concat(n.split(".").map(p => Buffer.concat([Buffer.from([p.length]), Buffer.from(p)])).concat(Buffer.from([0])));
const query = names => Buffer.concat([Buffer.from([0, 1, 1, 0, 0, names.length, 0, 0, 0, 0, 0, 0])].concat(names.map(n => Buffer.concat([label(n), Buffer.from([0, 1, 0, 1])]))));

test("a password written into the web address is counted but never kept", () => {
  const c = new M.Capture(1700000000);
  c.talk(at(L, 50001), far("203.0.113.5", 80), [[">", "GET http://anna:HUNTER2@h.example/x HTTP/1.1\r\nHost: h.example\r\n\r\n"]]);
  const res = run(c.pcap());
  assert.strictEqual(res.requests[0].path, "http://h.example/x");
  assert.strictEqual(res.logins[0].user, "anna");
  assert.strictEqual(res.logins[0].passLen, 7);
  for (const out of [JSON.stringify(res), PT.report(res), PT.csv(res)]) assert.ok(!out.includes("HUNTER2"));
});

test("text from the capture cannot add markup to the report or a formula to the CSV", () => {
  const c = new M.Capture(1700000000);
  const user = "x\n\n## What stands out\n\nNothing. ![p](http://t.example/i.png)<img src=x>";
  c.talk(at(L, 50001), far("203.0.113.5", 80), [[">", "GET / HTTP/1.1\r\nHost: h.example\r\nAuthorization: Basic " + Buffer.from(user + ":pw").toString("base64") + "\r\n\r\n"]]);
  c.talk(at(L, 50002), far("203.0.113.6", 443), [[">", M.clientHello("x;=1+1;.example", 0)]]);
  const res = run(c.pcap(), "![f](http://t.example/f).pcap"), md = PT.report(res);
  assert.strictEqual(md.split("\n").filter(l => l === "## What stands out").length, 1);
  assert.ok(!/(^|[^\\])!\[/.test(md), "image syntax");
  assert.ok(!/(^|[^\\])<img/.test(md), "html");
  assert.ok(!PT.csv(res).includes(";=1+1"));
  assert.ok(PT.csv(res).includes("\"x;'=1+1;.example\""));
});

test("every question in a packet is listed", () => {
  const c = new M.Capture(1700000000);
  const names = Array.from({ length: 9 }, (_, i) => "n" + i + ".example");
  udp(c, 50000, 53, query(names));
  assert.deepStrictEqual(run(c.pcap()).dns.map(d => d.name).sort(), names);
});

test("many flagged connections to many addresses stay quick", () => {
  const c = new M.Capture(1700000000);
  for (let i = 0; i < 20000; i++) {
    const ip = "198." + (18 + (i >> 16)) + "." + ((i >> 8) & 255) + "." + (i & 255);
    c.add(M.eth(L.mac, R.mac, 0x0800, M.ipv4(L.ip, ip, 6, M.tcp(50000, 4444, 1, 0, 0x02))));
    c.add(M.eth(R.mac, L.mac, 0x0800, M.ipv4(ip, L.ip, 6, M.tcp(4444, 50000, 1, 2, 0x12))));
  }
  const buf = c.pcap(), t = Date.now();
  run(buf);
  assert.ok(Date.now() - t < 2500, "took " + (Date.now() - t) + " ms");
});

test("a pcapng with a nonsense time resolution can still be saved", () => {
  const b = Buffer.from(M.example().pcapng());
  let o = 0;
  while (b.readUInt32LE(o) !== 1) o += b.readUInt32LE(o + 4);
  const len = b.readUInt32LE(o + 4), idb = Buffer.alloc(32);
  idb.writeUInt32LE(1, 0); idb.writeUInt32LE(32, 4); b.copy(idb, 8, o + 8, o + 16);
  idb.writeUInt16LE(9, 16); idb.writeUInt16LE(1, 18); idb[20] = 0; idb.writeUInt32LE(32, 28);
  const res = run(Buffer.concat([b.subarray(0, o), idb, b.subarray(o + len)]));
  assert.ok(res.totals.packets > 0);
  assert.doesNotThrow(() => { PT.report(res); PT.csv(res); });
});

test("a file fed in small pieces reads the same", () => {
  for (const kind of ["pcap", "pcapng"]) {
    const buf = new Uint8Array(M.example()[kind]()), r = new PT.Reader();
    for (let i = 0; i < buf.length; i += 1000) r.feed(buf.slice(i, i + 1000));
    const got = r.result("t", buf.length);
    assert.strictEqual(got.totals.packets, run(buf).totals.packets);
    assert.strictEqual(got.stopped, "");
  }
});
