/* Builds made-up capture files for the tests and for the Example button.
   Every address, name and password in here is invented. Outside addresses come from the ranges
   reserved for documentation (192.0.2.x, 198.51.100.x, 203.0.113.x).

     node tests/make_sample.js        writes tests/samples/example.pcapng (build.py runs this when the file is missing)
*/
"use strict";
const fs = require("fs");
const path = require("path");

const ip4 = s => Buffer.from(s.split(".").map(Number));
const macB = s => Buffer.from(s.split(":").map(x => parseInt(x, 16)));
const u16 = n => { const b = Buffer.alloc(2); b.writeUInt16BE(n); return b; };
const u32 = n => { const b = Buffer.alloc(4); b.writeUInt32BE(n >>> 0); return b; };

function eth(src, dst, type, payload) { return Buffer.concat([macB(dst), macB(src), u16(type), payload]); }
function ipv4(src, dst, proto, payload) {
  const h = Buffer.alloc(20);
  h[0] = 0x45; h.writeUInt16BE(20 + payload.length, 2); h[8] = 64; h[9] = proto;
  ip4(src).copy(h, 12); ip4(dst).copy(h, 16);
  return Buffer.concat([h, payload]);
}
function ipv6(src, dst, next, payload) {
  const h = Buffer.alloc(40);
  h[0] = 0x60; h.writeUInt16BE(payload.length, 4); h[6] = next; h[7] = 64;
  Buffer.from(src, "hex").copy(h, 8); Buffer.from(dst, "hex").copy(h, 24);
  return Buffer.concat([h, payload]);
}
function tcp(sp, dp, seq, ack, flags, payload) {
  const h = Buffer.alloc(20);
  h.writeUInt16BE(sp, 0); h.writeUInt16BE(dp, 2); h.writeUInt32BE(seq >>> 0, 4); h.writeUInt32BE(ack >>> 0, 8);
  h[12] = 0x50; h[13] = flags; h.writeUInt16BE(64240, 14);
  return Buffer.concat([h, payload || Buffer.alloc(0)]);
}
function udp(sp, dp, payload) {
  const h = Buffer.alloc(8);
  h.writeUInt16BE(sp, 0); h.writeUInt16BE(dp, 2); h.writeUInt16BE(8 + payload.length, 4);
  return Buffer.concat([h, payload]);
}
function dnsName(n) { return Buffer.concat(n.split(".").map(l => Buffer.concat([Buffer.from([l.length]), Buffer.from(l, "latin1")])).concat([Buffer.from([0])])); }
function dnsQuery(id, name, type) { return Buffer.concat([u16(id), u16(0x0100), u16(1), u16(0), u16(0), u16(0), dnsName(name), u16(type), u16(1)]); }
function dnsAnswer(id, name, type, addrs, rcode) {
  const parts = [u16(id), u16(0x8180 | (rcode || 0)), u16(1), u16(addrs.length), u16(0), u16(0), dnsName(name), u16(type), u16(1)];
  for (const a of addrs) {
    const rd = type === 28 ? Buffer.from(a, "hex") : ip4(a);
    parts.push(Buffer.from([0xc0, 12]), u16(type), u16(1), u32(300), u16(rd.length), rd);
  }
  return Buffer.concat(parts);
}
// the first message of a TLS connection, with the site name in it
function clientHello(name, pad, versions) {
  const ext = (type, body) => Buffer.concat([u16(type), u16(body.length), body]);
  const sni = ext(0, Buffer.concat([u16(name.length + 3), Buffer.from([0]), u16(name.length), Buffer.from(name)]));
  const alpn = ext(16, Buffer.concat([u16(12), Buffer.from([2]), Buffer.from("h2"), Buffer.from([8]), Buffer.from("http/1.1")]));
  const vs = versions || [0x0304, 0x0303];
  const sv = ext(43, Buffer.concat([Buffer.from([vs.length * 2])].concat(vs.map(u16))));
  const padding = ext(21, Buffer.alloc(pad || 0));          // makes it span more than one packet
  const exts = Buffer.concat(versions === null ? [padding, sni, alpn] : [padding, sv, alpn, sni]);
  const body = Buffer.concat([u16(versions === null ? 0x0301 : 0x0303), Buffer.alloc(32, 7), Buffer.from([0]), u16(2), u16(0x1301), Buffer.from([1, 0]), u16(exts.length), exts]);
  const hs = Buffer.concat([Buffer.from([1, 0]), u16(body.length), body]);
  return Buffer.concat([Buffer.from([0x16, 3, 1]), u16(hs.length), hs]);
}
function dhcp(mac, host, want) {
  const b = Buffer.alloc(240);
  b[0] = 1; b[1] = 1; b[2] = 6; macB(mac).copy(b, 28); b.writeUInt32BE(0x63825363, 236);
  const opts = [Buffer.from([53, 1, 3]), Buffer.from([50, 4]), ip4(want), Buffer.from([12, host.length]), Buffer.from(host), Buffer.from([255])];
  return Buffer.concat([b].concat(opts));
}
function arp(mac, ip, target) {
  return Buffer.concat([u16(1), u16(0x0800), Buffer.from([6, 4]), u16(2), macB(mac), ip4(ip), macB("00:00:00:00:00:00"), ip4(target)]);
}

/* A recording: add packets with a time, then write it out as either file format. */
class Capture {
  constructor(start) { this.t = start; this.packets = []; }
  add(frame, dt) { this.t += dt == null ? 0.004 : dt; this.packets.push({ t: this.t, data: frame }); return this; }
  // a whole TCP conversation between a client and a server: handshake, then the given pieces of data
  talk(c, s, parts, opt) {
    opt = opt || {};
    let cs = 1000, ss = 5000;
    const out = (fl, data) => { this.add(eth(c.mac, s.mac, 0x0800, ipv4(c.ip, s.ip, 6, tcp(c.port, s.port, cs, ss, fl, data)))); cs += (data ? data.length : 0) + ((fl & 3) ? 1 : 0); };
    const back = (fl, data) => { this.add(eth(s.mac, c.mac, 0x0800, ipv4(s.ip, c.ip, 6, tcp(s.port, c.port, ss, cs, fl, data)))); ss += (data ? data.length : 0) + ((fl & 3) ? 1 : 0); };
    if (!opt.midway) { out(0x02); if (opt.refused) { back(0x14); return this; } if (opt.silent) return this; back(0x12); out(0x10); }
    for (const [who, data] of parts) {
      const buf = Buffer.isBuffer(data) ? data : Buffer.from(data, "latin1");
      for (let o = 0; o < buf.length || o === 0; o += 1400) { (who === ">" ? out : back)(0x18, buf.subarray(o, o + 1400)); if (!buf.length) break; }
    }
    if (!opt.open) { out(0x11); back(0x11); }
    return this;
  }
  pcap(opt) {
    opt = opt || {};
    const h = Buffer.alloc(24);
    h.writeUInt32LE(0xa1b2c3d4, 0); h.writeUInt16LE(2, 4); h.writeUInt16LE(4, 6); h.writeUInt32LE(opt.snap || 262144, 16); h.writeUInt32LE(opt.link == null ? 1 : opt.link, 20);
    const out = [h];
    for (const p of this.packets) {
      const r = Buffer.alloc(16), cut = opt.snap ? Math.min(p.data.length, opt.snap) : p.data.length;
      r.writeUInt32LE(Math.floor(p.t), 0); r.writeUInt32LE(Math.round((p.t % 1) * 1e6), 4); r.writeUInt32LE(cut, 8); r.writeUInt32LE(p.data.length, 12);
      out.push(r, p.data.subarray(0, cut));
    }
    return Buffer.concat(out);
  }
  pcapng(opt) {
    opt = opt || {};
    const block = (type, body) => { const pad = (4 - body.length % 4) % 4, len = 12 + body.length + pad, b = Buffer.alloc(len); b.writeUInt32LE(type, 0); b.writeUInt32LE(len, 4); body.copy(b, 8); b.writeUInt32LE(len, len - 4); return b; };
    const shb = Buffer.alloc(16); shb.writeUInt32LE(0x1a2b3c4d, 0); shb.writeUInt16LE(1, 4); shb.fill(0xff, 8);
    const idb = Buffer.alloc(16); idb.writeUInt16LE(opt.link == null ? 1 : opt.link, 0); idb.writeUInt32LE(262144, 4);
    idb.writeUInt16LE(9, 8); idb.writeUInt16LE(1, 10); idb[12] = 9;        // time stamps in nanoseconds
    const out = [block(0x0a0d0d0a, shb), block(1, idb)];
    if (opt.names) {
      const recs = [];
      for (const [ip, name] of opt.names) { const v = Buffer.concat([ip4(ip), Buffer.from(name + "\0")]), pad = (4 - v.length % 4) % 4; const r = Buffer.alloc(4 + v.length + pad); r.writeUInt16LE(1, 0); r.writeUInt16LE(v.length, 2); v.copy(r, 4); recs.push(r); }
      recs.push(Buffer.alloc(4));
      out.push(block(4, Buffer.concat(recs)));
    }
    for (const p of this.packets) {
      const ts = BigInt(Math.round(p.t * 1e6)) * 1000n, b = Buffer.alloc(20 + p.data.length);
      b.writeUInt32LE(0, 0); b.writeUInt32LE(Number(ts >> 32n), 4); b.writeUInt32LE(Number(ts & 0xffffffffn), 8);
      b.writeUInt32LE(p.data.length, 12); b.writeUInt32LE(p.data.length, 16); p.data.copy(b, 20);
      out.push(block(6, b));
    }
    return Buffer.concat(out);
  }
}

/* The Example: fifteen minutes on a made-up home network. A laptop browses, checks mail the old way,
   logs in to a router page and a file server without encryption, and another device scans it. */
function example() {
  const R = { mac: "02:00:00:00:00:01", ip: "192.168.1.1" };
  const L = { mac: "02:00:00:00:00:23", ip: "192.168.1.23" };
  const T = { mac: "02:00:00:00:00:40", ip: "192.168.1.40" };      // a television
  const X = { mac: "02:00:00:00:00:66", ip: "192.168.1.66" };      // the device that scans
  const far = (ip, port) => ({ mac: R.mac, ip, port });
  const at = (h, port) => ({ mac: h.mac, ip: h.ip, port });
  const c = new Capture(Date.UTC(2026, 10, 30, 19, 2, 11) / 1000);
  let id = 100, port = 50000;

  c.add(eth(L.mac, "ff:ff:ff:ff:ff:ff", 0x0800, ipv4("0.0.0.0", "255.255.255.255", 17, udp(68, 67, dhcp(L.mac, "ANNAS-LAPTOP", L.ip)))));
  c.add(eth(T.mac, "ff:ff:ff:ff:ff:ff", 0x0800, ipv4("0.0.0.0", "255.255.255.255", 17, udp(68, 67, dhcp(T.mac, "LivingRoomTV", T.ip)))));
  c.add(eth(R.mac, "ff:ff:ff:ff:ff:ff", 0x0806, arp(R.mac, R.ip, L.ip)));
  c.add(eth(L.mac, R.mac, 0x0806, arp(L.mac, L.ip, R.ip)));

  const lookup = (who, name, addrs, rcode) => {
    const p = port++, i = id++;
    c.add(eth(who.mac, R.mac, 0x0800, ipv4(who.ip, R.ip, 17, udp(p, 53, dnsQuery(i, name, 1)))), 0.5);
    c.add(eth(R.mac, who.mac, 0x0800, ipv4(R.ip, who.ip, 17, udp(53, p, dnsAnswer(i, name, 1, addrs, rcode)))), 0.02);
  };
  const https = (who, name, ip, kb, pad) => {
    lookup(who, name, [ip]);
    c.talk(at(who, port++), far(ip, 443), [[">", clientHello(name, pad)], ["<", Buffer.alloc(1300, 1)], [">", Buffer.alloc(300, 2)], ["<", Buffer.alloc(kb * 1000, 3)]]);
  };
  https(L, "www.example.org", "203.0.113.10", 480, 1600);
  https(L, "cdn.example.org", "203.0.113.11", 1900);
  https(L, "mail.example.com", "198.51.100.25", 60);
  https(T, "tv-updates.example.net", "198.51.100.80", 5200);
  https(T, "ads.tracker.example", "192.0.2.77", 140);

  // plain HTTP: a background check, then a login form on an old forum
  lookup(L, "connectivity.example.net", ["192.0.2.50"]);
  c.talk(at(L, port++), far("192.0.2.50", 80), [[">", "GET /check.txt HTTP/1.1\r\nHost: connectivity.example.net\r\nUser-Agent: ExampleOS-Connectivity/1.0\r\n\r\n"], ["<", "HTTP/1.1 200 OK\r\nServer: nginx\r\nContent-Length: 2\r\n\r\nok"]]);
  lookup(L, "oldforum.example", ["192.0.2.90"]);
  const form = "username=anna&password=Sunflower-2019&remember=1";
  c.talk(at(L, port++), far("192.0.2.90", 80), [[">", "POST /login.php HTTP/1.1\r\nHost: oldforum.example\r\nUser-Agent: Mozilla/5.0 (made up)\r\nContent-Type: application/x-www-form-urlencoded\r\nContent-Length: " + form.length + "\r\n\r\n" + form], ["<", "HTTP/1.1 302 Found\r\nServer: Apache\r\nLocation: /\r\n\r\n"]]);

  // the router's settings page asks for a password with the browser's own box
  c.talk(at(L, port++), at(R, 80), [[">", "GET /status HTTP/1.1\r\nHost: 192.168.1.1\r\nAuthorization: Basic " + Buffer.from("admin:router-pass-1").toString("base64") + "\r\n\r\n"], ["<", "HTTP/1.1 200 OK\r\nServer: RouterOS-made-up\r\n\r\n<html></html>"]]);

  // a file server and a mailbox, both the old unencrypted way
  lookup(L, "files.example.com", ["198.51.100.21"]);
  c.talk(at(L, port++), far("198.51.100.21", 21), [["<", "220 Example FTP ready\r\n"], [">", "USER anna\r\n"], ["<", "331 Password required\r\n"], [">", "PASS holiday-photos-22\r\n"], ["<", "230 Logged in\r\n"], [">", "QUIT\r\n"]]);
  c.talk(at(L, port++), far("198.51.100.25", 110), [["<", "+OK POP3 ready\r\n"], [">", "USER anna@example.com\r\n"], ["<", "+OK\r\n"], [">", "PASS mailbox-pass-3\r\n"], ["<", "+OK 2 messages\r\n"], [">", "QUIT\r\n"]]);

  // a secure shell session to a server by number, with no name lookup
  c.talk(at(L, port++), far("203.0.113.200", 22), [["<", "SSH-2.0-OpenSSH_9.6\r\n"], [">", "SSH-2.0-OpenSSH_9.9\r\n"], ["<", Buffer.alloc(2000, 5)], [">", Buffer.alloc(900, 6)]]);

  // names that do not exist, and the television chatting on the local network
  lookup(L, "printer.home", [], 3);
  c.add(eth(T.mac, "01:00:5e:00:00:fb", 0x0800, ipv4(T.ip, "224.0.0.251", 17, udp(5353, 5353, dnsAnswer(0, "livingroomtv.local", 1, [T.ip])))), 0.3);

  // the scan: one device knocks on forty ports of the laptop; three are open, the rest refuse
  let p2 = 61000;
  for (const dp of [21, 22, 23, 25, 53, 80, 110, 111, 135, 139, 143, 443, 445, 993, 995, 1723, 3306, 3389, 5900, 8080, 8443, 1025, 1026, 1027, 1028, 1029, 1030, 2000, 2001, 2049, 5000, 5060, 5432, 6000, 6001, 7070, 8000, 8008, 8888, 9100]) {
    const open = dp === 135 || dp === 445 || dp === 5000;
    c.talk(at(X, p2++), at(L, dp), [], open ? { open: true } : { refused: true });
    c.t += 0.01;
  }
  // a little more ordinary browsing at the end, so the chart has a second hump
  c.t += 420;
  https(L, "news.example.org", "203.0.113.30", 900);
  https(L, "video.example.net", "198.51.100.150", 7400);
  c.add(eth(L.mac, R.mac, 0x0800, ipv4(L.ip, "203.0.113.30", 1, Buffer.from([8, 0, 0, 0, 0, 1, 0, 1]))), 1);
  c.add(eth(R.mac, L.mac, 0x0800, ipv4("203.0.113.30", L.ip, 1, Buffer.from([0, 0, 0, 0, 0, 1, 0, 1]))), 0.02);
  return c;
}

// The example's outside addresses are from the documentation ranges, which belong to no country.
// So that the example can show the map, each gets a made-up country; the page says so.
const examplePlaces = { "203.0.113.10": "US", "203.0.113.11": "US", "198.51.100.25": "DE", "198.51.100.80": "KR", "192.0.2.77": "IE", "192.0.2.50": "US",
  "192.0.2.90": "BR", "198.51.100.21": "DE", "203.0.113.200": "SG", "203.0.113.30": "GB", "198.51.100.150": "NL" };

module.exports = { Capture, example, examplePlaces, eth, ipv4, ipv6, tcp, udp, dnsQuery, dnsAnswer, clientHello, dhcp, arp, ip4, macB, u16, u32 };

if (require.main === module) {
  const dir = path.join(__dirname, "samples");
  fs.mkdirSync(dir, { recursive: true });
  const c = example();
  fs.writeFileSync(path.join(dir, "example.pcapng"), c.pcapng());
  console.log("example.pcapng", c.pcapng().length, "bytes,", c.packets.length, "packets");
}
