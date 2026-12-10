/* Packet Autopsy core: reads a capture file piece by piece and builds the picture of who talked to whom.
   No DOM in here, so the same file runs in the page and in the tests (node). */
(function (root, factory) {
  if (typeof module === "object" && module.exports) module.exports = factory();
  else root.PT = factory();
})(typeof self !== "undefined" ? self : this, function () {
  "use strict";
  var PT = {};
  PT.VERSION = "0.1.0";

  var CAP = 4096;          // bytes kept from the start of each direction of a TCP connection
  var TEXTCAP = 1500;      // enough of a mail or FTP session to see the login
  var MAX_FLOWS = 300000;  // conversations kept apart; past this the rest are only counted
  var MAX_NAMES = 50000;
  var MAX_HELD = 256 * 1024 * 1024;   // bytes of unfinished connection heads held at once
  var MAX_TIME = 253402300000;        // seconds; later than year 9999 is a broken time stamp
  function stamp(t) { return t > 0 && t < MAX_TIME ? t : 0; }
  var TL_MAX = 4096;
  var DONE = 1;

  /* ---------- small helpers ---------- */
  function u16(b, o) { return (b[o] << 8) | b[o + 1]; }
  function u32(b, o) { return ((b[o] << 24) | (b[o + 1] << 16) | (b[o + 2] << 8) | b[o + 3]) >>> 0; }
  function r32(b, o, le) { return le ? ((b[o] | (b[o + 1] << 8) | (b[o + 2] << 16) | (b[o + 3] << 24)) >>> 0) : u32(b, o); }
  function r16(b, o, le) { return le ? (b[o] | (b[o + 1] << 8)) : u16(b, o); }
  var HEX = []; for (var hx = 0; hx < 256; hx++) HEX.push((hx < 16 ? "0" : "") + hx.toString(16));
  function mac(b, o) { return HEX[b[o]] + ":" + HEX[b[o + 1]] + ":" + HEX[b[o + 2]] + ":" + HEX[b[o + 3]] + ":" + HEX[b[o + 4]] + ":" + HEX[b[o + 5]]; }
  function ip4s(n) { return (n >>> 24) + "." + ((n >>> 16) & 255) + "." + ((n >>> 8) & 255) + "." + (n & 255); }
  function hex16(b, o) { var s = ""; for (var i = 0; i < 16; i++) s += HEX[b[o + i]]; return s; }
  // 32 hex digits to the usual short IPv6 form
  function ip6s(h) {
    var g = [], i;
    for (i = 0; i < 8; i++) g.push(parseInt(h.substr(i * 4, 4), 16));
    if (g[0] === 0 && g[1] === 0 && g[2] === 0 && g[3] === 0 && g[4] === 0 && g[5] === 0xffff)
      return "::ffff:" + (g[6] >> 8) + "." + (g[6] & 255) + "." + (g[7] >> 8) + "." + (g[7] & 255);
    var best = -1, bestLen = 0, cur = -1, curLen = 0;
    for (i = 0; i < 8; i++) {
      if (g[i] === 0) { if (cur < 0) { cur = i; curLen = 0; } curLen++; if (curLen > bestLen) { best = cur; bestLen = curLen; } }
      else cur = -1;
    }
    if (bestLen < 2) return g.map(function (x) { return x.toString(16); }).join(":");
    var head = g.slice(0, best).map(function (x) { return x.toString(16); }).join(":");
    var tail = g.slice(best + bestLen).map(function (x) { return x.toString(16); }).join(":");
    return head + "::" + tail;
  }
  /* What kind of address this is: public (out on the internet), private (a home or office network),
     shared (the 100.64 range that providers and VPNs such as Tailscale use), local-link, loopback, group, none. */
  function kind4(n) {
    var a = n >>> 24, b = (n >>> 16) & 255;
    if (n === 0) return "none";
    if (n === 0xffffffff) return "group";
    if (a === 10 || (a === 172 && b >= 16 && b < 32) || (a === 192 && b === 168)) return "private";
    if (a === 100 && b >= 64 && b < 128) return "shared";
    if (a === 127) return "loopback";
    if (a === 169 && b === 254) return "link";
    if (a >= 224 && a < 240) return "group";
    if (a === 0 || a >= 240) return "none";
    return "public";
  }
  function kind6(h) {
    if (h === "00000000000000000000000000000000") return "none";
    if (h === "00000000000000000000000000000001") return "loopback";
    var a = parseInt(h.substr(0, 2), 16), b = parseInt(h.substr(2, 2), 16);
    if (a === 0xff) return "group";
    if (a === 0xfe && (b & 0xc0) === 0x80) return "link";
    if ((a & 0xfe) === 0xfc) return "private";
    if (h.substr(0, 24) === "00000000000000000000ffff") return kind4(parseInt(h.substr(24), 16));
    return "public";
  }
  PT.kindOf = function (ip) {
    if (ip.indexOf(":") < 0) { var p = ip.split("."); return kind4(((+p[0] << 24) | (+p[1] << 16) | (+p[2] << 8) | +p[3]) >>> 0); }
    return ip === "::1" ? "loopback" : /^fe[89ab]/i.test(ip) ? "link" : /^f[cd]/i.test(ip) ? "private" : /^ff/i.test(ip) ? "group" : ip === "::" ? "none" : "public";
  };
  function latin(b, o, n) { var s = ""; for (var i = 0; i < n; i++) { var c = b[o + i]; s += (c >= 32 && c < 127) ? String.fromCharCode(c) : (c === 10 || c === 13 || c === 9) ? String.fromCharCode(c) : "?"; } return s; }
  function b64(s) {
    try {
      var bin = typeof atob === "function" ? atob(s) : Buffer.from(s, "base64").toString("binary");
      return bin;
    } catch (e) { return null; }
  }
  function clip(s, n) { s = String(s); return s.length > n ? s.slice(0, n - 1) + "…" : s; }

  var SERVICES = {
    20: "FTP data", 21: "FTP", 22: "SSH", 23: "Telnet", 25: "SMTP (mail)", 53: "DNS", 67: "DHCP", 68: "DHCP", 69: "TFTP", 80: "HTTP",
    88: "Kerberos", 110: "POP3 (mail)", 123: "NTP (clock)", 135: "Windows RPC", 137: "NetBIOS", 138: "NetBIOS", 139: "NetBIOS",
    143: "IMAP (mail)", 161: "SNMP", 389: "LDAP", 443: "HTTPS", 445: "SMB (file sharing)", 465: "SMTP over TLS", 500: "IPsec VPN",
    514: "Syslog", 546: "DHCPv6", 547: "DHCPv6", 587: "SMTP (mail)", 636: "LDAP over TLS", 853: "DNS over TLS", 993: "IMAP over TLS",
    995: "POP3 over TLS", 1194: "OpenVPN", 1433: "SQL Server", 1883: "MQTT", 1900: "SSDP (device discovery)", 3306: "MySQL",
    3389: "Remote Desktop", 3478: "STUN (calls)", 3702: "WS-Discovery", 4500: "IPsec VPN", 5060: "SIP (calls)", 5222: "XMPP (chat)",
    5228: "Google push", 5353: "mDNS (local names)", 5355: "LLMNR (local names)", 5432: "PostgreSQL", 5900: "VNC (remote screen)",
    6379: "Redis", 6667: "IRC (chat)", 8080: "HTTP (alternate)", 8443: "HTTPS (alternate)", 8883: "MQTT over TLS", 9001: "Tor",
    9050: "Tor", 9150: "Tor", 27017: "MongoDB", 41641: "Tailscale", 51820: "WireGuard VPN"
  };
  var PROTO = { 1: "ICMP (ping and errors)", 2: "IGMP", 6: "TCP", 17: "UDP", 41: "IPv6 in IPv4", 47: "GRE tunnel", 50: "IPsec (ESP)", 51: "IPsec (AH)", 58: "ICMPv6", 89: "OSPF", 132: "SCTP" };
  // services that send the login itself in clear text
  var CLEAR = { 21: "FTP", 23: "Telnet", 110: "POP3", 143: "IMAP" };
  // inside-only services that should not normally go to an address on the internet
  var INSIDE_ONLY = { 23: "Telnet", 135: "Windows RPC", 139: "NetBIOS", 445: "SMB file sharing", 3389: "Remote Desktop", 5900: "VNC" };
  var NOTABLE = { 6667: "IRC chat", 9001: "Tor", 9050: "Tor", 9150: "Tor", 4444: "a port many remote-control tools use by default", 1337: "a port often chosen by hobby and attack tools", 31337: "a port often chosen by hobby and attack tools", 5555: "Android debugging" };
  var LINKS = { 0: "loopback", 1: "Ethernet", 12: "raw IP", 101: "raw IP", 105: "Wi-Fi (802.11)", 108: "loopback", 113: "Linux cooked", 119: "Wi-Fi (802.11)", 127: "Wi-Fi with radio header", 163: "Wi-Fi with radio header", 228: "raw IPv4", 229: "raw IPv6", 276: "Linux cooked v2" };

  /* ---------- countries: a table of address ranges built into the page (DB-IP Lite) ---------- */
  var GEO = null;
  PT.loadGeo = function (b) {
    if (b.length < 17 || b[0] !== 0x50 || b[1] !== 0x41 || b[2] !== 0x47 || b[3] !== 0x31) throw new Error("not a country table");
    var month = latin(b, 4, 7), nc = b[11] | (b[12] << 8), p = 13, codes = [], i;
    for (i = 0; i < nc; i++) { codes.push(latin(b, p, 2)); p += 2; }
    var n4 = r32(b, p, true); p += 4;
    var s4 = new Uint32Array(n4), c4 = new Uint8Array(n4), cur = 0;
    for (i = 0; i < n4; i++) {
      var d = 0, mul = 1, x;
      do { x = b[p++]; d += (x & 127) * mul; mul *= 128; } while (x & 128);
      cur += d; s4[i] = cur; c4[i] = b[p++];
    }
    var n6 = r32(b, p, true); p += 4;
    var h6 = new Uint32Array(n6), l6 = new Uint32Array(n6), c6 = new Uint8Array(n6), hi = 0, lo = 0;
    for (i = 0; i < n6; i++) {
      // the distance can be up to 64 bits wide: keep it as two halves of at most 53 bits each
      var dl = 0, dh = 0, sh = 0, y;
      do { y = b[p++]; var v7 = y & 127; if (sh < 28) dl += v7 * Math.pow(2, sh); else if (sh === 28) { dl += (v7 & 15) * 268435456; dh += v7 >> 4; } else dh += v7 * Math.pow(2, sh - 32); sh += 7; } while (y & 128);
      lo += dl; hi += dh + Math.floor(lo / 4294967296); lo = lo % 4294967296;
      h6[i] = hi; l6[i] = lo; c6[i] = b[p++];
    }
    if (p !== b.length) throw new Error("the country table is damaged");
    GEO = { month: month, codes: codes, s4: s4, c4: c4, h6: h6, l6: l6, c6: c6 };
    return GEO;
  };
  PT.geoMonth = function () { return GEO ? GEO.month : ""; };
  // two-letter country code for an address written as text, or "" when it is not in the table
  PT.country = function (ip) {
    if (!GEO) return "";
    var lo, hi, mid, code;
    if (ip.indexOf(":") < 0) {
      var q = ip.split("."), n = ((+q[0] << 24) | (+q[1] << 16) | (+q[2] << 8) | +q[3]) >>> 0;
      lo = 0; hi = GEO.s4.length - 1;
      while (lo < hi) { mid = (lo + hi + 1) >> 1; if (GEO.s4[mid] <= n) lo = mid; else hi = mid - 1; }
      code = GEO.codes[GEO.c4[lo]];
    } else {
      var m = /^::ffff:(\d+\.\d+\.\d+\.\d+)$/i.exec(ip);
      if (m) return PT.country(m[1]);
      var parts = ip.split("::"), head = parts[0] ? parts[0].split(":") : [], tail = parts.length > 1 && parts[1] ? parts[1].split(":") : [];
      var g = head.slice();
      if (parts.length > 1) for (var z = 8 - head.length - tail.length; z > 0; z--) g.push("0");
      g = g.concat(tail);
      var a = ((parseInt(g[0] || "0", 16) << 16) | parseInt(g[1] || "0", 16)) >>> 0, b2 = ((parseInt(g[2] || "0", 16) << 16) | parseInt(g[3] || "0", 16)) >>> 0;
      lo = 0; hi = GEO.h6.length - 1;
      while (lo < hi) { mid = (lo + hi + 1) >> 1; if (GEO.h6[mid] < a || (GEO.h6[mid] === a && GEO.l6[mid] <= b2)) lo = mid; else hi = mid - 1; }
      code = GEO.codes[GEO.c6[lo]];
    }
    return code === "ZZ" ? "" : code;
  };
  var regionNames = null;
  PT.countryName = function (code) {
    if (!code) return "";
    try {
      if (!regionNames) regionNames = new Intl.DisplayNames(["en"], { type: "region" });
      return regionNames.of(code) || code;
    } catch (e) { return code; }
  };

  /* ---------- the analysis: fed one packet at a time ---------- */
  function Analysis() {
    this.totals = { packets: 0, bytes: 0, first: null, last: 0, truncated: 0 };
    this.transport = {};         // name -> [packets, bytes]
    this.unread = {};            // reason -> packets
    this.flows = new Map();
    this.flowOverflow = { packets: 0, bytes: 0 };
    this.dns = new Map();        // lower-case name -> record
    this.ipNames = new Map();    // address -> names it was the answer for
    this.fileNames = new Map();  // address -> names written into the capture file itself
    this.macs = new Map();       // local address -> hardware address
    this.arp = new Map();        // address -> Set of hardware addresses that claimed it
    this.dhcp = new Map();       // hardware address -> {host, ip}
    this.held = 0;
    this.tl = { t0: null, w: 0.01, b: new Float64Array(TL_MAX), p: new Float64Array(TL_MAX), n: 0 };
    this.links = {};
  }
  var A = Analysis.prototype;

  A.count = function (name, bytes) { var t = this.transport[name]; if (!t) t = this.transport[name] = [0, 0]; t[0]++; t[1] += bytes; };
  A.skip = function (why) { this.unread[why] = (this.unread[why] || 0) + 1; };

  A.tick = function (ts, bytes) {
    var t = this.tl;
    if (t.t0 === null) t.t0 = ts;
    var i = Math.floor((ts - t.t0) / t.w);
    if (i < 0) i = 0;
    while (i >= TL_MAX) {
      for (var k = 0; k < TL_MAX / 2; k++) { t.b[k] = t.b[2 * k] + t.b[2 * k + 1]; t.p[k] = t.p[2 * k] + t.p[2 * k + 1]; }
      t.b.fill(0, TL_MAX / 2); t.p.fill(0, TL_MAX / 2);
      t.w *= 2; t.n = Math.floor(t.n / 2);
      i = Math.floor((ts - t.t0) / t.w);
    }
    t.b[i] += bytes; t.p[i]++;
    if (i > t.n) t.n = i;
  };

  A.packet = function (b, o, n, orig, ts, link) {
    var T = this.totals;
    T.packets++; T.bytes += orig;
    if (orig > n) T.truncated++;
    if (ts > 0) {
      if (T.first === null || ts < T.first) T.first = ts;
      if (ts > T.last) T.last = ts;
      this.tick(ts, orig);
    }
    this.links[link] = (this.links[link] || 0) + 1;
    var end = o + n, et = -1, p = o, mo = -1;
    switch (link) {
      case 1:
        if (n < 14) { this.skip("too short to read"); return; }
        et = u16(b, o + 12); p = o + 14; mo = o + 6;
        while ((et === 0x8100 || et === 0x88a8 || et === 0x9100) && p + 4 <= end) { et = u16(b, p + 2); p += 4; }
        break;
      case 113:
        if (n < 16) { this.skip("too short to read"); return; }
        et = u16(b, o + 14); p = o + 16; break;
      case 276:
        if (n < 20) { this.skip("too short to read"); return; }
        et = u16(b, o); p = o + 20; break;
      case 0: case 108:
        if (n < 4) { this.skip("too short to read"); return; }
        var fam = b[o] || b[o + 3];
        et = fam === 2 ? 0x0800 : (fam === 24 || fam === 28 || fam === 30 || fam === 10) ? 0x86dd : -1;
        p = o + 4; break;
      case 12: case 101:
        if (n < 1) { this.skip("too short to read"); return; }
        et = (b[o] >> 4) === 4 ? 0x0800 : (b[o] >> 4) === 6 ? 0x86dd : -1; break;
      case 228: et = 0x0800; break;
      case 229: et = 0x86dd; break;
      default:
        this.skip(LINKS[link] ? LINKS[link] + " frames, which this page does not read" : "link type " + link + ", which this page does not read");
        return;
    }
    if (et === 0x0800) this.ip4(b, p, end, orig, ts, mo);
    else if (et === 0x86dd) this.ip6(b, p, end, orig, ts, mo);
    else if (et === 0x0806) this.arpPacket(b, p, end, orig);
    else this.count("Not IP (network housekeeping)", orig);
  };

  A.ip4 = function (b, p, end, orig, ts, mo) {
    if (end - p < 20) { this.skip("too short to read"); return; }
    var ihl = (b[p] & 15) * 4;
    if ((b[p] >> 4) !== 4 || ihl < 20 || p + ihl > end) { this.skip("damaged"); return; }
    var tot = u16(b, p + 2), frag = ((b[p + 6] & 0x1f) << 8) | b[p + 7];
    var pe = tot >= ihl ? Math.min(end, p + tot) : end;
    this.l4(false, u32(b, p + 12), u32(b, p + 16), b[p + 9], b, p + ihl, pe, orig, ts, frag !== 0, mo);
  };
  A.ip6 = function (b, p, end, orig, ts, mo) {
    if (end - p < 40) { this.skip("too short to read"); return; }
    var nh = b[p + 6], q = p + 40, frag = false, hops = 0;
    var pl = u16(b, p + 4), pe = pl ? Math.min(end, p + 40 + pl) : end;
    while (hops++ < 8) {
      if (nh === 0 || nh === 43 || nh === 60) { if (q + 8 > pe) break; var l = (b[q + 1] + 1) * 8; nh = b[q]; q += l; }
      else if (nh === 44) { if (q + 8 > pe) break; if (((u16(b, q + 2)) & 0xfff8) !== 0) frag = true; nh = b[q]; q += 8; }
      else if (nh === 51) { if (q + 8 > pe) break; var l2 = (b[q + 1] + 2) * 4; nh = b[q]; q += l2; }
      else break;
    }
    if (q > pe) q = pe;
    this.l4(true, hex16(b, p + 8), hex16(b, p + 24), nh, b, q, pe, orig, ts, frag, mo);
  };

  A.l4 = function (v6, src, dst, proto, b, p, end, orig, ts, frag, mo) {
    var sp = 0, dp = 0, pay = -1, seq = 0, fl = 0;
    if (proto === 6) {
      this.count("TCP", orig);
      if (!frag && end - p >= 20) {
        sp = u16(b, p); dp = u16(b, p + 2); seq = u32(b, p + 4); fl = b[p + 13];
        var doff = (b[p + 12] >> 4) * 4;
        if (doff >= 20 && p + doff <= end) pay = p + doff;
      }
    } else if (proto === 17) {
      this.count("UDP", orig);
      if (!frag && end - p >= 8) { sp = u16(b, p); dp = u16(b, p + 2); pay = p + 8; }
    } else this.count(PROTO[proto] || ("IP protocol " + proto), orig);

    // one record per conversation, whichever side is talking
    var swap = v6 ? (src > dst || (src === dst && sp > dp)) : (src > dst || (src === dst && sp > dp));
    var key = swap ? proto + "|" + dst + "|" + dp + "|" + src + "|" + sp : proto + "|" + src + "|" + sp + "|" + dst + "|" + dp;
    var f = this.flows.get(key), dir = swap ? 1 : 0;
    if (!f) {
      if (this.flows.size >= MAX_FLOWS) { this.flowOverflow.packets++; this.flowOverflow.bytes += orig; return; }
      var ss = v6 ? ip6s(src) : ip4s(src), ds = v6 ? ip6s(dst) : ip4s(dst);
      var sk = v6 ? kind6(src) : kind4(src), dk = v6 ? kind6(dst) : kind4(dst);
      f = { p: proto, a: swap ? ds : ss, ap: swap ? dp : sp, ak: swap ? dk : sk, b: swap ? ss : ds, bp: swap ? sp : dp, bk: swap ? sk : dk,
            n: [0, 0], by: [0, 0], first: ts, last: ts, firstDir: dir, syn: -1, synack: false, rst: [false, false], st: [null, null],
            tls: null, http: null, res: null, ssh: null, creds: null };
      this.flows.set(key, f);
      if (mo >= 0 && (sk === "private" || sk === "shared" || sk === "link") && !this.macs.has(ss) && this.macs.size < MAX_NAMES) this.macs.set(ss, mac(b, mo));
    }
    f.n[dir]++; f.by[dir] += orig;
    if (ts < f.first) f.first = ts;
    if (ts > f.last) f.last = ts;

    if (proto === 6 && pay >= 0) {
      if (fl & 0x02) {
        if (fl & 0x10) f.synack = true; else f.syn = dir;
        if (!f.st[dir]) f.st[dir] = { base: (seq + 1) >>> 0, buf: null, end: 0, pend: null, kind: 0 };
      }
      if (fl & 0x04) f.rst[dir] = true;
      if (end > pay && f.st[dir] !== DONE) this.stream(f, dir, seq, b, pay, end);
    } else if (proto === 17 && pay >= 0 && end > pay) {
      if (sp === 53 || dp === 53 || sp === 5353 || dp === 5353 || sp === 5355 || dp === 5355) this.dnsPacket(b, pay, end, (sp === 5353 || dp === 5353) ? "mDNS" : (sp === 5355 || dp === 5355) ? "LLMNR" : "DNS");
      else if ((sp === 67 || sp === 68) && (dp === 67 || dp === 68)) this.dhcpPacket(b, pay, end);
    }
  };

  /* Keep the first few kilobytes of each direction of a TCP connection, in order, so that a name or a
     login that is split over several packets can still be read. */
  A.stream = function (f, dir, seq, b, p, end) {
    var s = f.st[dir];
    if (!s) s = f.st[dir] = { base: seq, buf: null, end: 0, pend: null, kind: 0 };
    var off = (seq - s.base) >>> 0;
    if (off >= CAP) return;
    var len = Math.min(end - p, CAP - off);
    if (!s.buf && this.held >= MAX_HELD) { f.st[dir] = DONE; return; }
    var had = s.buf ? s.buf.length : 0;
    if (!s.buf) s.buf = new Uint8Array(Math.min(CAP, Math.max(512, off + len)));
    else if (s.buf.length < off + len) { var nb = new Uint8Array(Math.min(CAP, Math.max(off + len, s.buf.length * 2))); nb.set(s.buf); s.buf = nb; }
    this.held += s.buf.length - had;
    s.buf.set(b.subarray(p, p + len), off);
    if (off <= s.end) {
      if (off + len > s.end) s.end = off + len;
      if (s.pend) {
        var again = true;
        while (again) {
          again = false;
          for (var i = 0; i < s.pend.length; i += 2) {
            if (s.pend[i] <= s.end) { if (s.pend[i + 1] > s.end) s.end = s.pend[i + 1]; s.pend.splice(i, 2); again = true; break; }
          }
        }
      }
    } else if (!s.pend) s.pend = [off, off + len];
    else if (s.pend.length < 32) s.pend.push(off, off + len);
    this.sniff(f, dir, s, false);
    if (f.st[dir] === DONE) this.held -= s.buf.length;
  };

  function starts(d, n, word) { if (n < word.length) return false; for (var i = 0; i < word.length; i++) if (d[i] !== word.charCodeAt(i)) return false; return true; }
  var METHODS = ["GET ", "POST ", "HEAD ", "PUT ", "DELETE ", "OPTIONS ", "PATCH ", "CONNECT "];
  function findEnd(d, n) { for (var i = 0; i + 3 < n; i++) if (d[i] === 13 && d[i + 1] === 10 && d[i + 2] === 13 && d[i + 3] === 10) return i; return -1; }

  A.sniff = function (f, dir, s, last) {
    var d = s.buf, n = s.end;
    if (n === 0) { if (last) f.st[dir] = DONE; return; }
    if (!s.kind) {
      if (n < 8 && !last) return;
      if (d[0] === 0x16 && d[1] === 3 && n >= 6 && d[5] === 1) s.kind = 1;
      else if (starts(d, n, "HTTP/1.")) s.kind = 3;
      else if (starts(d, n, "SSH-")) s.kind = 4;
      else {
        for (var m = 0; m < METHODS.length; m++) if (starts(d, n, METHODS[m])) { s.kind = 2; break; }
        if (!s.kind) {
          var port = Math.min(f.ap, f.bp);
          if (port === 21 || port === 110 || port === 143 || port === 25 || port === 587) s.kind = 5;
        }
      }
      if (!s.kind) { f.st[dir] = DONE; return; }
    }
    if (s.kind === 1) {
      var need = 5 + u16(d, 3);
      if (n >= need || n >= CAP || last) { hello(d, n, f); f.st[dir] = DONE; }
    } else if (s.kind === 2) {
      var e = findEnd(d, n);
      if (e < 0 && n < CAP && !last) return;
      var head = latin(d, 0, e < 0 ? n : e);
      var cl = /\r\ncontent-length:\s*(\d+)/i.exec(head);
      var want = cl ? Math.min(+cl[1], 600) : 0;
      if (e >= 0 && n - (e + 4) < want && n < CAP && !last) return;
      request(head, e >= 0 ? latin(d, e + 4, Math.min(n - (e + 4), 600)) : "", f);
      f.st[dir] = DONE;
    } else if (s.kind === 3) {
      var e2 = findEnd(d, n);
      if (e2 < 0 && n < CAP && !last) return;
      var h2 = latin(d, 0, e2 < 0 ? n : e2);
      var st = /^HTTP\/1\.\d\s+(\d{3})/.exec(h2), sv = /\r\nserver:\s*([^\r\n]+)/i.exec(h2);
      f.res = { status: st ? +st[1] : 0, server: sv ? clip(sv[1], 80) : "" };
      f.st[dir] = DONE;
    } else if (s.kind === 4) {
      var nl = -1; for (var i = 0; i < n; i++) if (d[i] === 10) { nl = i; break; }
      if (nl < 0 && n < 255 && !last) return;
      (f.ssh || (f.ssh = [null, null]))[dir] = clip(latin(d, 0, nl < 0 ? Math.min(n, 255) : nl).replace(/[\r\n]+$/, ""), 100);
      f.st[dir] = DONE;
    } else if (s.kind === 5) {
      if (n < TEXTCAP && !last) return;
      logins(latin(d, 0, Math.min(n, TEXTCAP)), Math.min(f.ap, f.bp), f);
      f.st[dir] = DONE;
    }
  };

  function addCred(f, how, user, pass) {
    (f.creds || (f.creds = [])).push({ how: how, user: clip(user || "", 80), passLen: pass == null ? 0 : String(pass).length });
  }
  // the first message of a TLS connection: the site name is written in it in clear text
  function hello(d, n, f) {
    var t = { name: "", alpn: [], version: "", ech: false };
    f.tls = t;
    var p = 5 + 4;                             // record header, handshake header
    if (p + 2 + 32 + 1 > n) return;
    var legacy = u16(d, p); p += 2 + 32;
    p += 1 + d[p];                             // session id
    if (p + 2 > n) return;
    p += 2 + u16(d, p);                        // cipher suites
    if (p + 1 > n) return;
    p += 1 + d[p];                             // compression
    var best = legacy;
    if (p + 2 <= n) {
      var xe = Math.min(n, p + 2 + u16(d, p)); p += 2;
      while (p + 4 <= xe) {
        var ty = u16(d, p), ln = u16(d, p + 2), q = p + 4, qe = Math.min(xe, q + ln);
        if (ty === 0 && q + 5 <= qe) {
          var nlen = u16(d, q + 3);
          if (d[q + 2] === 0 && q + 5 + nlen <= qe) t.name = clip(latin(d, q + 5, nlen).toLowerCase(), 253);
        } else if (ty === 16 && q + 2 <= qe) {
          var a = q + 2;
          while (a < qe && t.alpn.length < 6) { var al = d[a]; if (a + 1 + al > qe) break; t.alpn.push(latin(d, a + 1, al)); a += 1 + al; }
        } else if (ty === 43 && q + 1 <= qe) {
          for (var v = q + 1; v + 2 <= qe; v += 2) { var ver = u16(d, v); if ((ver & 0x0f0f) !== 0x0a0a && ver > best && ver < 0x0400) best = ver; }
        } else if (ty === 0xfe0d) t.ech = true;
        p = qe;
      }
    }
    t.version = best === 0x0304 ? "TLS 1.3" : best === 0x0303 ? "TLS 1.2" : best === 0x0302 ? "TLS 1.1" : best === 0x0301 ? "TLS 1.0" : best === 0x0300 ? "SSL 3.0" : "";
  }
  function formFields(text) {
    var out = {};
    text.split("&").forEach(function (kv) {
      var i = kv.indexOf("="); if (i < 1) return;
      var k, v;
      try { k = decodeURIComponent(kv.slice(0, i).replace(/\+/g, " ")); v = decodeURIComponent(kv.slice(i + 1).replace(/\+/g, " ")); }
      catch (e) { k = kv.slice(0, i); v = kv.slice(i + 1); }
      out[k] = v;
    });
    return out;
  }
  function formLogin(text, f, how) {
    var fields = formFields(text), pass = null, user = "";
    Object.keys(fields).forEach(function (k) {
      if (pass === null && /^(pass(word|wd)?|pwd|passwd)$/i.test(k) && fields[k] !== "") pass = fields[k];
      if (!user && /^(user(name)?|login|log|email|e-mail|uid|account)$/i.test(k)) user = fields[k];
    });
    if (pass !== null) addCred(f, how, user, pass);
  }
  function request(head, body, f) {
    var first = /^(\S+)\s+(\S+)/.exec(head) || [];
    var host = /\r\nhost:\s*([^\r\n]+)/i.exec(head), ua = /\r\nuser-agent:\s*([^\r\n]+)/i.exec(head);
    var auth = /\r\n(?:proxy-)?authorization:\s*basic\s+([A-Za-z0-9+\/=]+)/i.exec(head);
    var ct = /\r\ncontent-type:\s*([^\r\n;]+)/i.exec(head);
    var path = first[2] || "";
    var info = /^([a-z][a-z0-9+.\-]*:\/\/)?([^\/?#]*)@([\s\S]*)$/i.exec(path);
    if (info) {                                       // user:password@host in the address: never keep it
      path = (info[1] || "") + info[3];
      var ci = info[2].indexOf(":");
      if (ci >= 0) addCred(f, "web address (the password is in the link)", info[2].slice(0, ci), info[2].slice(ci + 1));
    }
    f.http = { method: first[1] || "", host: host ? clip(host[1].trim().toLowerCase().replace(/^.*@/, ""), 253) : "", path: clip(path.replace(/[?#].*$/, ""), 160), agent: ua ? clip(ua[1].trim(), 160) : "" };
    if (auth) {
      var dec = b64(auth[1]);
      if (dec != null) { var c = dec.indexOf(":"); addCred(f, "HTTP sign-in box (Basic)", c < 0 ? dec : dec.slice(0, c), c < 0 ? "" : dec.slice(c + 1)); }
    }
    var qi = path.indexOf("?");
    if (qi >= 0) formLogin(path.slice(qi + 1), f, "web address (the password is in the link)");
    if (body && (!ct || /urlencoded/i.test(ct[1]))) formLogin(body, f, "web form");
  }
  function logins(text, port, f) {
    var lines = text.split(/\r?\n/), name = CLEAR[port] || "SMTP", user = "", i, m;
    for (i = 0; i < lines.length; i++) {
      var ln = lines[i];
      if (port === 21 || port === 110) {
        if ((m = /^USER\s+(.+)$/i.exec(ln))) user = m[1].trim();
        else if ((m = /^PASS\s?(.*)$/i.exec(ln))) addCred(f, name, user, m[1]);
      } else if (port === 143) {
        if ((m = /^\S+\s+LOGIN\s+("[^"]*"|\S+)\s+("[^"]*"|\S+)/i.exec(ln))) addCred(f, name, m[1].replace(/^"|"$/g, ""), m[2].replace(/^"|"$/g, ""));
      } else {
        if ((m = /^AUTH\s+PLAIN\s+([A-Za-z0-9+\/=]+)/i.exec(ln))) {
          var dec = b64(m[1]);
          if (dec != null) { var parts = dec.split("\u0000"); if (parts.length >= 3) addCred(f, "SMTP", parts[1], parts[2]); }
        } else if (/^AUTH\s+LOGIN\s*$/i.test(ln) && i + 2 < lines.length) {
          var u = b64(lines[i + 1].trim()), pw = b64(lines[i + 2].trim());
          if (u != null && pw != null && /^[\x20-\x7e]*$/.test(u)) addCred(f, "SMTP", u, pw);
        }
      }
    }
  }

  /* ---------- names: DNS, DHCP, ARP ---------- */
  function readName(b, p, base, end) {
    var out = "", jumps = 0, next = -1, guard = 0;
    while (p < end && guard++ < 130) {
      var l = b[p];
      if (l === 0) { p++; break; }
      if ((l & 0xc0) === 0xc0) {
        if (p + 1 >= end) return null;
        if (next < 0) next = p + 2;
        p = base + (((l & 0x3f) << 8) | b[p + 1]);
        if (++jumps > 20 || p < base) return null;
        continue;
      }
      if (l > 63 || p + 1 + l > end) return null;
      out += (out ? "." : "") + latin(b, p + 1, l);
      if (out.length > 255) return null;
      p += 1 + l;
    }
    return [out, next < 0 ? p : next];
  }
  var QTYPE = { 1: "A", 2: "NS", 5: "CNAME", 6: "SOA", 12: "PTR", 15: "MX", 16: "TXT", 28: "AAAA", 33: "SRV", 64: "SVCB", 65: "HTTPS", 255: "ANY" };
  A.dnsPacket = function (b, p, end, how) {
    if (end - p < 12) return;
    var flags = u16(b, p + 2), qd = u16(b, p + 4), an = u16(b, p + 6);
    var resp = (flags & 0x8000) !== 0, rcode = flags & 15, q = p + 12, asked = "", rec = null, i, r, recs = [];
    for (i = 0; i < qd; i++) {                       // each pass uses at least 5 bytes, so the packet bounds the loop
      r = readName(b, q, p, end); if (!r || r[1] + 4 > end) return;
      var qt = u16(b, r[1]); q = r[1] + 4;
      if (!r[0]) continue;
      var one = this.dnsRec(r[0], how);
      if (one) { one.types[QTYPE[qt] || ("type " + qt)] = 1; if (!resp) one.q++; recs.push(one); }
      if (qd === 1) { asked = r[0]; rec = one; }
    }
    if (!resp) return;
    recs.forEach(function (x) { if (rcode === 3) x.nx = true; else if (rcode === 0 && an > 0) x.ok = true; else if (rcode !== 0) x.fail = true; });
    for (i = 0; i < an; i++) {
      r = readName(b, q, p, end); if (!r || r[1] + 10 > end) return;
      var ty = u16(b, r[1]), rl = u16(b, r[1] + 8), rd = r[1] + 10;
      if (rd + rl > end) return;
      var ip = ty === 1 && rl === 4 ? ip4s(u32(b, rd)) : ty === 28 && rl === 16 ? ip6s(hex16(b, rd)) : "";
      if (ip) {
        var nm = (asked || r[0]).toLowerCase();
        var tgt = rec || this.dnsRec(nm, how);
        if (tgt) { tgt.ok = true; if (tgt.ips.length < 8 && tgt.ips.indexOf(ip) < 0) tgt.ips.push(ip); }
        var lst = this.ipNames.get(ip);
        if (!lst) { if (this.ipNames.size < MAX_NAMES) this.ipNames.set(ip, [nm]); }
        else if (lst.length < 5 && lst.indexOf(nm) < 0) lst.push(nm);
      }
      q = rd + rl;
    }
  };
  A.dnsRec = function (name, how) {
    var k = name.toLowerCase(), rec = this.dns.get(k);
    if (!rec) {
      if (this.dns.size >= MAX_NAMES) return null;
      rec = { name: k, how: how, types: {}, q: 0, ips: [], ok: false, nx: false, fail: false };
      this.dns.set(k, rec);
    }
    return rec;
  };
  A.dhcpPacket = function (b, p, end) {
    if (end - p < 240 || u32(b, p + 236) !== 0x63825363) return;
    var hw = mac(b, p + 28), ci = u32(b, p + 12), q = p + 240, host = "", want = 0, type = 0;
    while (q + 2 <= end && b[q] !== 255) {
      if (b[q] === 0) { q++; continue; }
      var l = b[q + 1], v = q + 2;
      if (v + l > end) break;
      if (b[q] === 12) host = clip(latin(b, v, l), 63);
      else if (b[q] === 50 && l === 4) want = u32(b, v);
      else if (b[q] === 53 && l === 1) type = b[v];
      q = v + l;
    }
    if (b[p] !== 1) return;                 // only what the device says about itself
    if (!this.dhcp.has(hw) && this.dhcp.size >= MAX_NAMES) return;
    var rec = this.dhcp.get(hw) || { host: "", ip: "" };
    if (host) rec.host = host;
    var ip = want || ci;
    if (ip && (type === 3 || type === 8 || type === 1 || ci)) rec.ip = ip4s(ip);
    this.dhcp.set(hw, rec);
  };
  A.arpPacket = function (b, p, end, orig) {
    this.count("ARP (finding devices on the local network)", orig);
    if (end - p < 28 || u16(b, p) !== 1 || u16(b, p + 2) !== 0x0800) return;
    var spa = u32(b, p + 14);
    if (!spa) return;
    var ip = ip4s(spa), hw = mac(b, p + 8), set = this.arp.get(ip);
    if (!set) { if (this.arp.size >= MAX_NAMES) return; set = new Set(); this.arp.set(ip, set); }
    if (set.size < 6) set.add(hw);
    if (this.macs.has(ip) || this.macs.size < MAX_NAMES) this.macs.set(ip, hw);
  };
  A.fileName = function (ip, name) {
    var l = this.fileNames.get(ip);
    if (!l) { if (this.fileNames.size < MAX_NAMES) this.fileNames.set(ip, [name]); } else if (l.length < 3 && l.indexOf(name) < 0) l.push(name);
  };

  /* ---------- the file reader: classic pcap and pcapng, fed in pieces ---------- */
  function Reader() {
    this.a = new Analysis();
    this.buf = null; this.pos = 0; this.parts = []; this.have = 0; this.need = 0;
    this.format = ""; this.le = true; this.nano = false; this.link = 1; this.snap = 0;
    this.ifaces = []; this.error = ""; this.read = 0;
  }
  var R = Reader.prototype;
  R.feed = function (chunk) {
    if (this.error) return;
    this.read += chunk.length;
    this.parts.push(chunk); this.have += chunk.length;
    if (this.have < this.need) return;               // a large block is still arriving: do not copy it again and again
    var all = this.parts[0];
    if (this.parts.length > 1) {
      all = new Uint8Array(this.have);
      for (var i = 0, at = 0; i < this.parts.length; i++) { all.set(this.parts[i], at); at += this.parts[i].length; }
    }
    this.buf = all; this.pos = 0; this.need = 0;
    try { this.parse(); } catch (e) { this.error = "This file could not be read to the end: " + (e && e.message || e); }
    var rest = !this.error && this.buf ? this.buf.subarray(this.pos) : null;
    this.parts = rest && rest.length ? [rest] : []; this.have = rest ? rest.length : 0;
    this.buf = null;
  };
  R.parse = function () {
    var b = this.buf, len = b.length;
    if (!this.format) {
      if (len < 4) return;
      var m = u32(b, 0);
      if (m === 0xa1b2c3d4 || m === 0xa1b23c4d) { this.format = "pcap"; this.le = false; this.nano = m === 0xa1b23c4d; }
      else if (m === 0xd4c3b2a1 || m === 0x4d3cb2a1) { this.format = "pcap"; this.le = true; this.nano = m === 0x4d3cb2a1; }
      else if (m === 0x0a0d0d0a) this.format = "pcapng";
      else {
        this.error = (b[0] === 0x1f && b[1] === 0x8b) ? "This is a compressed file. Unpack it first, then choose the capture inside."
          : starts(b, len, "PK") ? "This is a ZIP file. Unpack it first, then choose the capture inside."
          : "This is not a capture file. Packet Autopsy reads .pcap and .pcapng files, as saved by Wireshark, tcpdump and similar programs.";
        return;
      }
    }
    if (this.format === "pcap") {
      if (!this.snap && !this.headerDone) {
        if (len < 24) return;
        this.snap = r32(b, 16, this.le); this.link = r32(b, 20, this.le) & 0xffff; this.headerDone = true; this.pos = 24;
      }
      var div = this.nano ? 1e9 : 1e6;
      while (this.pos + 16 <= len) {
        var o = this.pos, incl = r32(b, o + 8, this.le), orig = r32(b, o + 12, this.le);
        if (incl > 0x4000000) { this.error = "The file is damaged after packet " + this.a.totals.packets + ", so reading stopped there."; return; }
        if (o + 16 + incl > len) { this.need = 16 + incl; return; }
        this.a.packet(b, o + 16, incl, orig < incl ? incl : orig, r32(b, o, this.le) + r32(b, o + 4, this.le) / div, this.link);
        this.pos = o + 16 + incl;
      }
      return;
    }
    while (this.pos + 12 <= len) {
      var p = this.pos;
      if (b[p] === 0x0a && b[p + 1] === 0x0d && b[p + 2] === 0x0d && b[p + 3] === 0x0a) {
        var bom = u32(b, p + 8);
        if (bom === 0x1a2b3c4d) this.le = false; else if (bom === 0x4d3c2b1a) this.le = true;
        else { this.error = "The file is damaged after packet " + this.a.totals.packets + ", so reading stopped there."; return; }
        this.ifaces = [];
      }
      var type = r32(b, p, this.le), bl = r32(b, p + 4, this.le);
      if (bl < 12 || (bl & 3) || bl > 0x4000000) { this.error = "The file is damaged after packet " + this.a.totals.packets + ", so reading stopped there."; return; }
      if (p + bl > len) { this.need = bl; return; }
      var body = p + 8, be = p + bl - 4;
      if (type === 1 && be - body >= 8) {
        var itf = { link: r16(b, body, this.le), div: 1e6 }, q = body + 8;
        if (!this.snap) this.snap = r32(b, body + 4, this.le);
        while (q + 4 <= be) {
          var code = r16(b, q, this.le), ol = r16(b, q + 2, this.le);
          if (code === 0) break;
          if (code === 9 && ol >= 1 && q + 5 <= be) { var tr = b[q + 4]; itf.div = (tr & 0x80) ? Math.pow(2, tr & 0x7f) : Math.pow(10, tr); }
          q += 4 + ((ol + 3) & ~3);
        }
        this.ifaces.push(itf);
      } else if (type === 6 && be - body >= 20) {
        var it = this.ifaces[r32(b, body, this.le)] || this.ifaces[0] || { link: 1, div: 1e6 };
        var cap = r32(b, body + 12, this.le), ol2 = r32(b, body + 16, this.le);
        if (body + 20 + cap > be) cap = be - body - 20;
        this.a.packet(b, body + 20, cap, ol2 < cap ? cap : ol2, stamp((r32(b, body + 4, this.le) * 4294967296 + r32(b, body + 8, this.le)) / it.div), it.link);
      } else if (type === 3 && be - body >= 4) {
        var it3 = this.ifaces[0] || { link: 1 }, ol3 = r32(b, body, this.le), cap3 = Math.min(be - body - 4, ol3);
        this.a.packet(b, body + 4, cap3, ol3, 0, it3.link);
      } else if (type === 2 && be - body >= 20) {
        var it2 = this.ifaces[r16(b, body, this.le)] || this.ifaces[0] || { link: 1, div: 1e6 };
        var cap2 = r32(b, body + 12, this.le), ol4 = r32(b, body + 16, this.le);
        if (body + 20 + cap2 > be) cap2 = be - body - 20;
        this.a.packet(b, body + 20, cap2, ol4 < cap2 ? cap2 : ol4, stamp((r32(b, body + 4, this.le) * 4294967296 + r32(b, body + 8, this.le)) / it2.div), it2.link);
      } else if (type === 4) {
        var n = body;
        while (n + 4 <= be) {
          var rt = r16(b, n, this.le), rl = r16(b, n + 2, this.le), v = n + 4;
          if (rt === 0 || v + rl > be) break;
          var al = rt === 1 ? 4 : rt === 2 ? 16 : 0;
          if (al && rl > al + 1) {
            var z = v + al; while (z < v + rl && b[z] !== 0) z++;
            var nm = latin(b, v + al, z - v - al).toLowerCase();
            if (nm) this.a.fileName(al === 4 ? ip4s(u32(b, v)) : ip6s(hex16(b, v)), clip(nm, 253));
          }
          n = v + ((rl + 3) & ~3);
        }
      }
      this.pos = p + bl;
    }
  };

  /* ---------- turning the counters into the result ---------- */
  function serviceOf(f, port) {
    var name = SERVICES[port];
    if (f.p === 17 && port === 443) return "QUIC (HTTP/3)";
    if (f.tls && (!name || port === 80)) return "TLS (encrypted)";
    if (f.http && !name) return "HTTP";
    if (f.ssh && !name) return "SSH";
    return name || "";
  }
  // pretend: for the built-in example only, a made-up country for each of its made-up addresses
  R.result = function (fileName, fileSize, pretend) {
    var a = this.a, T = a.totals;
    function where(ip) { return pretend ? (pretend[ip] || "") : PT.country(ip); }
    a.flows.forEach(function (f) {
      for (var d = 0; d < 2; d++) { var s = f.st[d]; if (s && s !== DONE) a.sniff(f, d, s, true); f.st[d] = null; }
    });

    var hosts = new Map(), sites = new Map(), services = new Map(), flows = [], creds = [], httpReqs = [];
    var sniNames = new Map();
    function host(ip, k) {
      var h = hosts.get(ip);
      if (!h) { h = { ip: ip, kind: k, packets: 0, to: 0, from: 0, flows: 0, services: {}, first: Infinity, last: 0, peers: new Set() }; hosts.set(ip, h); }
      return h;
    }
    a.flows.forEach(function (f) {
      // which side started it
      var c = f.syn >= 0 ? f.syn : -1;
      if (c < 0 && (f.p === 6 || f.p === 17)) {
        var ka = !!SERVICES[f.ap], kb = !!SERVICES[f.bp];
        if (ka !== kb) c = ka ? 1 : 0;
        else if ((f.ap < 1024) !== (f.bp < 1024)) c = f.ap < 1024 ? 1 : 0;
        else c = f.firstDir;
      }
      if (c < 0) c = f.firstDir;
      var cl = c === 0 ? { ip: f.a, port: f.ap, k: f.ak } : { ip: f.b, port: f.bp, k: f.bk };
      var sv = c === 0 ? { ip: f.b, port: f.bp, k: f.bk } : { ip: f.a, port: f.ap, k: f.ak };
      var out = f.by[c], back = f.by[1 - c], pk = f.n[0] + f.n[1];
      var tp = f.p === 6 ? "TCP" : f.p === 17 ? "UDP" : (PROTO[f.p] || ("IP protocol " + f.p)).replace(/ \(.*/, "");
      var svc = (f.p === 6 || f.p === 17) ? serviceOf(f, sv.port) : tp;
      var state = "";
      if (f.p === 6) state = f.syn < 0 ? "already open" : f.synack ? "connected" : f.rst[1 - c] ? "refused" : f.n[1 - c] ? "connected" : "no answer";
      else if (f.p === 17) state = sv.k === "group" ? "announcement" : f.n[1 - c] ? "answered" : "no reply";
      var label = svc || (tp + " port " + sv.port);
      var sg = services.get(label);
      if (!sg) { sg = { name: label, known: !!svc, packets: 0, bytes: 0, flows: 0 }; services.set(label, sg); }
      sg.packets += pk; sg.bytes += out + back; sg.flows++;

      var site = f.tls && f.tls.name ? f.tls.name : f.http && f.http.host ? f.http.host.replace(/:\d+$/, "") : "";
      if (site) {
        var how = f.tls ? "encrypted (TLS)" : "not encrypted (HTTP)", sk = site + "|" + how + "|" + sv.port;
        var se = sites.get(sk);
        if (!se) { se = { name: site, how: how, port: sv.port, ips: [], flows: 0, bytes: 0, version: f.tls ? f.tls.version : "" }; sites.set(sk, se); }
        se.flows++; se.bytes += out + back;
        if (se.ips.length < 6 && se.ips.indexOf(sv.ip) < 0) se.ips.push(sv.ip);
        var sl = sniNames.get(sv.ip);
        if (!sl) sniNames.set(sv.ip, [site]); else if (sl.length < 5 && sl.indexOf(site) < 0) sl.push(site);
      }
      if (f.http && httpReqs.length < 2000) httpReqs.push({ time: f.first, client: cl.ip, server: sv.ip, port: sv.port, method: f.http.method, host: f.http.host, path: f.http.path, agent: f.http.agent, status: f.res ? f.res.status : 0 });
      if (f.creds) f.creds.forEach(function (cr) { creds.push({ how: cr.how, user: cr.user, passLen: cr.passLen, client: cl.ip, server: sv.ip, port: sv.port, site: site, time: f.first }); });

      [[cl, sv, out, back], [sv, cl, back, out]].forEach(function (e) {
        var me = e[0], other = e[1];
        if (me.k === "group" || me.k === "none") return;
        var h = host(me.ip, me.k);
        h.packets += pk; h.to += e[3]; h.from += e[2]; h.flows++;
        if (f.first < h.first) h.first = f.first;
        if (f.last > h.last) h.last = f.last;
        if (h.peers.size < 2000) h.peers.add(other.ip);
        if (me === sv && label) h.services[label] = 1;
      });
      flows.push({ proto: tp, client: cl.ip, clientPort: cl.port, clientKind: cl.k, server: sv.ip, serverPort: sv.port, serverKind: sv.k,
                   service: label, site: site, packets: pk, sent: out, received: back, first: f.first, last: f.last, state: state,
                   tls: f.tls ? f.tls.version : "", ssh: f.ssh ? (f.ssh[1 - c] || f.ssh[c] || "") : "" });
    });
    flows.sort(function (x, y) { return (y.sent + y.received) - (x.sent + x.received); });

    function namesFor(ip) {
      var d = a.ipNames.get(ip), s = sniNames.get(ip), n = a.fileNames.get(ip), out = [], src = "";
      if (d) { out = d.slice(); src = "DNS answer"; }
      if (s) { s.forEach(function (x) { if (out.indexOf(x) < 0) out.push(x); }); if (!src) src = "name sent when connecting"; }
      if (n) { n.forEach(function (x) { if (out.indexOf(x) < 0) out.push(x); }); if (!src) src = "written in the capture file"; }
      return { names: out.slice(0, 5), source: src };
    }
    // a conversation or login with no site name of its own takes the name the address was looked up by
    flows.forEach(function (f) { if (!f.site && f.serverKind === "public") { var d = a.ipNames.get(f.server) || a.fileNames.get(f.server); if (d) f.site = d[0]; } });
    creds.forEach(function (c) { if (!c.site) { var d = a.ipNames.get(c.server) || a.fileNames.get(c.server); if (d) c.site = d[0]; } });
    var outside = [], local = [];
    hosts.forEach(function (h) {
      var nm = namesFor(h.ip);
      var row = { ip: h.ip, kind: h.kind, country: h.kind === "public" ? where(h.ip) : "", names: nm.names, nameSource: nm.source, packets: h.packets, sent: h.to, received: h.from, flows: h.flows,
                  services: Object.keys(h.services), first: h.first, last: h.last, peers: h.peers.size };
      if (h.kind === "public") outside.push(row);
      else {
        row.mac = a.macs.get(h.ip) || "";
        var dh = row.mac ? a.dhcp.get(row.mac) : null;
        row.device = dh && dh.host ? dh.host : "";
        local.push(row);
      }
    });
    var byIp = new Map(); local.forEach(function (r) { byIp.set(r.ip, r); });
    a.dhcp.forEach(function (d, hw) {          // a device that only asked for an address still counts as seen
      var r = d.host && d.ip ? byIp.get(d.ip) : null;
      if (r && !r.device) { r.device = d.host; if (!r.mac) r.mac = hw; }
    });
    outside.sort(function (x, y) { return (y.sent + y.received) - (x.sent + x.received); });
    var cmap = {}, countries = [];
    outside.forEach(function (h) {
      var c = cmap[h.country];
      if (!c) { c = cmap[h.country] = { code: h.country, name: h.country ? PT.countryName(h.country) : "Not known", addresses: 0, sent: 0, received: 0 }; countries.push(c); }
      c.addresses++; c.sent += h.sent; c.received += h.received;
    });
    countries.sort(function (x, y) { return (y.sent + y.received) - (x.sent + x.received); });
    var ofIp = {}; outside.forEach(function (h) { ofIp[h.ip] = h.country; });
    flows.forEach(function (f) { f.country = f.serverKind === "public" ? (ofIp[f.server] || "") : f.clientKind === "public" ? (ofIp[f.client] || "") : ""; });
    local.sort(function (x, y) { return (y.sent + y.received) - (x.sent + x.received); });

    var dns = [];
    a.dns.forEach(function (r) {
      dns.push({ name: r.name, how: r.how, types: Object.keys(r.types), count: Math.max(r.q, 1), answers: r.ips,
                 status: r.nx ? "does not exist" : r.ok ? "answered" : r.fail ? "failed" : "no answer seen" });
    });
    dns.sort(function (x, y) { return y.count - x.count || (x.name < y.name ? -1 : 1); });

    var transports = Object.keys(a.transport).map(function (k) { return { name: k, packets: a.transport[k][0], bytes: a.transport[k][1] }; })
      .sort(function (x, y) { return y.bytes - x.bytes; });
    var svcList = []; services.forEach(function (s) { svcList.push(s); });
    svcList.sort(function (x, y) { return y.bytes - x.bytes; });
    var siteList = []; sites.forEach(function (s) { siteList.push(s); });
    siteList.sort(function (x, y) { return y.bytes - x.bytes; });

    // timeline: at most 120 bars
    var tl = a.tl, n = T.first === null ? 0 : tl.n + 1, group = Math.max(1, Math.ceil(n / 120)), bars = [];
    for (var i = 0; i < n; i += group) {
      var bb = 0, pp = 0;
      for (var j = i; j < Math.min(n, i + group); j++) { bb += tl.b[j]; pp += tl.p[j]; }
      bars.push({ bytes: bb, packets: pp });
    }
    var links = Object.keys(a.links).map(function (k) { return LINKS[k] || ("link type " + k); }).filter(function (x, i2, arr) { return arr.indexOf(x) === i2; });
    var res = {
      tool: "Packet Autopsy " + PT.VERSION,
      file: { name: fileName || "", size: fileSize || this.read, format: this.format === "pcapng" ? "pcapng" : this.format === "pcap" ? "pcap" : "", links: links, snap: this.snap },
      totals: { packets: T.packets, bytes: T.bytes, first: T.first, last: T.first === null ? null : T.last, seconds: T.first === null ? 0 : Math.max(0, T.last - T.first), truncated: T.truncated },
      unread: Object.keys(a.unread).map(function (k) { return { why: k, packets: a.unread[k] }; }),
      overflow: a.flowOverflow.packets ? { packets: a.flowOverflow.packets, bytes: a.flowOverflow.bytes } : null,
      stopped: this.error || "",
      transports: transports, services: svcList,
      timeline: { start: tl.t0, step: tl.w * group, bars: bars },
      geo: pretend ? "made up for this example" : GEO ? "DB-IP Lite " + GEO.month : "", countries: (pretend || GEO) ? countries : [],
      outside: outside, local: local, sites: siteList, dns: dns, requests: httpReqs, logins: creds, flows: flows, flags: []
    };
    res.flags = flagsFor(res, a);
    return res;
  };

  /* ---------- what stands out ---------- */
  function listSome(items, n) { return items.length > n ? items.slice(0, n).join(", ") + " and " + (items.length - n) + " more" : items.join(", "); }
  function flagsFor(res, a) {
    var F = [], label = new Map();
    res.outside.concat(res.local).forEach(function (h) { label.set(h.ip, h.names.length ? h.ip + " (" + h.names[0] + ")" : h.device ? h.ip + " (" + h.device + ")" : h.ip); });
    function withName(res, ip) { return label.get(ip) || ip; }
    function add(level, title, why, items) { F.push({ level: level, title: title, why: why, items: items || [] }); }

    if (res.logins.length) {
      add("high", res.logins.length === 1 ? "A password was sent in clear text" : res.logins.length + " passwords were sent in clear text",
        "Anyone on the path between the two ends (the same Wi-Fi, the router, the provider) could read them. Change these passwords and use the encrypted version of the service.",
        res.logins.slice(0, 20).map(function (c) { return c.how + " to " + (c.site || c.server) + " port " + c.port + (c.user ? ", user name “" + c.user + "”" : "") + ", password of " + c.passLen + " characters (not shown)"; }));
    }
    // one address trying many doors, or one door on many addresses, with no real conversation
    var tries = new Map();
    res.flows.forEach(function (f) {
      if (f.proto !== "TCP" || (f.state !== "refused" && f.state !== "no answer")) return;
      var t = tries.get(f.client);
      if (!t) { t = { ports: new Map(), hosts: new Map() }; tries.set(f.client, t); }
      var s1 = t.ports.get(f.server); if (!s1) { s1 = new Set(); t.ports.set(f.server, s1); } s1.add(f.serverPort);
      var s2 = t.hosts.get(f.serverPort); if (!s2) { s2 = new Set(); t.hosts.set(f.serverPort, s2); } s2.add(f.server);
    });
    var scans = [], sweeps = [];
    tries.forEach(function (t, src) {
      t.ports.forEach(function (set, dst) { if (set.size >= 20) scans.push(withName(res, src) + " tried " + set.size + " different ports on " + withName(res, dst)); });
      t.hosts.forEach(function (set, port) { if (set.size >= 20) sweeps.push(withName(res, src) + " tried port " + port + (SERVICES[port] ? " (" + SERVICES[port] + ")" : "") + " on " + set.size + " different addresses"); });
    });
    if (scans.length) add("med", "Port scan: one address tried many ports on another", "Trying many ports in a row and getting no real answer is how a scanner looks for open services. It can be a security tool you ran yourself, or someone looking for a way in.", scans.slice(0, 10));
    if (sweeps.length) add("med", "Sweep: one address tried the same port on many others", "This is how a scanner or a worm looks for machines that offer one particular service.", sweeps.slice(0, 10));

    var clearUse = [], insideOut = [], notable = [];
    res.flows.forEach(function (f) {
      if (f.proto !== "TCP" && f.proto !== "UDP") return;
      var real = f.state === "connected" || f.state === "already open" || f.state === "answered";
      if (f.proto === "TCP" && CLEAR[f.serverPort] && real && f.received > 0) clearUse.push(CLEAR[f.serverPort] + " from " + f.client + " to " + withName(res, f.server));
      if (f.proto === "TCP" && INSIDE_ONLY[f.serverPort] && real && (f.serverKind === "public") !== (f.clientKind === "public"))
        insideOut.push(INSIDE_ONLY[f.serverPort] + (f.serverKind === "public" ? " from " + f.client + " out to " + withName(res, f.server) : " from the internet address " + withName(res, f.client) + " in to " + f.server));
      if (NOTABLE[f.serverPort] && real && f.proto === "TCP") notable.push("port " + f.serverPort + " (" + NOTABLE[f.serverPort] + ") from " + f.client + " to " + withName(res, f.server));
    });
    function uniq(l) { return Array.from(new Set(l)); }
    clearUse = uniq(clearUse); insideOut = uniq(insideOut); notable = uniq(notable);
    if (clearUse.length) add("med", "Services that send the login in clear text were used", "FTP, Telnet, POP3 and IMAP on their plain ports do not encrypt anything, including the user name and password. Each has an encrypted replacement.", clearUse.slice(0, 12));
    if (insideOut.length) add("med", "A service meant for the local network crossed the internet", "File sharing, Remote Desktop, Telnet and VNC are meant to stay inside a home or office network. Seeing them cross to or from a public address is worth checking: it is either set up on purpose or a risk.", insideOut.slice(0, 12));

    var clash = [];
    a.arp.forEach(function (set, ip) { if (set.size > 1) clash.push(ip + " was claimed by " + Array.from(set).join(" and ")); });
    if (clash.length) add("med", "One local address was claimed by more than one device", "Two hardware addresses answered for the same IP address. That happens when a device is replaced or two devices are set to the same address, and it is also what an attacker on the local network does to read other people's traffic (ARP spoofing).", clash.slice(0, 10));

    var longNames = res.dns.filter(function (d) { return d.how === "DNS" && (d.name.length > 90 || d.name.split(".").some(function (l) { return l.length > 50; })); });
    if (longNames.length >= 5) add("med", longNames.length + " very long names were looked up", "Normal names are short. Many very long, random-looking names under one domain can mean data is being carried inside name lookups (DNS tunnelling). Some security and tracking services do the same for harmless reasons.", longNames.slice(0, 6).map(function (d) { return clip(d.name, 110); }));
    var real = res.dns.filter(function (d) { return d.how === "DNS"; }), missing = real.filter(function (d) { return d.status === "does not exist"; });
    if (missing.length >= 30 && missing.length * 3 >= real.length) add("med", missing.length + " looked-up names do not exist", "A program that keeps asking for names that do not exist can be badly configured, or it can be malware hunting for its control server among generated names.", missing.slice(0, 8).map(function (d) { return d.name; }));

    var plain = res.sites.filter(function (s) { return s.how.indexOf("not encrypted") === 0; });
    if (plain.length) add("low", plain.length === 1 ? "One website was visited without encryption" : plain.length + " websites were visited without encryption",
      "With plain HTTP, the pages, the addresses and anything typed into them can be read and changed on the way. Many of these are harmless background checks by the system; a page you log in to should never be in this list.",
      [listSome(plain.map(function (s) { return s.name; }), 12)]);
    var old = res.sites.filter(function (s) { return s.version === "TLS 1.0" || s.version === "TLS 1.1" || s.version === "SSL 3.0"; });
    if (old.length) add("low", "Outdated encryption was offered to " + (old.length === 1 ? "one site" : old.length + " sites"), "The program that connected offered nothing newer than " + old[0].version + ", which is no longer considered safe. It is usually old software or an old device.", [listSome(old.map(function (s) { return s.name; }), 10)]);
    if (notable.length) add("low", "Connections on unusual ports", "These ports are not proof of anything, but they are worth a second look if you do not know the program behind them.", notable.slice(0, 10));
    var heavy = res.outside.filter(function (h) { return h.sent >= 20e6 && h.sent >= 4 * h.received; });
    if (heavy.length) add("low", "A lot of data went out to " + (heavy.length === 1 ? "one outside address" : heavy.length + " outside addresses"), "Much more was sent than received. Backups, uploads and video calls look like this, and so does data being taken.",
      heavy.slice(0, 8).map(function (h) { return (h.names[0] ? h.names[0] + " (" + h.ip + ")" : h.ip) + ": " + PT.bytes(h.sent) + " sent, " + PT.bytes(h.received) + " received"; }));
    var bare = res.outside.filter(function (h) { return !h.names.length && h.sent + h.received > 0; });
    if (bare.length && res.dns.length) add("low", bare.length + " of " + res.outside.length + " outside addresses have no name", "No name lookup or site name for them is in this capture. The lookup may have happened before recording started, the name may be hidden (HTTP/3, encrypted DNS), or a program used the number directly.",
      [listSome(bare.slice(0, 8).map(function (h) { return h.ip; }), 8)]);
    if (res.totals.truncated) add("low", "The packets were cut short when recorded", res.totals.truncated + " of " + res.totals.packets + " packets were saved only in part, so some names and logins may be missing. Sizes are still counted in full.", []);
    if (res.unread.length) add("low", "Some packets could not be read", "They are counted in the totals but not in the tables.", res.unread.map(function (u) { return u.packets + " × " + u.why; }));
    if (res.overflow) add("low", "Very many conversations", "After " + MAX_FLOWS + " separate conversations the rest (" + res.overflow.packets + " packets) are counted in the totals only.", []);
    var order = { high: 0, med: 1, low: 2 };
    F.sort(function (x, y) { return order[x.level] - order[y.level]; });
    return F;
  }

  /* ---------- wording and export ---------- */
  PT.bytes = function (n) {
    if (n < 1000) return n + " B";
    var u = ["kB", "MB", "GB", "TB"], i = -1;
    do { n /= 1000; i++; } while (n >= 1000 && i < u.length - 1);
    return (n >= 100 ? n.toFixed(0) : n >= 10 ? n.toFixed(1) : n.toFixed(2)) + " " + u[i];
  };
  PT.span = function (s) {
    if (s < 1) return (s * 1000).toFixed(0) + " ms";
    if (s < 60) return s.toFixed(1) + " seconds";
    if (s < 3600) return Math.floor(s / 60) + " min " + Math.round(s % 60) + " s";
    if (s < 86400) return Math.floor(s / 3600) + " h " + Math.round((s % 3600) / 60) + " min";
    return Math.floor(s / 86400) + " d " + Math.round((s % 86400) / 3600) + " h";
  };
  PT.utc = function (ts) { return ts > 0 && ts < MAX_TIME ? new Date(ts * 1000).toISOString().replace("T", " ").replace(/\.\d+Z$/, " UTC") : ""; };
  PT.levelName = { high: "Serious", med: "Look at", low: "Worth knowing" };
  PT.kindName = { "public": "internet", "private": "local network", shared: "provider or VPN range", link: "local link", loopback: "this computer", group: "group", none: "none" };
  PT.verdict = function (res) {
    var hi = res.flags.filter(function (f) { return f.level === "high"; }).length, me = res.flags.filter(function (f) { return f.level === "med"; }).length;
    if (!res.totals.packets) return { cls: "", head: "No packets in this file", text: "The file is a valid capture, but it is empty." };
    if (hi) return { cls: "high", head: hi === 1 ? "One serious finding" : hi + " serious findings", text: "Read the first entries below before anything else." };
    if (me) return { cls: "med", head: me === 1 ? "One thing to look at" : me + " things to look at", text: "Nothing certain, but worth checking." };
    return { cls: "", head: "Nothing stood out", text: "None of the checks found a problem. That is not proof that the traffic is harmless: most traffic is encrypted and this page sees only who talked to whom." };
  };
  // text from the capture must stay text: no new lines, no markup, no links or images
  function md(s) { return String(s == null ? "" : s).replace(/[\u0000-\u001f\u007f-\u009f\u2028\u2029]+/g, " ").replace(/[\\`*_\[\]<>|!#~&]/g, "\\$&"); }
  function mdTable(head, rows) {
    return "| " + head.join(" | ") + " |\n|" + head.map(function () { return "---"; }).join("|") + "|\n" +
      rows.map(function (r) { return "| " + r.map(md).join(" | ") + " |"; }).join("\n") + "\n";
  }
  PT.report = function (res) {
    var v = PT.verdict(res), o = [];
    o.push("# Packet Autopsy report" + (res.file.name ? ": " + md(res.file.name) : ""), "");
    o.push("**" + v.head + ".** " + v.text, "");
    o.push(mdTable(["", ""], [
      ["File", (res.file.name || "") + " (" + PT.bytes(res.file.size) + ", " + res.file.format + ", " + res.file.links.join(" + ") + ")"],
      ["Recorded", res.totals.first ? PT.utc(res.totals.first) + " to " + PT.utc(res.totals.last) + " (" + PT.span(res.totals.seconds) + ")" : "no time stamps"],
      ["Packets", res.totals.packets], ["Data", PT.bytes(res.totals.bytes)],
      ["Outside addresses", res.outside.length], ["Local devices", res.local.length], ["Conversations", res.flows.length]]));
    if (res.stopped) o.push("> " + md(res.stopped), "");
    o.push("## What stands out", "");
    if (!res.flags.length) o.push("Nothing.", "");
    res.flags.forEach(function (f) {
      o.push("- **" + PT.levelName[f.level] + ": " + f.title + ".** " + f.why);
      f.items.forEach(function (it) { o.push("  - " + md(it)); });
    });
    o.push("", "## Kinds of traffic", "", mdTable(["Service", "Data", "Packets", "Conversations"], res.services.slice(0, 40).map(function (s) { return [s.name, PT.bytes(s.bytes), s.packets, s.flows]; })));
    if (res.countries.length) o.push("## Countries", "", mdTable(["Country", "Addresses", "Sent to it", "Received from it"], res.countries.map(function (c) { return [c.name, c.addresses, PT.bytes(c.sent), PT.bytes(c.received)]; })),
      "Countries are estimates from the address (" + res.geo + "). Large services answer from many countries, and a VPN or proxy shows its own." +
      (res.geo.indexOf("DB-IP") === 0 ? " [IP Geolocation by DB-IP](https://db-ip.com), CC BY 4.0." : ""), "");
    o.push("## Outside addresses", "", mdTable(["Address", "Name", "Country", "Sent to it", "Received from it", "Services", "First seen"],
      res.outside.slice(0, 200).map(function (h) { return [h.ip, h.names.join(", "), PT.countryName(h.country), PT.bytes(h.sent), PT.bytes(h.received), h.services.join(", "), PT.utc(h.first)]; })));
    if (res.outside.length > 200) o.push("Only the 200 busiest of " + res.outside.length + " are listed.", "");
    o.push("## Local devices", "", mdTable(["Address", "Kind", "Device name", "Hardware address", "Sent", "Received", "Talked to"],
      res.local.slice(0, 200).map(function (h) { return [h.ip, PT.kindName[h.kind], h.device || h.names.join(", "), h.mac, PT.bytes(h.received), PT.bytes(h.sent), h.peers + " addresses"]; })));
    if (res.sites.length) o.push("## Sites by name", "", mdTable(["Name", "How", "Port", "Connections", "Data"], res.sites.slice(0, 300).map(function (s) { return [s.name, s.how + (s.version ? ", " + s.version : ""), s.port, s.flows, PT.bytes(s.bytes)]; })));
    if (res.dns.length) o.push("## Names looked up", "", mdTable(["Name", "Asked", "Result", "Answer"], res.dns.slice(0, 300).map(function (d) { return [d.name, d.count + " ×", d.status, d.answers.join(", ")]; })));
    if (res.logins.length) o.push("## Logins seen in clear text", "", mdTable(["How", "To", "Port", "User name", "Password"], res.logins.map(function (c) { return [c.how, c.site || c.server, c.port, c.user, c.passLen + " characters (not shown)"]; })));
    o.push("## Busiest conversations", "", mdTable(["From", "To", "Service", "Sent", "Received", "Result"],
      res.flows.slice(0, 100).map(function (f) { return [f.client, f.server + (f.site ? " (" + f.site + ")" : "") + " port " + f.serverPort, f.service, PT.bytes(f.sent), PT.bytes(f.received), f.state]; })));
    o.push("Made with " + res.tool + ". This report shows who talked to whom. It is not proof that the traffic is harmless.", "");
    return o.join("\n");
  };
  function csvCell(v) {
    v = String(v == null ? "" : v);
    if (/^[=+\-@\t\r]/.test(v)) v = "'" + v;           // never let a spreadsheet run a cell as a formula
    v = v.replace(/([;\t\r\n])(?=[ ]*[=+\-@])/g, "$1'");   // nor a piece of it, where ; or tab separates columns
    return /[",;\t\r\n]/.test(v) ? '"' + v.replace(/"/g, '""') + '"' : v;
  }
  PT.csv = function (res) {
    var rows = [["first seen (UTC)", "last seen (UTC)", "protocol", "from", "from port", "to", "to port", "name", "country", "service", "packets", "bytes sent", "bytes received", "result"]];
    res.flows.forEach(function (f) { rows.push([PT.utc(f.first), PT.utc(f.last), f.proto, f.client, f.clientPort, f.server, f.serverPort, f.site, PT.countryName(f.country || ""), f.service, f.packets, f.sent, f.received, f.state]); });
    return rows.map(function (r) { return r.map(csvCell).join(","); }).join("\r\n") + "\r\n";
  };

  PT.Reader = Reader;
  PT.MAX_FLOWS = MAX_FLOWS;
  PT.analyse = function (bytes, name, pretend) { var r = new Reader(); r.feed(bytes); if (r.error && !r.format) throw new Error(r.error); return r.result(name, bytes.length, pretend); };
  return PT;
});
