/* Packet Autopsy page: reads the chosen file through PT.Reader and draws the result.
   Everything that comes from the capture goes on the page as text (textContent), never as markup. */
(function () {
  "use strict";
  var $ = function (id) { return document.getElementById(id); };
  var root = document.documentElement;
  var RES = null, NAME = "", busy = false, stop = false;

  function unbase64(text) { var bin = atob(text), bytes = new Uint8Array(bin.length); for (var i = 0; i < bin.length; i++) bytes[i] = bin.charCodeAt(i); return bytes; }
  /* The country table is stored compressed; unpack it once, in the background. Without it everything else still works. */
  var geoReady = (typeof DecompressionStream === "function" && typeof Response === "function"
    ? new Response(new Blob([unbase64(PT_GEO)]).stream().pipeThrough(new DecompressionStream("gzip"))).arrayBuffer().then(function (buf) { PT.loadGeo(new Uint8Array(buf)); })
    : Promise.reject()).catch(function () {});

  function el(tag, cls, text) { var e = document.createElement(tag); if (cls) e.className = cls; if (text != null) e.textContent = text; return e; }
  function show(e, on) { e.hidden = !on; }
  function note(text, kind) { var m = $("msg"); m.className = "note" + (kind ? " " + kind : ""); m.textContent = text; show(m, !!text); }
  function num(n) { return Number(n).toLocaleString("en-US"); }
  function when(ts) { return ts ? new Date(ts * 1000).toLocaleString(undefined, { year: "numeric", month: "short", day: "numeric", hour: "2-digit", minute: "2-digit", second: "2-digit" }) : ""; }
  function clock(ts) { return ts ? new Date(ts * 1000).toLocaleTimeString(undefined, { hour: "2-digit", minute: "2-digit", second: "2-digit" }) : ""; }

  /* ---------- dark / light ---------- */
  try { if (localStorage.getItem("packetautopsy-mode") === "light") root.setAttribute("data-mode", "light"); } catch (e) {}
  $("mode").addEventListener("click", function () {
    var light = root.getAttribute("data-mode") !== "light";
    if (light) root.setAttribute("data-mode", "light"); else root.removeAttribute("data-mode");
    try { localStorage.setItem("packetautopsy-mode", light ? "light" : "dark"); } catch (e) {}
  });

  /* ---------- choosing a file ---------- */
  var drop = $("drop");
  $("pick").addEventListener("click", function () { $("file").click(); });
  $("file").addEventListener("change", function () { if (this.files[0]) open(this.files[0]); this.value = ""; });
  ["dragenter", "dragover"].forEach(function (ev) { drop.addEventListener(ev, function (e) { e.preventDefault(); drop.classList.add("over"); }); });
  ["dragleave", "drop"].forEach(function (ev) { drop.addEventListener(ev, function (e) { e.preventDefault(); drop.classList.remove("over"); }); });
  drop.addEventListener("drop", function (e) { var f = e.dataTransfer && e.dataTransfer.files[0]; if (f) open(f); });
  // a file dropped anywhere else must not replace the page
  window.addEventListener("dragover", function (e) { e.preventDefault(); });
  window.addEventListener("drop", function (e) { e.preventDefault(); });
  $("cancel").addEventListener("click", function () { stop = true; });
  $("example").addEventListener("click", function () {
    open(new File([unbase64(PT_EXAMPLE)], "example-home-network.pcapng.gz"), PT_PLACES);
  });

  // pretend: made-up countries for the made-up addresses of the built-in example
  function open(file, pretend) {
    if (busy) return;
    var shown = file.name.replace(/\.gz$/i, "");
    if (/\.etl$/i.test(file.name)) { note("This is a Packet Monitor log (.etl), which has to be converted first. In an administrator terminal run:  pktmon etl2pcap \"" + file.name + "\" --out capture.pcapng  and open capture.pcapng here.", "warn"); return; }
    busy = true; stop = false; RES = null; NAME = shown;
    show($("result"), false); note("");
    show($("progress"), true); $("fill").style.width = "0"; $("status").textContent = "Reading " + shown + " …";
    var fn = $("file-name"); fn.textContent = shown; show(fn, true);
    read(file, pretend).then(function (res) {
      busy = false; show($("progress"), false);
      if (!res) { note("Stopped. Nothing was kept.", ""); return; }
      RES = res;
      if (res.stopped) note(res.stopped + " What was read up to that point is shown below.", "warn");
      draw(res);
    }, function (err) {
      busy = false; show($("progress"), false);
      note(err && err.message ? err.message : String(err), "err");
    });
  }

  function read(file, pretend) {
    var reader = new PT.Reader(), taken = 0, last = 0, t0 = Date.now();
    return file.slice(0, 2).arrayBuffer().then(function (h) {
      var head = new Uint8Array(h), stream = file.stream();
      if (head[0] === 0x1f && head[1] === 0x8b) {
        if (typeof DecompressionStream !== "function") throw new Error("This is a compressed (.gz) file and this browser cannot unpack it. Unpack it first, then choose the capture inside.");
        var meter = new TransformStream({ transform: function (chunk, ctl) { taken += chunk.byteLength; ctl.enqueue(chunk); } });
        stream = stream.pipeThrough(meter).pipeThrough(new DecompressionStream("gzip"));
      } else stream = stream.pipeThrough(new TransformStream({ transform: function (chunk, ctl) { taken += chunk.byteLength; ctl.enqueue(chunk); } }));
      var rd = stream.getReader();
      function step() {
        return rd.read().then(function (r) {
          if (stop) { rd.cancel().catch(function () {}); return null; }
          if (r.done) return reader;
          reader.feed(r.value);
          if (reader.error) {
            rd.cancel().catch(function () {});
            if (!reader.format) throw new Error(reader.error);
            return reader;
          }
          var now = Date.now();
          if (now - last > 80) {
            last = now;
            $("fill").style.width = (file.size ? Math.min(100, 100 * taken / file.size) : 0).toFixed(1) + "%";
            $("status").textContent = num(reader.a.totals.packets) + " packets · " + PT.bytes(taken) + " of " + PT.bytes(file.size);
            return new Promise(function (ok) { setTimeout(ok, 0); }).then(step);     // let the page repaint
          }
          return step();
        });
      }
      return step();
    }).then(function (r) {
      if (!r) return null;
      if (!r.format) throw new Error(file.size < 4 ? "This file is empty." : "This is not a capture file. Packet Autopsy reads .pcap and .pcapng files, as saved by Wireshark, tcpdump and similar programs.");
      return geoReady.then(function () {
        var res = r.result(NAME, file.size, pretend);
        res.readMs = Date.now() - t0;
        return res;
      });
    }, function (err) {
      if (err && /decod|compress|gzip|inflate/i.test(String(err.message || err)) && !reader.format) throw new Error("This compressed file is damaged and could not be unpacked.");
      if (reader.format && reader.a.totals.packets) { reader.error = reader.error || "The file could not be read to the end."; return reader.result(NAME, file.size); }
      throw err;
    });
  }

  /* ---------- tables ---------- */
  // cols: [{h: heading, num: right-aligned, cell: function(row, td)}]; shows `limit` rows, more on request
  function table(id, cols, rows, opt) {
    opt = opt || {};
    var t = $(id), limit = opt.limit || 200, shown = limit;
    function paint(list) {
      t.textContent = "";
      var thead = el("thead"), tr = el("tr");
      cols.forEach(function (c) { var th = el("th", c.num ? "num" : "", c.h); th.scope = "col"; tr.appendChild(th); });
      thead.appendChild(tr); t.appendChild(thead);
      var body = el("tbody");
      list.slice(0, shown).forEach(function (r) {
        var row = el("tr");
        cols.forEach(function (c) { var td = el("td", (c.num ? "num " : "") + (c.cls || "")); var v = c.cell(r, td); if (v != null) td.textContent = v; row.appendChild(td); });
        body.appendChild(row);
      });
      if (!list.length) { var e = el("tr"), ed = el("td", "k", opt.empty || "Nothing to show."); ed.colSpan = cols.length; e.appendChild(ed); body.appendChild(e); }
      if (list.length > shown) {
        var m = el("tr", "more"), md = el("td"), b = el("button", "btn btn-sm", "Show " + num(Math.min(list.length - shown, 1000)) + " more of " + num(list.length));
        md.colSpan = cols.length; b.type = "button";
        b.addEventListener("click", function () { shown += 1000; paint(list); });
        md.appendChild(b); m.appendChild(md); body.appendChild(m);
      }
      t.appendChild(body);
      if (opt.count) $(opt.count).textContent = list.length === rows.length ? num(rows.length) + " in all" : num(list.length) + " of " + num(rows.length);
    }
    paint(rows);
    if (opt.filter) {
      var q = $(opt.filter);
      q.value = "";
      q.oninput = function () {
        var words = q.value.toLowerCase().split(/\s+/).filter(Boolean);
        shown = limit;
        paint(words.length ? rows.filter(function (r) { var hay = opt.text(r).toLowerCase(); return words.every(function (w) { return hay.indexOf(w) >= 0; }); }) : rows);
      };
    }
  }
  function two(td, main, sub) { td.appendChild(document.createTextNode(main)); if (sub) td.appendChild(el("span", "sub", sub)); }
  function meter(td, share, hot) { td.className += " meter"; var i = el("i", hot ? "hot" : ""); i.style.width = Math.max(0.5, 100 * share).toFixed(1) + "%"; td.appendChild(i); }

  /* ---------- the result ---------- */
  function draw(res) {
    var v = PT.verdict(res), T = res.totals;
    $("sum").className = "sum" + (v.cls ? " " + v.cls : "");
    $("sum-head").textContent = v.head; $("sum-text").textContent = v.text;
    var fl = $("flags"); fl.textContent = "";
    res.flags.forEach(function (f) {
      var box = el("div", "flag " + f.level), t = el("div", "t");
      t.appendChild(el("span", "pill " + (f.level === "high" ? "hot" : f.level === "med" ? "warn" : ""), PT.levelName[f.level]));
      t.appendChild(el("span", "", f.title));
      box.appendChild(t); box.appendChild(el("div", "w", f.why));
      if (f.items.length) { var ul = el("ul"); f.items.forEach(function (it) { ul.appendChild(el("li", "", it)); }); box.appendChild(ul); }
      fl.appendChild(box);
    });

    var facts = $("facts"); facts.textContent = "";
    [[num(T.packets), "packets"], [PT.bytes(T.bytes), "of traffic"], [T.first ? PT.span(T.seconds) : "–", "recorded"], [num(res.outside.length), res.outside.length === 1 ? "outside address" : "outside addresses"]]
      .forEach(function (f) { var b = el("div", "fact"); b.appendChild(el("b", "", f[0])); b.appendChild(el("span", "", f[1])); facts.appendChild(b); });
    var kv = $("about-file"); kv.textContent = "";
    function row(k, val) { kv.appendChild(el("dt", "", k)); kv.appendChild(el("dd", "", val)); }
    row("File", res.file.name + " · " + PT.bytes(res.file.size) + " · " + res.file.format + (res.file.links.length ? " · " + res.file.links.join(" + ") : ""));
    row("From", T.first ? when(T.first) : "no time stamps in the file");
    if (T.first) row("To", when(T.last));
    row("Seen in it", num(res.local.length) + (res.local.length === 1 ? " local device, " : " local devices, ") + num(res.flows.length) + (res.flows.length === 1 ? " conversation, " : " conversations, ") + num(res.dns.length) + " looked-up names");

    chart(res);

    $("transports").textContent = res.transports.map(function (t) { return t.name + " " + PT.bytes(t.bytes); }).join(" · ");
    var top = res.services.length ? res.services[0].bytes || 1 : 1;
    table("services", [
      { h: "Service", cell: function (s) { return s.name; } },
      { h: "", cell: function (s, td) { meter(td, s.bytes / top, s === res.services[0]); } },
      { h: "Data", num: 1, cell: function (s) { return PT.bytes(s.bytes); } },
      { h: "Packets", num: 1, cell: function (s) { return num(s.packets); } },
      { h: "Conversations", num: 1, cell: function (s) { return num(s.flows); } }
    ], res.services, { limit: 60 });

    $("outside-head").textContent = "Outside addresses (" + num(res.outside.length) + ")";
    var otop = res.outside.length ? (res.outside[0].sent + res.outside[0].received) || 1 : 1;
    table("outside", [
      { h: "Address", cls: "addr", cell: function (h, td) { two(td, h.names.length ? h.names[0] : h.ip, (h.names.length ? h.ip + (h.names.length > 1 ? " · also " + h.names.slice(1).join(", ") : "") : "no name in this recording") + (h.country ? " · " + PT.countryName(h.country) : "")); } },
      { h: "", cell: function (h, td) { meter(td, (h.sent + h.received) / otop, h === res.outside[0]); } },
      { h: "Sent to it", num: 1, cell: function (h) { return PT.bytes(h.sent); } },
      { h: "Received from it", num: 1, cell: function (h) { return PT.bytes(h.received); } },
      { h: "Services", cell: function (h) { return h.services.join(", "); } },
      { h: "First seen", cls: "nw", cell: function (h) { return clock(h.first); } }
    ], res.outside, { filter: "outside-q", count: "outside-n", text: function (h) { return h.ip + " " + h.names.join(" ") + " " + h.services.join(" ") + " " + PT.countryName(h.country); }, empty: "No address on the internet appears in this recording." });

    show($("sites-sec"), res.sites.length > 0);
    $("sites-head").textContent = "Sites by name (" + num(res.sites.length) + ")";
    table("sites", [
      { h: "Name", cell: function (s) { return s.name; } },
      { h: "How", cell: function (s, td) { two(td, s.how, (s.version ? s.version + " · " : "") + "port " + s.port); } },
      { h: "Address", cell: function (s) { return s.ips.join(", "); } },
      { h: "Connections", num: 1, cell: function (s) { return num(s.flows); } },
      { h: "Data", num: 1, cell: function (s) { return PT.bytes(s.bytes); } }
    ], res.sites, { filter: "sites-q", count: "sites-n", text: function (s) { return s.name + " " + s.how + " " + s.ips.join(" "); } });

    show($("dns-sec"), res.dns.length > 0);
    $("dns-head").textContent = "Names looked up (" + num(res.dns.length) + ")";
    table("dns", [
      { h: "Name", cell: function (d, td) { two(td, d.name, d.how === "DNS" ? "" : d.how + ", a local-network lookup"); } },
      { h: "Asked", num: 1, cell: function (d) { return num(d.count) + " ×"; } },
      { h: "Result", cls: "nw", cell: function (d) { return d.status; } },
      { h: "Answer", cell: function (d) { return d.answers.join(", "); } }
    ], res.dns, { filter: "dns-q", count: "dns-n", text: function (d) { return d.name + " " + d.status + " " + d.answers.join(" "); } });

    show($("logins-sec"), res.logins.length > 0);
    table("logins", [
      { h: "How", cell: function (c) { return c.how; } },
      { h: "To", cell: function (c, td) { two(td, c.site || c.server, (c.site ? c.server + " · " : "") + "port " + c.port); } },
      { h: "From", cell: function (c) { return c.client; } },
      { h: "User name", cell: function (c) { return c.user || "(none)"; } },
      { h: "Password", cell: function (c) { return c.passLen + " characters, not shown"; } },
      { h: "When", cls: "nw", cell: function (c) { return clock(c.time); } }
    ], res.logins);

    show($("requests-sec"), res.requests.length > 0);
    $("requests-head").textContent = "Unencrypted web requests (" + num(res.requests.length) + ")";
    table("requests", [
      { h: "When", cls: "nw", cell: function (r) { return clock(r.time); } },
      { h: "From", cell: function (r) { return r.client; } },
      { h: "Request", cell: function (r, td) { two(td, r.method + " " + (r.host || r.server) + r.path, r.agent); } },
      { h: "Answer", num: 1, cell: function (r) { return r.status || ""; } }
    ], res.requests, { limit: 100 });

    show($("local-sec"), res.local.length > 0);
    $("local-head").textContent = "Devices on the local network (" + num(res.local.length) + ")";
    table("local", [
      { h: "Address", cell: function (h, td) { two(td, h.ip, PT.kindName[h.kind]); } },
      { h: "Device", cell: function (h, td) { two(td, h.device || h.names[0] || "", h.mac); } },
      { h: "Sent", num: 1, cell: function (h) { return PT.bytes(h.received); } },
      { h: "Received", num: 1, cell: function (h) { return PT.bytes(h.sent); } },
      { h: "Talked to", num: 1, cell: function (h) { return num(h.peers) + (h.peers === 1 ? " address" : " addresses"); } }
    ], res.local, { limit: 100 });

    $("flows-head").textContent = "Conversations (" + num(res.flows.length) + ")";
    table("flows", [
      { h: "From", cell: function (f, td) { two(td, f.client, f.clientPort ? "port " + f.clientPort : ""); } },
      { h: "To", cls: "addr", cell: function (f, td) { two(td, f.site || f.server, (f.site ? f.server + " · " : "") + (f.serverPort ? "port " + f.serverPort : "") + (f.country ? " · " + PT.countryName(f.country) : "")); } },
      { h: "Service", cell: function (f, td) { two(td, f.service, f.tls || f.ssh || ""); } },
      { h: "Sent", num: 1, cell: function (f) { return PT.bytes(f.sent); } },
      { h: "Received", num: 1, cell: function (f) { return PT.bytes(f.received); } },
      { h: "Result", cls: "nw", cell: function (f, td) { two(td, f.state, clock(f.first)); } }
    ], res.flows, { filter: "flows-q", count: "flows-n", limit: 200,
      text: function (f) { return f.client + " " + f.server + " " + f.site + " " + f.service + " " + f.proto + " " + f.serverPort + " " + f.clientPort + " " + f.state + " " + PT.countryName(f.country); } });

    world(res);
    show($("result"), true);
  }

  /* the map: a land outline with one dot per country, sized by its share of the traffic */
  function world(res) {
    var known = res.countries.filter(function (c) { return c.code; });
    show($("world-sec"), res.countries.length > 0);
    if (!res.countries.length) return;
    $("world-note").textContent = /^made up/.test(res.geo)
      ? "The addresses in the example are invented and belong to no country, so the countries shown for them are invented too. With your own recording they come from the table built into this page."
      : known.length + (known.length === 1 ? " country" : " countries") + " among the outside addresses, by amount of traffic.";
    var ns = "http://www.w3.org/2000/svg", box = $("map"), svg = document.createElementNS(ns, "svg");
    box.textContent = "";
    svg.setAttribute("viewBox", "0 30 1000 410"); svg.setAttribute("role", "img");
    svg.setAttribute("aria-label", "World map with a dot on each country the recording reached: " + known.slice(0, 12).map(function (c) { return c.name; }).join(", "));
    var land = document.createElementNS(ns, "path"); land.setAttribute("class", "land"); land.setAttribute("d", PT_LAND); svg.appendChild(land);
    var top = known.length ? (known[0].sent + known[0].received) || 1 : 1;
    var named = [];
    known.slice().reverse().forEach(function (c, i, arr) {
      var pt = PT_POINTS[c.code]; if (!pt) return;
      var x = (pt[0] + 180) / 360 * 1000, y = (90 - pt[1]) / 180 * 500, r = 5 + 17 * Math.sqrt((c.sent + c.received) / top);
      var dot = document.createElementNS(ns, "circle"), tip = document.createElementNS(ns, "title");
      dot.setAttribute("cx", x.toFixed(1)); dot.setAttribute("cy", y.toFixed(1)); dot.setAttribute("r", r.toFixed(1));
      tip.textContent = c.name + ": " + c.addresses + (c.addresses === 1 ? " address, " : " addresses, ") + PT.bytes(c.sent + c.received);
      dot.appendChild(tip); svg.appendChild(dot);
      named.push([x, y, r, c.code]);
    });
    // name the busiest countries, skipping a label that would sit on top of one already placed
    var placed = [];
    named.reverse().slice(0, 12).forEach(function (n) {
      var x = n[0], y = n[1], r = n[2];
      if (placed.some(function (q) { return Math.abs(q[0] - x) < 46 && Math.abs(q[1] - y) < 16; })) return;
      placed.push(n);
      {
        var t = document.createElementNS(ns, "text"), left = x > 880;
        t.setAttribute("x", (left ? x - r - 5 : x + r + 5).toFixed(1)); t.setAttribute("y", (y + 4.5).toFixed(1));
        if (left) t.setAttribute("text-anchor", "end");
        t.textContent = n[3]; svg.appendChild(t);
      }
    });
    box.appendChild(svg);
    table("countries", [
      { h: "Country", cell: function (c) { return c.name + (c.code ? " (" + c.code + ")" : ""); } },
      { h: "", cell: function (c, td) { meter(td, (c.sent + c.received) / ((res.countries[0].sent + res.countries[0].received) || 1), c === res.countries[0]); } },
      { h: "Addresses", num: 1, cell: function (c) { return num(c.addresses); } },
      { h: "Sent to it", num: 1, cell: function (c) { return PT.bytes(c.sent); } },
      { h: "Received from it", num: 1, cell: function (c) { return PT.bytes(c.received); } }
    ], res.countries, { limit: 300 });
  }

  function chart(res) {
    var box = $("chart"), bars = res.timeline.bars, ns = "http://www.w3.org/2000/svg";
    box.textContent = "";
    var W = 720, H = 130, svg = document.createElementNS(ns, "svg");
    svg.setAttribute("viewBox", "0 0 " + W + " " + H); svg.setAttribute("preserveAspectRatio", "none"); svg.setAttribute("role", "img");
    var max = 0, peak = 0;
    bars.forEach(function (b, i) { if (b.bytes > max) { max = b.bytes; peak = i; } });
    svg.setAttribute("aria-label", "Amount of traffic over the time of the recording" + (bars.length ? ", highest at " + clock(res.timeline.start + peak * res.timeline.step) : ""));
    var w = bars.length ? W / bars.length : W;
    bars.forEach(function (b, i) {
      if (!b.bytes) return;
      var h = Math.max(1.5, (H - 8) * b.bytes / max), r = document.createElementNS(ns, "rect");
      r.setAttribute("x", (i * w + (w > 3 ? 0.5 : 0)).toFixed(2)); r.setAttribute("width", Math.max(0.6, w - (w > 3 ? 1 : 0)).toFixed(2));
      r.setAttribute("y", (H - h).toFixed(2)); r.setAttribute("height", h.toFixed(2));
      if (i === peak) r.setAttribute("class", "peak");
      svg.appendChild(r);
    });
    box.appendChild(svg);
    var T = res.totals;
    $("axis-a").textContent = T.first ? clock(T.first) : "";
    $("axis-b").textContent = T.first ? clock(T.last) : "";
    $("axis-mid").textContent = bars.length && max ? "each bar is " + PT.span(res.timeline.step) + " · highest " + PT.bytes(max) : "no time stamps to draw";
  }

  /* ---------- saving ---------- */
  function save(text, name, type) {
    var url = URL.createObjectURL(new Blob([text], { type: type })), a = document.createElement("a");
    a.href = url; a.download = name; document.body.appendChild(a); a.click(); a.remove();
    setTimeout(function () { URL.revokeObjectURL(url); }, 2000);
  }
  function base() { return (NAME || "capture").replace(/\.(pcapng|pcap|cap)$/i, "").replace(/[^\w.-]+/g, "_").slice(0, 80) || "capture"; }
  function flash(btn, text) { var old = btn.textContent; btn.textContent = text; setTimeout(function () { btn.textContent = old; }, 1400); }
  $("save-md").addEventListener("click", function () { if (RES) save(PT.report(RES), base() + "-packetautopsy.md", "text/markdown"); });
  $("save-csv").addEventListener("click", function () { if (RES) save("﻿" + PT.csv(RES), base() + "-conversations.csv", "text/csv"); });
  $("save-json").addEventListener("click", function () { if (RES) save(JSON.stringify(RES, null, 1), base() + "-packetautopsy.json", "application/json"); });
  $("copy-md").addEventListener("click", function () {
    if (!RES) return;
    var btn = this, text = PT.report(RES);
    (navigator.clipboard && navigator.clipboard.writeText ? navigator.clipboard.writeText(text) : Promise.reject()).then(function () { flash(btn, "Copied"); }, function () {
      var ta = document.createElement("textarea"); ta.value = text; document.body.appendChild(ta); ta.select();
      var ok = false; try { ok = document.execCommand("copy"); } catch (e) {}
      ta.remove(); flash(btn, ok ? "Copied" : "Could not copy");
    });
  });
  $("print").addEventListener("click", function () { window.print(); });

  if (typeof PT === "undefined" || !PT.Reader) { var f = $("fatal"); f.textContent = "This copy of the page is damaged and cannot work. Download it again."; show(f, true); }
  else if (!(window.File && File.prototype.stream && window.TransformStream)) { var f2 = $("fatal"); f2.textContent = "This browser is too old to read files in the page. Use a current Chrome, Edge, Firefox or Safari."; show(f2, true); }
})();
