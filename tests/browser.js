/* Opens the built page in Chrome and checks it end to end.
     NODE_PATH=<folder with playwright> node tests/browser.js [--shots]
*/
"use strict";
const { chromium } = require("playwright");
const path = require("path");
const fs = require("fs");
const assert = require("assert");
const M = require("./make_sample.js");

const page_url = "file:///" + path.join(__dirname, "..", "packetautopsy.html").replace(/\\/g, "/");
const shots = process.argv.includes("--shots");
const docs = path.join(__dirname, "..", "docs");
const tmp = fs.mkdtempSync(path.join(require("os").tmpdir(), "pt-"));

(async () => {
  const browser = await chromium.launch({ channel: "chrome" });
  const problems = [];
  async function fresh(opt) {
    const ctx = await browser.newContext(Object.assign({ viewport: { width: 1100, height: 900 }, acceptDownloads: true }, opt || {}));
    const p = await ctx.newPage();
    p.on("pageerror", e => problems.push("page error: " + e));
    p.on("console", m => { if (m.type() === "error" || /Content Security Policy/i.test(m.text())) problems.push("console: " + m.text()); });
    p.on("request", r => { if (!/^(file|data|blob):/.test(r.url())) problems.push("network request: " + r.url()); });
    await p.goto(page_url);
    return p;
  }
  const text = (p, sel) => p.locator(sel).innerText();

  // 1. start screen
  let p = await fresh();
  assert.strictEqual(await p.title(), "Packet Autopsy");
  assert.ok(await p.locator("#result").isHidden() && await p.locator("#fatal").isHidden());
  assert.ok(await p.locator("#howto pre").first().isHidden());
  if (shots) await p.screenshot({ path: path.join(docs, "start-dark.png"), fullPage: true });
  await p.click("#howto summary");
  assert.match(await text(p, "#howto"), /pktmon etl2pcap capture\.etl --out capture\.pcapng/);
  await p.click("#howto summary");

  // 2. the example
  await p.click("#example");
  await p.waitForSelector("#result:not([hidden])");
  assert.match((await text(p, "#file-name")).toLowerCase(), /^example-home-network\.pcapng$/);
  assert.match(await text(p, "#sum-head"), /one serious finding/i);
  assert.match(await text(p, "#flags"), /4 passwords were sent in clear text/);
  assert.match(await text(p, "#flags"), /192\.168\.1\.66 tried 37 different ports on 192\.168\.1\.23 \(ANNAS-LAPTOP\)/);
  const whole = await p.evaluate(() => document.body.innerText);
  for (const secret of ["Sunflower-2019", "router-pass-1", "holiday-photos-22", "mailbox-pass-3"]) assert.ok(!whole.includes(secret), "a password is on the page");
  assert.match(await text(p, "#facts"), /11,710\s*packets/i);
  assert.match(await text(p, "#facts"), /16\.7 MB/);
  assert.match(await text(p, "#outside tbody tr:first-child"), /video\.example\.net[\s\S]*198\.51\.100\.150[\s\S]*HTTPS/);
  assert.match(await text(p, "#outside-head"), /\(11\)/);
  assert.match(await text(p, "#services tbody tr:first-child"), /^HTTPS/);
  assert.match(await text(p, "#local"), /ANNAS-LAPTOP[\s\S]*02:00:00:00:00:23/);
  assert.match(await text(p, "#logins"), /web form[\s\S]*oldforum\.example[\s\S]*anna[\s\S]*14 characters, not shown/);
  assert.ok(await p.locator("#chart rect").count() >= 5);
  // countries and the map (made up for the example, and the page says so)
  assert.match(await text(p, "#world-note"), /invented too/);
  assert.strictEqual(await p.locator("#map circle").count(), 8);
  assert.match(await text(p, "#countries tbody tr:first-child"), /^Netherlands \(NL\)/);
  assert.match(await text(p, "#outside tbody tr:first-child"), /Netherlands/);
  assert.match(await p.locator("#map circle title").first().textContent(), /: 1 address, /);
  assert.strictEqual(await p.locator("#world-sec a").getAttribute("href"), "https://db-ip.com");
  assert.strictEqual(await p.locator("#chart rect.peak").count(), 1);
  // filters
  await p.fill("#outside-q", "ssh");
  assert.strictEqual(await p.locator("#outside tbody tr").count(), 1);
  assert.match(await text(p, "#outside-n"), /^1 of 11$/);
  await p.fill("#outside-q", "");
  await p.fill("#flows-q", "refused 192.168.1.66");
  assert.match(await text(p, "#flows-n"), /^37 of /);
  await p.fill("#flows-q", "no-such-thing");
  assert.match(await text(p, "#flows tbody"), /Nothing to show/);
  await p.fill("#flows-q", "");
  await p.fill("#dns-q", "does not exist");
  assert.match(await text(p, "#dns tbody"), /^printer\.home/);
  await p.fill("#dns-q", "");
  if (shots) {
    await p.screenshot({ path: path.join(docs, "result-dark.png"), clip: { x: 0, y: 0, width: 1100, height: 1500 }, fullPage: true });
    const y = await p.evaluate(() => document.getElementById("world-sec").getBoundingClientRect().top + scrollY - 20);
    await p.screenshot({ path: path.join(docs, "map-dark.png"), clip: { x: 0, y, width: 1100, height: 1200 }, fullPage: true });
    const y2 = await p.evaluate(() => document.getElementById("outside-sec").getBoundingClientRect().top + scrollY - 20);
    await p.screenshot({ path: path.join(docs, "tables-dark.png"), clip: { x: 0, y: y2, width: 1100, height: 1300 }, fullPage: true });
  }

  // 3. saving
  const grab = async sel => { const [d] = await Promise.all([p.waitForEvent("download"), p.click(sel)]); const f = path.join(tmp, d.suggestedFilename()); await d.saveAs(f); return [d.suggestedFilename(), fs.readFileSync(f, "utf8")]; };
  let [name, body] = await grab("#save-md");
  assert.strictEqual(name, "example-home-network-packetautopsy.md");
  assert.ok(body.startsWith("# Packet Autopsy report: example-home-network.pcapng") && body.includes("| 198.51.100.150 | video.example.net |"));
  [name, body] = await grab("#save-csv");
  assert.strictEqual(name, "example-home-network-conversations.csv");
  assert.ok(body.charCodeAt(0) === 0xfeff && body.split("\r\n").length > 60);
  [name, body] = await grab("#save-json");
  const json = JSON.parse(body);
  assert.strictEqual(json.totals.packets, 11710); assert.strictEqual(json.logins.length, 4);
  assert.ok(!body.includes("Sunflower-2019"));

  // 4. light mode is remembered
  await p.click("#mode");
  assert.strictEqual(await p.evaluate(() => document.documentElement.getAttribute("data-mode")), "light");
  if (shots) { await p.evaluate(() => scrollTo(0, 0)); await p.screenshot({ path: path.join(docs, "result-light.png"), clip: { x: 0, y: 560, width: 1100, height: 1300 }, fullPage: true }); }
  await p.reload();
  assert.strictEqual(await p.evaluate(() => document.documentElement.getAttribute("data-mode")), "light");
  await p.click("#mode");

  // 5. files from disk: classic pcap, a compressed one, and things that are not captures
  const c = new M.Capture(1700000000);
  c.talk({ mac: "02:00:00:00:00:23", ip: "192.168.1.23", port: 50001 }, { mac: "02:00:00:00:00:01", ip: "203.0.113.5", port: 443 }, [[">", M.clientHello("<img src=x onerror=alert(1)>.example")], ["<", Buffer.alloc(500, 1)]]);
  fs.writeFileSync(path.join(tmp, "small.pcap"), c.pcap());
  fs.writeFileSync(path.join(tmp, "small.pcap.gz"), require("zlib").gzipSync(c.pcap()));
  fs.writeFileSync(path.join(tmp, "notes.txt"), "just some text");
  fs.writeFileSync(path.join(tmp, "bad.gz"), Buffer.concat([Buffer.from([0x1f, 0x8b, 8, 0, 0, 0, 0, 0]), Buffer.alloc(40, 0x55)]));
  fs.writeFileSync(path.join(tmp, "empty.pcap"), Buffer.alloc(0));
  fs.writeFileSync(path.join(tmp, "PktMon.etl"), Buffer.alloc(64, 1));
  const cut = Buffer.from(c.pcap()); cut.writeUInt32LE(0xffffffff, 24 + 16 + cut.readUInt32LE(24 + 8) + 8);
  fs.writeFileSync(path.join(tmp, "damaged.pcap"), cut);
  const choose = async f => { await p.setInputFiles("#file", path.join(tmp, f)); await p.waitForFunction(() => document.getElementById("progress").hidden); };
  await choose("small.pcap");
  assert.match(await text(p, "#sum-head"), /nothing stood out/i);
  assert.match(await text(p, "#sites"), /<img src=x onerror=alert\(1\)>\.example/);      // shown as text, not run
  assert.strictEqual(await p.locator("#result img").count(), 0);
  assert.ok(await p.locator("#logins-sec").isHidden() && await p.locator("#dns-sec").isHidden());
  // a real address is looked up in the table built into the page
  const known = JSON.parse(fs.readFileSync(path.join(__dirname, "geo-checks.json"), "utf8")).filter(k => !k[0].includes(":") && k[1]);
  const g = new M.Capture(1700000000);
  g.talk({ mac: "02:00:00:00:00:23", ip: "192.168.1.23", port: 50001 }, { mac: "02:00:00:00:00:01", ip: known[0][0], port: 443 }, [[">", M.clientHello("real.example")], ["<", Buffer.alloc(500, 1)]]);
  fs.writeFileSync(path.join(tmp, "real.pcap"), g.pcap());
  await choose("real.pcap");
  const cname = await p.evaluate(c => PT.countryName(c), known[0][1]);
  assert.ok((await text(p, "#countries tbody tr:first-child")).startsWith(cname + " (" + known[0][1] + ")"));
  assert.match(await text(p, "#world-note"), /^1 country among/);
  assert.strictEqual(await p.locator("#map circle").count(), 1);
  assert.ok((await p.evaluate(() => PT.geoMonth())).length === 7);
  await choose("small.pcap.gz");
  assert.match((await text(p, "#file-name")).toLowerCase(), /^small\.pcap$/);
  assert.match(await text(p, "#facts"), /\b7\s*packets/i);
  await choose("notes.txt");
  assert.match(await text(p, "#msg"), /not a capture file/);
  assert.ok(await p.locator("#result").isHidden());
  await choose("bad.gz");
  assert.match(await text(p, "#msg"), /damaged and could not be unpacked/);
  await choose("empty.pcap");
  assert.match(await text(p, "#msg"), /empty/);
  await p.setInputFiles("#file", path.join(tmp, "PktMon.etl"));
  assert.match(await text(p, "#msg"), /pktmon etl2pcap "PktMon\.etl" --out capture\.pcapng/);
  await choose("damaged.pcap");
  assert.match(await text(p, "#msg"), /damaged after packet 1[\s\S]*shown below/);
  assert.ok(await p.locator("#result").isVisible());

  // 6. a file dropped on the page
  const data = c.pcap().toString("base64");
  await p.evaluate(b64 => {
    const bin = atob(b64), u = new Uint8Array(bin.length); for (let i = 0; i < bin.length; i++) u[i] = bin.charCodeAt(i);
    const dt = new DataTransfer(); dt.items.add(new File([u], "dropped.pcap"));
    document.getElementById("drop").dispatchEvent(new DragEvent("drop", { dataTransfer: dt, bubbles: true, cancelable: true }));
  }, data);
  await p.waitForFunction(() => /dropped\.pcap/i.test(document.getElementById("file-name").textContent) && document.getElementById("progress").hidden);
  assert.ok(await p.locator("#result").isVisible());

  // 7. phone width: nothing sticks out sideways
  const ph = await fresh({ viewport: { width: 390, height: 800 } });
  await ph.click("#example"); await ph.waitForSelector("#result:not([hidden])");
  assert.ok(await ph.evaluate(() => document.documentElement.scrollWidth <= innerWidth), "the page is wider than a phone screen");
  await ph.click("#mode");
  if (shots) await ph.screenshot({ path: path.join(docs, "phone-light.png"), clip: { x: 0, y: 760, width: 390, height: 1500 }, fullPage: true });

  await browser.close();
  fs.rmSync(tmp, { recursive: true, force: true });
  if (problems.length) { console.log(problems.join("\n")); process.exit(1); }
  console.log("ALL PASSED");
})().catch(e => { console.error(e); process.exit(1); });
