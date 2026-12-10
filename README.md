<img src="docs/logo.svg" width="96" alt="Packet Autopsy logo">

# Packet Autopsy

See who your computer talked to, in your browser, offline.

![A saved network recording goes in and is read packet by packet. Out comes who talked to whom, and nothing leaves this computer](docs/overview.svg)

Packet Autopsy is **one file**: `packetautopsy.html`. There is nothing to install. Drop a saved network recording (a `.pcap` or `.pcapng` capture file) on the page and it shows every address in it, the names behind them, the countries they are in, what kind of traffic it was and anything that stands out. The recording is read on your computer and is not uploaded: once open, the page's security policy stops it from sending or fetching anything.

![Packet Autopsy in dark mode showing the findings for a made-up home network: four passwords sent in clear text and a port scan](docs/result-dark.png)

![Packet Autopsy's world map with a dot on each country reached, and the table of countries](docs/map-dark.png)

![Packet Autopsy's tables: outside addresses with names, sites by name and looked-up names](docs/tables-dark.png)

![Packet Autopsy in light mode](docs/result-light.png)

All screenshots use the built-in example, a made-up recording. Every address, name and password in it is invented, and so are the countries shown for those addresses.

## How to use it

A hosted copy (for example on GitHub Pages) is fine for trying it out, but it is downloaded from that website on every visit. For a sensitive recording use the downloaded file.

1. Download `packetautopsy.html` (or download this whole project as a ZIP and unpack it).
2. Double-click `packetautopsy.html`. It opens in your browser.
3. Drop a capture file on the page, or press **Choose a file**. **Example: a home network** shows the result for a made-up recording.
4. Read the findings at the top first, then the tables. Each table has a filter box.
5. **To keep the result:** **Save report** (Markdown), **Conversations as CSV**, **Everything as JSON**, **Copy report** or **Print**.

The recording is not changed, and nothing is saved unless you press a save button.

## How to get a recording

A web page is not allowed to record network traffic, so the recording is made with another program. Record only on a network that is yours or that you have permission to record on.

**Wireshark (Windows, macOS, Linux).** Install it from wireshark.org, double-click your connection to start recording, use the computer for a few minutes, press the red square, then **File → Save As**.

**Packet Monitor (Windows, nothing to install).** In an administrator terminal:

```
pktmon start --capture --comp nics --pkt-size 0 --file-name capture.etl
pktmon stop
pktmon etl2pcap capture.etl --out capture.pcapng
```

**tcpdump (macOS, Linux).**

```
sudo tcpdump -i any -w capture.pcap
```

The same steps are on the page under **No recording yet? How to make one**.

## What it shows

| Part | What you get |
|---|---|
| Findings | What stands out, each with a plain explanation, in three levels: serious, look at, worth knowing |
| The recording | Packets, amount of traffic, time span, file format |
| Activity over time | A bar chart of traffic along the recording, with the busiest moment in red |
| Kinds of traffic | TCP, UDP and the rest, then each service (HTTPS, DNS, mail, file sharing and so on) with its share |
| Where in the world | A map with a dot on each country reached, sized by traffic, and a table of countries |
| Outside addresses | Every address on the internet, with its name and country, how much was sent to it and received from it, the services used, and when it was first seen |
| Sites by name | Names that programs sent in clear text when connecting (TLS and HTTP), with the TLS version offered |
| Names looked up | DNS, mDNS and LLMNR questions sent over UDP (up to 50,000 different names), how often each was asked, and the answer |
| Logins seen in clear text | Where a password crossed the network unencrypted, and for which user name. The password itself is never shown or saved |
| Unencrypted web requests | Method, site, path and the program that asked |
| Devices on the local network | Address, device name (from DHCP), hardware address, traffic |
| Conversations | One row per connection: who started it, where it went, service, sizes and how it ended (connected, refused, no answer) |

## Findings it can raise

A finding is a reason to look, not a verdict, and a recording with no findings is not proven harmless.

| Level | Finding |
|---|---|
| Serious | A password was sent in clear text (web form, password in a link, browser sign-in box, FTP, POP3, IMAP, SMTP) |
| Look at | Port scan: one address tried 20 or more ports on another without a real answer |
| Look at | Sweep: one address tried the same port on 20 or more others |
| Look at | FTP, Telnet, POP3 or IMAP were used on their unencrypted ports |
| Look at | File sharing, Remote Desktop, Telnet or VNC crossed between the local network and the internet |
| Look at | One local address was claimed by more than one device (possible ARP spoofing) |
| Look at | Many very long looked-up names (possible DNS tunnelling) |
| Look at | Many looked-up names that do not exist |
| Worth knowing | Websites visited without encryption |
| Worth knowing | A program offered nothing newer than TLS 1.1 |
| Worth knowing | Connections on unusual ports (IRC, Tor and a few others) |
| Worth knowing | Much more data sent to an outside address than received from it |
| Worth knowing | Outside addresses with no name in the recording |
| Worth knowing | Packets cut short when recorded, packets that could not be read, too many conversations to keep apart |

## What it reads

- **Files:** classic pcap (both byte orders, microsecond and nanosecond) and pcapng. A `.gz` compressed capture is unpacked on the way in.
- **Link layers:** Ethernet with VLAN tags, raw IP, Linux cooked (SLL, SLL2), loopback.
- **Protocols:** IPv4, IPv6, TCP, UDP, ICMP, ARP; DNS, mDNS, LLMNR, DHCP; the first message of TLS (site name, version, ALPN); HTTP request and status lines; SSH banners; FTP, POP3, IMAP and SMTP logins.
- **Size:** the file is read as a stream, packet by packet, so its size matters little. Memory grows with the number of separate conversations, up to 300,000.

## Privacy and safety

- The page's Content Security Policy is `default-src 'none'; connect-src 'none'`. Once the page is open, the browser blocks it from fetching or sending data; links you click still open normally. Scripts are allowed by hash only.
- Text from the capture is put on the page as text, never as markup, and is escaped in the Markdown report.
- Passwords found in the capture are counted and reported by length only. They are not kept in memory after reading, shown, or written to any saved file.
- CSV cells that a spreadsheet would run as a formula are neutralised.
- Countries come from a table stored inside the page, so no address is sent anywhere to be looked up.
- `packetautopsy.html.sha256` holds the fingerprint of the released page.

## Limits

- **Countries are estimates and go out of date.** The address table inside the page is a monthly snapshot. Content networks answer from many countries and a VPN shows its own. There are no cities, companies or network names.
- **No recording.** A web page cannot capture traffic.
- **HTTP/3 (QUIC) site names are not read.** Such connections get a name only if their DNS lookup is in the capture.
- Encrypted DNS and Encrypted Client Hello hide names from any capture reader.
- Only the first 4 kB of each connection are examined. Telnet logins are not extracted.
- Wi-Fi monitor-mode frames are counted but not read. IP fragments are not put back together. Tunnels are shown as the tunnel.
- It was tested with captures generated by its own test suite. It has not yet been tried on a wide range of real captures.
- This is version 0.1 with automated tests but no independent security review.

## For developers

`packetautopsy.html` is built from the files in `src/`:

```
python build.py
```

The build needs Python and Node.js. Node makes the example recording (`tests/make_sample.js`); it comes out the same on every run, so it is not kept in the repository.

Tests:

```
node --test tests/core.test.js
NODE_PATH=<folder with playwright> node tests/browser.js [--shots]
```

| File | What it is |
|---|---|
| `src/core.js` | The capture reader and the analysis. No DOM; runs in the page and in node |
| `src/app.js` | The page: choosing a file, tables, chart, saving |
| `src/index.template.html`, `src/style.css` | Layout and theme |
| `tests/make_sample.js` | Builds made-up captures for the tests and the Example button |
| `tests/make_geo.py` | Turns DB-IP's monthly country list into `data/geo.bin.gz`, the table built into the page |
| `data/` | The country table, the land outline and the country centre points, with their sources in `data/SOURCE.md` |
| `build.py` | Puts everything into one file and writes the script hashes into its Content Security Policy |

## Licence

Packet Autopsy is released under the MIT licence, see `LICENSE`. The data it includes keeps its own licences, below; the full texts are also inside the page.

## Credits

- Country data: [IP Geolocation by DB-IP](https://db-ip.com), IP to Country Lite, [Creative Commons Attribution 4.0](https://creativecommons.org/licenses/by/4.0/), converted to a compact country-level table.
- Land outline: made from [Natural Earth](https://www.naturalearthdata.com) 110m land, public domain.
- Country centre points: [world-countries-centroids](https://github.com/gavinr/world-countries-centroids) by Gavin Rehkemper, MIT licence.
