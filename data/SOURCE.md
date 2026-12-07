# Data built into the page

## `geo.bin.gz`: address ranges to countries

Made by `tests/make_geo.py` from DB-IP's free **IP to Country Lite** database (`dbip-country-lite-2026-12.csv.gz`,
downloaded from https://db-ip.com/db/download/ip-to-country-lite on 2026-12-08). IPv4 and IPv6, country level only.

Licence: Creative Commons Attribution 4.0. It requires a link back to DB-IP.com where results are shown; the page
carries that link under the map. Keep it.

DB-IP publishes a new list every month. To refresh: download the new file, run
`python tests/make_geo.py <file>`, then `python build.py`. `tests/geo-checks.json` holds sample answers taken from
the same source list and must be regenerated with it.

## `world-110m.svg`: the land outline of the map

One path of the world's land at coarse (110m) resolution, equirectangular (longitude -180..180 to x 0..1000,
latitude 90..-90 to y 0..500). Made from Natural Earth's public-domain 110m land layer.

## `country-centroids.csv`: where each country's dot goes

Centre point per country, from https://github.com/gavinr/world-countries-centroids (`dist/countries.csv`).
MIT licence, see `CENTROIDS-LICENSE.txt`.
