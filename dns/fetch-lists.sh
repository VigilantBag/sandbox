#!/bin/sh
# Downloads the worker's DNS blocklists every REFRESH_S and writes them, in Blocky's wildcard
# form (*.domain = the domain and every subdomain), to /lists. Each file is replaced atomically;
# on any download failure the previous copy stays. /lists/.ready appears after the first full set.
set -u
REFRESH="${REFRESH_S:-21600}"
NRD="https://cdn.jsdelivr.net/gh/hagezi/nrd@latest/domains"
HZ="https://raw.githubusercontent.com/hagezi/dns-blocklists/main/wildcard"
# name|url|mode   mode: plain = one domain per line (gets *. prefix), wild = already *.domain
LISTS="nrd7|$NRD/nrd7.txt|plain
nrd14-8|$NRD/nrd14-8.txt|plain
nrd21-15|$NRD/nrd21-15.txt|plain
nrd28-22|$NRD/nrd28-22.txt|plain
nrd35-29|$NRD/nrd35-29.txt|plain
threat-intel|$HZ/tif.txt|wild
bypass|$HZ/doh-vpn-proxy-bypass.txt|wild
dyndns|$HZ/dyndns.txt|wild
hoster|$HZ/hoster.txt|wild"

fetch_one() {
  name=$1 url=$2 mode=$3 tmp=/lists/.$1.tmp
  curl -fsSL --retry 4 --retry-delay 20 -m 600 "$url" -o "$tmp.raw" || { echo "[lists] FAILED $name"; rm -f "$tmp.raw"; return 1; }
  if [ "$mode" = plain ]; then
    grep -E '^[a-z0-9_.-]+\.[a-z0-9-]+$' "$tmp.raw" | sed 's/^/*./' > "$tmp"
  else
    grep -E '^\*\.[a-z0-9_.-]+$' "$tmp.raw" > "$tmp"
  fi
  rm -f "$tmp.raw"
  n=$(wc -l < "$tmp")
  [ "$n" -gt 100 ] || { echo "[lists] $name looks empty ($n lines), keeping old copy"; rm -f "$tmp"; return 1; }
  mv "$tmp" "/lists/$name.txt"
  echo "[lists] $name: $n entries"
}

while true; do
  ok=1
  echo "$LISTS" | while IFS='|' read -r name url mode; do fetch_one "$name" "$url" "$mode" || echo fail >> /lists/.round-failed; done
  if [ -f /lists/.round-failed ]; then ok=0; rm -f /lists/.round-failed; fi
  if [ "$ok" = 1 ] || [ -f /lists/.ready ]; then touch /lists/.ready; fi
  [ -f /lists/.ready ] || { echo "[lists] first round incomplete, retrying in 60s"; sleep 60; continue; }
  sleep "$REFRESH"
done
