#!/bin/sh
# Internet-only egress for the librechat-code worker and everything its sandbox runs.
# Rules live in this container's own network namespace.
#   allowed : loopback (Docker DNS), replies, the bridge Code API, its egress gateway, and the
#             filtering DNS resolver (code_dns); no other DNS server is reachable
#   blocked : every private / LAN / link-local / CGNAT / multicast / reserved range,
#             this site's own public IPv4 (refreshed every PUBLIC_IP_REFRESH_S), IPv6 entirely,
#             optionally every IPv4 range registered to a BLOCK_COUNTRIES country or announced by a
#             BLOCK_ASNS network (data via ipverse, refreshed every GEO_REFRESH_S; off when both are empty)
#   allowed : everything else on the public internet, TCP ports 80/443 only, with an upload cap
#
# PID 1 stays root with only NET_ADMIN/SETUID/SETGID (cap_drop ALL in compose) so it can
# refresh the public-IP block. The worker runs as uid librechat-code with an empty
# capability bounding set and no_new_privs: it cannot signal, ptrace or replace PID 1, and
# cannot change the rules.
set -eu

: "${ALLOW_TCP:?ALLOW_TCP must list ip:port pairs the worker needs (bridge API, egress gateway)}"
REFRESH="${PUBLIC_IP_REFRESH_S:-300}"
GEO_REFRESH="${GEO_REFRESH_S:-86400}"
BLOCK_COUNTRIES="${BLOCK_COUNTRIES:-}"
ASN_URL="${ASN_URL:-https://raw.githubusercontent.com/ipverse/asn-ip/master/as/%s/ipv4-aggregated.txt}"
GEO_URL="${GEO_URL:-https://raw.githubusercontent.com/ipverse/rir-ip/master/country/%s/ipv4-aggregated.txt}"

ipt() { iptables -w "$@"; }

ipt -P INPUT DROP
ipt -P FORWARD DROP
ipt -P OUTPUT DROP
ipt -F INPUT; ipt -F OUTPUT; ipt -F FORWARD
ipt -N PUBLIC_SELF 2>/dev/null || ipt -F PUBLIC_SELF
# Country block: a native nftables set (needs only NET_ADMIN, unlike iptables' ipset match).
nft -f - <<'NFT'
table ip geo_block
delete table ip geo_block
table ip geo_block {
  set blocked { type ipv4_addr; flags interval; auto-merge; }
  set user_nets { type ipv4_addr; flags interval; auto-merge; }
  chain output { type filter hook output priority filter - 10; policy accept;
    ip daddr @blocked counter reject with icmp type net-prohibited
    ip daddr @user_nets counter reject with icmp type net-prohibited
  }
}
NFT

ipt -A INPUT -i lo -j ACCEPT
ipt -A INPUT -m conntrack --ctstate ESTABLISHED,RELATED -j ACCEPT

# Upload cap (exfiltration): outbound packets of 200+ bytes to anywhere but loopback and the
# private worker network share one budget: a burst of UPLOAD_BURST, then UPLOAD_RATE. Downloads
# send only small ACKs and are not affected; a real file upload stalls. Sandboxed traffic leaves
# through the sandbox proxy, which sends full-size packets, so it cannot shrink below the threshold.
ipt -A OUTPUT ! -o lo ! -d 172.31.250.0/24 -m length --length 200:65535 \
  -m hashlimit --hashlimit-name upload_cap --hashlimit-above "${UPLOAD_RATE:-2kb/s}" \
  --hashlimit-burst "${UPLOAD_BURST:-5mb}" -j DROP
ipt -A OUTPUT -o lo -j ACCEPT
ipt -A OUTPUT -m conntrack --ctstate ESTABLISHED,RELATED -j ACCEPT
for pair in $ALLOW_TCP; do
  ipt -A OUTPUT -p tcp -d "${pair%:*}" --dport "${pair##*:}" -m conntrack --ctstate NEW -j ACCEPT
done
for pair in ${ALLOW_UDP:-}; do
  ipt -A OUTPUT -p udp -d "${pair%:*}" --dport "${pair##*:}" -j ACCEPT
done
# DNS only through the filtering resolver (allowed above): no direct DNS / DNS-over-TLS / mDNS.
for p in 53 853 5353; do
  ipt -A OUTPUT -p udp --dport "$p" -j REJECT
  ipt -A OUTPUT -p tcp --dport "$p" -j REJECT
done
for net in 0.0.0.0/8 10.0.0.0/8 100.64.0.0/10 127.0.0.0/8 169.254.0.0/16 172.16.0.0/12 \
           192.0.0.0/24 192.0.2.0/24 192.168.0.0/16 198.18.0.0/15 198.51.100.0/24 \
           203.0.113.0/24 224.0.0.0/4 240.0.0.0/4 ${EXTRA_BLOCK_NETS:-}; do
  ipt -A OUTPUT -d "$net" -j REJECT --reject-with icmp-net-prohibited
done
ipt -A OUTPUT -j PUBLIC_SELF
# Internet: web ports only (no ssh/scp, SMTP, FTP, raw TCP to odd ports) and no UDP at all
# (no QUIC, VPN tunnels or UDP side channels); DNS already went to the filter above.
ipt -A OUTPUT -p tcp -m multiport ! --dports 80,443 -j REJECT --reject-with tcp-reset
ipt -A OUTPUT -p udp -j REJECT
ipt -A OUTPUT -j ACCEPT

# No IPv6 at all (avoids ULA / link-local / global-prefix paths back to the LAN).
for t in INPUT OUTPUT FORWARD; do ip6tables -w -P "$t" DROP 2>/dev/null || true; ip6tables -w -F "$t" 2>/dev/null || true; done
ip6tables -w -A INPUT -i lo -j ACCEPT 2>/dev/null || true
ip6tables -w -A OUTPUT -o lo -j ACCEPT 2>/dev/null || true

is_ipv4() { echo "$1" | grep -Eq '^([0-9]{1,3}\.){3}[0-9]{1,3}$'; }

lookup_public_ip() {
  for url in https://api.ipify.org https://ipv4.icanhazip.com https://checkip.amazonaws.com; do
    ip=$(curl -4 -fsS -m 8 "$url" 2>/dev/null | tr -d ' \r\n') || ip=""
    if is_ipv4 "$ip"; then echo "$ip"; return 0; fi
  done
  return 1
}

CURRENT=""
refresh_public_ip() {
  ip=$(lookup_public_ip) || { echo "[internet-only] WARN: public IP lookup failed; keeping ${CURRENT:-none}" >&2; return 1; }
  [ "$ip" = "$CURRENT" ] && return 0
  ipt -F PUBLIC_SELF
  ipt -A PUBLIC_SELF -d "$ip/32" -j REJECT --reject-with icmp-net-prohibited
  echo "[internet-only] blocking this site's public IP ${ip} (was ${CURRENT:-none})" >&2
  CURRENT="$ip"
}

# Rules from the Sandbox Console (volume sandbox_rules at /rules, read-only here): more countries, networks
# and addresses to block, on top of .env. Only adds blocks; the console validates every entry.
RULES_DIR="${RULES_DIR:-/rules}"
user_list() { [ -r "$RULES_DIR/$1" ] && grep -E "$2" "$RULES_DIR/$1" | tr '\n' ' ' || true; }
geo_countries() { echo $BLOCK_COUNTRIES $(user_list block-countries.txt '^[a-z]{2}$') | tr ' ' '\n' | sort -u | tr '\n' ' '; }
geo_asns() { echo ${BLOCK_ASNS:-} $(user_list block-asns.txt '^[0-9]{1,10}$') | tr ' ' '\n' | sort -u | tr '\n' ' '; }
# Change check with shell built-ins only (test -nt): no process every 10 s, so the console's process view and
# Falco's telemetry are not flooded by this loop.
RULES_STAMP=/run/rules.stamp
rules_changed() {
  for f in block-countries.txt block-asns.txt block-nets.txt; do
    [ "$RULES_DIR/$f" -nt "$RULES_STAMP" ] && return 0
  done
  return 1
}
apply_user_nets() {
  nets=$(user_list block-nets.txt '^[0-9]+\.[0-9]+\.[0-9]+\.[0-9]+(/[0-9]+)?$' | tr ' ' '\n' | grep -v '^172\.31\.250\.' | grep . | paste -sd, -)
  { echo "flush set ip geo_block user_nets"
    [ -n "$nets" ] && echo "add element ip geo_block user_nets { $nets }"
  } > /tmp/user-nets.nft
  if nft -f /tmp/user-nets.nft; then
    echo "[rules] address block from the console: $(echo "$nets" | tr ',' '\n' | grep -c . ) entries" >&2
  else
    echo "[rules] WARN: the console's address list did not load; keeping the previous one" >&2
  fi
  rm -f /tmp/user-nets.nft
}

GEO_COUNT=0
refresh_geo() {
  BLOCK_COUNTRIES_ALL=$(geo_countries); BLOCK_ASNS_ALL=$(geo_asns)
  if [ -z "$(echo $BLOCK_COUNTRIES_ALL $BLOCK_ASNS_ALL ${EXTRA_BLOCK_URLS:-} | tr -d ' ')" ]; then
    if [ "$GEO_COUNT" != off ] && [ "$GEO_COUNT" != 0 ]; then nft flush set ip geo_block blocked || true; fi
    [ "$GEO_COUNT" = off ] || echo "[internet-only] no country or network block configured (BLOCK_COUNTRIES, BLOCK_ASNS)" >&2
    GEO_COUNT=off; return 0
  fi
  dir=$(mktemp -d); mkdir "$dir/lists"
  for c in $BLOCK_COUNTRIES_ALL; do
    url=$(printf "$GEO_URL" "$c")
    if ! curl -4 -fsS -m 60 "$url" -o "$dir/lists/cc-$c" || ! grep -qE '^[0-9]' "$dir/lists/cc-$c"; then
      echo "[internet-only] WARN: country list for $c failed to download; keeping current set (${GEO_COUNT} ranges)" >&2
      rm -rf "$dir"; return 1
    fi
  done
  for asn in $BLOCK_ASNS_ALL; do
    url=$(printf "$ASN_URL" "$asn")
    if ! curl -4 -fsS -m 60 "$url" -o "$dir/lists/as-$asn" || ! grep -qE '^[0-9]' "$dir/lists/as-$asn"; then
      echo "[internet-only] WARN: network list for AS$asn failed to download; keeping current set (${GEO_COUNT} ranges)" >&2
      rm -rf "$dir"; return 1
    fi
  done
  i=0
  for url in ${EXTRA_BLOCK_URLS:-}; do
    i=$((i + 1))
    if ! curl -4 -fsS -m 60 "$url" -o "$dir/lists/extra-$i" || ! grep -qE '^[0-9]' "$dir/lists/extra-$i"; then
      echo "[internet-only] WARN: extra block list $url failed to download; keeping current set (${GEO_COUNT} ranges)" >&2
      rm -rf "$dir"; return 1
    fi
  done
  { echo "flush set ip geo_block blocked"
    printf 'add element ip geo_block blocked { '
    cat "$dir"/lists/* | grep -E '^[0-9]+\.[0-9]+\.[0-9]+\.[0-9]+(/[0-9]+)?$' | sort -u | paste -sd, -
    echo ' }'
  } > "$dir/load.nft"
  # one transaction: the old set stays in force if this fails
  nft -f "$dir/load.nft" || { echo "[internet-only] WARN: block set load failed; keeping current set" >&2; rm -rf "$dir"; return 1; }
  GEO_COUNT=$(cat "$dir"/lists/* | grep -cE '^[0-9]')
  echo "[internet-only] IP block loaded: ${GEO_COUNT} ranges; countries: ${BLOCK_COUNTRIES_ALL:-none}; networks: ${BLOCK_ASNS_ALL:-none}" >&2
  [ -r "$RULES_DIR/block-countries.txt" ] && echo "[rules] country and network block applied (.env plus the console's lists)" >&2
  rm -rf "$dir"
}

stamp_rules() { touch -d "@$(( $(date +%s) - 1 ))" "$RULES_STAMP"; }   # a second back: a save within this second still counts
stamp_rules
apply_user_nets

# Fail closed: the worker does not start until the country block is loaded.
tries=0
until refresh_geo; do
  tries=$((tries + 1))
  [ "$tries" -ge 12 ] && { echo "[internet-only] FATAL: could not load the country block" >&2; exit 1; }
  sleep 10
done

# Fail closed: the worker does not start until the public IP is known and blocked.
tries=0
until refresh_public_ip; do
  tries=$((tries + 1))
  [ "$tries" -ge 12 ] && { echo "[internet-only] FATAL: could not determine public IP" >&2; exit 1; }
  sleep 5
done

echo "[internet-only] egress firewall installed (LAN exceptions: $ALLOW_TCP)" >&2

# The bridge credential lives 15 minutes and is renewed only while the worker runs. After a longer
# stop, re-pair automatically: PID 1 (root) asks the pairing broker for a one-time code and the
# unprivileged user redeems it. PAIR_BROKER_SECRET never reaches the worker or the sandbox
# (it is stripped from every child environment below).
BROKER_SECRET="${PAIR_BROKER_SECRET:-}"
unset PAIR_BROKER_SECRET
as_worker() {
  env -u PAIR_BROKER_SECRET setpriv --reuid=librechat-code --regid=librechat-code --init-groups \
    --inh-caps=-all --ambient-caps=-all --bounding-set=-all --no-new-privs -- "$@"
}
identity="${HOME:-/home/librechat-code}/.config/librechat/code/${LIBRECHAT_CODE_WORKER_ID}.json"
if [ "${1:-}" = run ] && [ -n "$BROKER_SECRET" ]; then
  # read as the worker user: PID 1 has no DAC override, and the identity file is 0600 uid 100
  exp=$(as_worker sed -n 's/.*"expiresAt": *"\([^"]*\)".*/\1/p' "$identity" 2>/dev/null | head -1)
  exp_s=$(date -u -d "$(echo "$exp" | sed 's/T/ /; s/\..*//; s/Z$//')" +%s 2>/dev/null || echo 0)
  if [ "$exp_s" -le $(( $(date -u +%s) + 60 )) ]; then
    echo "[auto-repair] bridge credential expired (${exp:-none}); requesting a pairing code" >&2
    code=$(curl -4 -fsS -m 20 -X POST -H "Authorization: Bearer $BROKER_SECRET" "${PAIR_BROKER_URL:?}/pairing-code" \
           | sed -n 's/.*"code": *"\([A-Za-z0-9_-]\{32\}\)".*/\1/p')
    if [ -n "$code" ] && as_worker node /app/dist/cli.js pair "${LIBRECHAT_CODE_URL:?}" "$code" --worker-id "$LIBRECHAT_CODE_WORKER_ID" >&2; then
      echo "[auto-repair] re-paired" >&2
    else
      echo "[auto-repair] FAILED; the worker will report the expired credential (see docs/REFERENCE.md: Re-pair by hand)" >&2
    fi
  else
    echo "[auto-repair] bridge credential still valid until $exp" >&2
  fi
fi
unset BROKER_SECRET code

# /tmp is persistent XFS (not tmpfs): clear the worker's leftovers from a previous run.
if [ "${1:-}" = run ]; then as_worker find /tmp -mindepth 1 -maxdepth 1 -user librechat-code -exec rm -rf -- {} + 2>/dev/null || true; fi

# Per-conversation isolation: the worker gives every conversation its own private git checkout
# of this small source repository (--conversation-worktree-root). Create the source once.
if [ "${1:-}" = run ] && [ -n "${WORKSPACE_TEMPLATE:-}" ]; then
  as_worker sh -c '
    set -e
    t="$WORKSPACE_TEMPLATE"
    [ -d "$t/.git" ] && exit 0
    mkdir -p "$t" "$CONVERSATION_ROOT"; chmod 700 "$t" "$CONVERSATION_ROOT"
    cd "$t"
    printf "%s\n" "# Sandbox workspace" "" "Each conversation gets its own private copy of this folder." > README.md
    git init -q -b main
    git -c user.name=sandbox -c user.email=sandbox@localhost add README.md
    git -c user.name=sandbox -c user.email=sandbox@localhost commit -q -m "Sandbox workspace template"
    echo "[workspace] created template repository $t" >&2
  '
fi

# "Release from quarantine" in the Sandbox Console: a file in /release named after the workspace (its
# 64-hex id, or "template"). An interrupted command leaves a local record and a fence at the bridge, which
# both refuse that workspace. Same steps as recover-quarantined.sh, for that workspace only, before the
# worker runs. If the bridge refuses, the record is put back, so the console keeps showing the quarantine.
if [ "${1:-}" = run ] && [ -d /release ] && [ -n "${CONVERSATION_ROOT:-}" ]; then
  as_worker sh -c '
    q="$HOME/.local/state/librechat/code/quarantines"
    for r in /release/*; do
      id=${r##*/}
      case "$id" in
        template) pat="\"workspaceId\": *\"primary\""; dir="$WORKSPACE_TEMPLATE"; inst="" ;;
        *[!a-f0-9]*|"") continue ;;
        *) [ ${#id} -eq 64 ] || continue
           pat="u0000$id\""; dir=$(ls -d "$CONVERSATION_ROOT"/*/"$id" 2>/dev/null | head -1); inst="$id" ;;
      esac
      rec=$(grep -rlE --include="*.json" -- "$pat" "$q" 2>/dev/null | head -1)
      [ -n "$rec" ] || continue                      # released already
      keep=$(mktemp); cp -p "$rec" "$keep"
      if [ -n "$dir" ]; then node /app/dist/cli.js clear-workspace-quarantine --worker-dir "$dir" --workspace-id primary >&2 || true; fi
      rm -f -- "$rec"
      if timeout 60 node /app/dist/cli.js "$@" --reset-workspace-quarantine primary ${inst:+--reset-workspace-instance "$inst"} >&2; then
        echo "[release] workspace $id released" >&2
      else
        cp -p "$keep" "$rec"; echo "[release] FAILED for workspace $id; it stays quarantined" >&2
      fi
      rm -f -- "$keep"
    done
  ' sh "$@" || true
fi

# Workspaces the reaper wiped after 24 h unused are deleted completely here, while the worker is
# not running yet (it caches checkouts once running), which also frees their quota slot.
if [ "${1:-}" = run ] && [ -n "${CONVERSATION_ROOT:-}" ]; then
  as_worker sh -c '
    for m in "$CONVERSATION_ROOT"/*/*.wiped; do
      [ -e "$m" ] || continue
      co=${m%.wiped}
      rm -rf -- "$co" "$co.complete" "$co.source"; rm -f -- "$m"
      echo "[workspace] deleted workspace unused for 24 h: ${co##*/}" >&2
    done
  '
fi

as_worker node /app/dist/cli.js "$@" &
WORKER=$!
trap 'kill -TERM "$WORKER" 2>/dev/null; wait "$WORKER"; exit $?' TERM INT

elapsed=0
geo_elapsed=0
while kill -0 "$WORKER" 2>/dev/null; do
  sleep 10
  elapsed=$((elapsed + 10)); geo_elapsed=$((geo_elapsed + 10))
  if [ "$elapsed" -ge "$REFRESH" ]; then elapsed=0; refresh_public_ip || true; fi
  if [ "$geo_elapsed" -ge "$GEO_REFRESH" ]; then geo_elapsed=0; refresh_geo || true; fi
  if rules_changed; then
    stamp_rules
    echo "[rules] the console's rules changed: applying" >&2
    apply_user_nets
    refresh_geo || echo "[rules] WARN: country/network lists could not be downloaded; the previous block stays and it is retried at the next change or daily refresh" >&2
  fi
done
wait "$WORKER"
