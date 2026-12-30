#!/usr/bin/env bash
# Sandbox installer for a fresh Linux host (tested on Ubuntu 24.04). Run it from the add-on folder, which must be
# the folder `attached/` of a Code Interpreter checkout (see README, "Repository"):
#
#   attached/install.sh                 everything: checks, patch, secrets, storage, AppArmor, TLS, images, start
#   attached/install.sh --no-tls        plain HTTP for the MCP server and the console (no local CA)
#   attached/install.sh --no-edr        leave out Falco, ClamAV, the kill switch and the console
#   attached/install.sh --storage-gb N  size of the workspace disk image (default 100; sparse, grows as used)
#
# It is safe to run again: existing secrets, storage, certificates and images are kept.
# Needs: Docker with Compose 2.24.4 or newer, sudo (storage, fstab, AppArmor), openssl, python3, git, KVM for run_code.
set -euo pipefail

HERE=$(cd "$(dirname "$0")" && pwd)
ROOT=$(dirname "$HERE")
cd "$ROOT"
COMMIT=$(tr -d '[:space:]' < "$HERE/upstream/COMMIT")
TAG=${COMMIT:0:7}
TLS=1 EDR=1 STORAGE_GB=100
while [ $# -gt 0 ]; do
  case "$1" in
    --no-tls) TLS=0 ;;
    --no-edr) EDR=0 ;;
    --storage-gb) STORAGE_GB=${2:?--storage-gb needs a number}; shift ;;
    -h|--help) sed -n '2,12p' "$0"; exit 0 ;;
    *) echo "unknown option: $1 (see --help)"; exit 2 ;;
  esac
  shift
done

ok()   { printf '  \033[32m✔\033[0m %s\n' "$*"; }
warn() { printf '  \033[33m▲\033[0m %s\n' "$*"; }
die()  { printf '  \033[31m✘\033[0m %s\n' "$*"; exit 1; }
step() { printf '\n== %s\n' "$*"; }
rand() { openssl rand -hex "${1:-32}"; }
rand_b64url() { openssl rand -base64 "${1:-32}" | tr '+/' '-_' | tr -d '=\n'; }

COMPOSE=(docker compose -f docker-compose.yaml -f attached/docker-compose.attached.yml)
[ "$EDR" = 1 ] && COMPOSE+=(-f attached/docker-compose.edr.yml)

# ---------------------------------------------------------------------------------------------------------------
step "checks"
[ "$(uname -s)" = Linux ] || die "Linux only (the worker needs Linux namespaces, AppArmor and nftables)"
command -v docker >/dev/null || die "Docker is missing: https://docs.docker.com/engine/install/"
docker info >/dev/null 2>&1 || die "cannot talk to Docker: add yourself to the docker group (sudo usermod -aG docker \$USER, then log in again)"
CV=$(docker compose version --short 2>/dev/null || true)
[ -n "$CV" ] || die "Docker Compose v2 is missing (package docker-compose-plugin)"
python3 - "$CV" <<'EOF' || die "Docker Compose $CV is too old: 2.24.4 or newer is needed (!override in the compose files)"
import sys
import re
v = tuple(int(x) for x in re.findall(r"\d+", sys.argv[1])[:3])
sys.exit(v < (2, 24, 4))
EOF
ok "Docker, Compose $CV"
for c in openssl python3 git sudo; do command -v "$c" >/dev/null || die "$c is missing"; done
command -v mkfs.xfs >/dev/null || { warn "installing xfsprogs (XFS for the workspaces)"; sudo apt-get install -y -qq xfsprogs >/dev/null; }
command -v apparmor_parser >/dev/null || die "AppArmor is missing (apparmor_parser): the worker's profile needs it (Ubuntu and Debian have it)"
[ -e /dev/kvm ] && ok "KVM available (run_code)" || warn "no /dev/kvm: run_code (the offline Code API) needs KVM; run_command and the file tools work without it"
KMAJ=$(uname -r | cut -d. -f1); KMIN=$(uname -r | cut -d. -f2)
{ [ "$KMAJ" -gt 5 ] || { [ "$KMAJ" = 5 ] && [ "$KMIN" -ge 8 ]; }; } || warn "kernel $(uname -r): Falco's modern eBPF probe needs 5.8 or newer"
git -C "$ROOT" rev-parse --git-dir >/dev/null 2>&1 || die "$ROOT is not a Code Interpreter git checkout (see README, Repository)"
HEAD=$(git -C "$ROOT" rev-parse HEAD)
[ "$HEAD" = "$COMMIT" ] || die "the Code Interpreter checkout is at ${HEAD:0:7}, the add-on is tested with ${TAG}: cd $ROOT && git checkout $COMMIT"
ok "Code Interpreter at $TAG"

# ---------------------------------------------------------------------------------------------------------------
step "upstream patch"
if git apply --reverse --check attached/upstream/code-interpreter.patch 2>/dev/null; then
  ok "already applied"
elif git apply --check attached/upstream/code-interpreter.patch 2>/dev/null; then
  git apply attached/upstream/code-interpreter.patch && ok "applied (restart policies, 31-minute job timeout)"
else
  die "attached/upstream/code-interpreter.patch neither applies nor is applied: the checkout has other changes (git status)"
fi
grep -qx 'attached/' .git/info/exclude 2>/dev/null || echo 'attached/' >> .git/info/exclude

# ---------------------------------------------------------------------------------------------------------------
step "secrets (kept if they exist)"
umask 077
keypair() {   # $1 = file prefix: Ed25519 private key PEM + DER base64 of both halves + raw public x (base64url)
  openssl genpkey -algorithm ed25519 -out "$1.pem" 2>/dev/null
  openssl pkey -in "$1.pem" -outform DER 2>/dev/null | base64 -w0 > "$1.priv.der64"
  openssl pkey -in "$1.pem" -pubout -outform DER 2>/dev/null | base64 -w0 > "$1.pub.der64"
  openssl pkey -in "$1.pem" -pubout -outform DER 2>/dev/null | tail -c 32 | base64 -w0 | tr '+/' '-_' | tr -d '=' > "$1.x"
  openssl pkey -in "$1.pem" -outform DER 2>/dev/null | tail -c 32 | base64 -w0 | tr '+/' '-_' | tr -d '=' > "$1.d"
}
KT=$(mktemp -d); trap 'rm -rf "$KT"' EXIT
set_env() {   # set_env FILE KEY VALUE: replace the line or append it
  python3 - "$1" "$2" "$3" <<'EOF'
import sys, re
f, k, v = sys.argv[1:]
try:
    lines = open(f).read().splitlines()
except FileNotFoundError:
    lines = []
out, done = [], False
for ln in lines:
    if re.match(rf"^{re.escape(k)}=", ln):
        if not done:
            out.append(f"{k}={v}")
            done = True
        continue
    out.append(ln)
if not done:
    out.append(f"{k}={v}")
open(f, "w").write("\n".join(out) + "\n")
EOF
}
get_env() { grep -E "^$2=" "$1" 2>/dev/null | head -1 | cut -d= -f2- || true; }

if [ ! -f .env ] || [ -z "$(get_env .env CODEAPI_BRIDGE_TOKEN)" ]; then
  [ -f .env ] || cp .env.example .env
  keypair "$KT/lc"; keypair "$KT/mcp"; keypair "$KT/manifest"
  LC_KID="librechat-$(date +%Y%m)"; MCP_KID="mcp-code-tools-$(date +%Y%m)"
  JWKS=$(python3 -c "import json,sys;print(json.dumps({'keys':[{'kty':'OKP','crv':'Ed25519','alg':'EdDSA','kid':k,'x':x} for k,x in zip(sys.argv[1::2],sys.argv[2::2])]},separators=(',',':')))" \
         "$LC_KID" "$(cat "$KT/lc.x")" "$MCP_KID" "$(cat "$KT/mcp.x")")
  BRIDGE=$(rand 32)
  for kv in "CODEAPI_BRIDGE_TOKEN=$BRIDGE" "CODEAPI_BRIDGE_AUTH_MODE=paired" "CODEAPI_BRIDGE_DYNAMIC_WORKERS=true" \
            "CODEAPI_INTERNAL_SERVICE_TOKEN=$(rand 32)" "CODEAPI_REDIS_PASSWORD=$(rand 16)" \
            "CODEAPI_MINIO_ROOT_USER=sandbox" "CODEAPI_MINIO_ROOT_PASSWORD=$(rand 16)" \
            "LOCAL_MODE=false" "CODEAPI_AUTH_PROVIDER=librechat-jwt" "CODEAPI_JWT_ISSUER=librechat" \
            "CODEAPI_JWT_AUDIENCE=codeapi" "CODEAPI_JWT_ALLOWED_ALGS=EdDSA" "CODEAPI_JWT_CLOCK_SKEW_SECONDS=30" \
            "CODEAPI_JWT_MAX_TTL_SECONDS=300" "CODEAPI_JWT_KEY_CACHE_TTL_SECONDS=60" "CODEAPI_JWT_SINGLE_TENANT_ID=legacy" \
            "CODEAPI_JWT_JWKS_JSON='$JWKS'" \
            "CODEAPI_EXECUTION_MANIFEST_PRIVATE_KEY=$(cat "$KT/manifest.priv.der64")" \
            "SANDBOX_EXECUTION_MANIFEST_PUBLIC_KEY=$(cat "$KT/manifest.pub.der64")" \
            "DOCKER_GID=$(getent group docker | cut -d: -f3)"; do
    set_env .env "${kv%%=*}" "${kv#*=}"
  done
  # the private halves go where they are used, never into the project's .env
  set_env attached/mcp/.env MCP_API_KEY "$(rand_b64url 32)"
  set_env attached/mcp/.env MCP_JWT_KID "$MCP_KID"
  set_env attached/mcp/.env MCP_JWT_PRIVATE_KEY_PEM "$(awk '{printf "%s\\n", $0}' "$KT/mcp.pem")"
  LCJWK=$(python3 -c "import json,sys;print(json.dumps({'kty':'OKP','crv':'Ed25519','alg':'EdDSA','kid':sys.argv[1],'x':sys.argv[2],'d':sys.argv[3]},separators=(',',':')))" \
          "$LC_KID" "$(cat "$KT/lc.x")" "$(cat "$KT/lc.d")")
  cat > attached/librechat/librechat.env.generated <<EOF
# Lines for LibreChat's .env (only if you use LibreChat; see README, "In LibreChat"). Generated by install.sh.
CODEAPI_AUTH_PROVIDER=librechat-jwt
CODEAPI_JWT_ALGORITHM=EdDSA
CODEAPI_JWT_KID=$LC_KID
CODEAPI_JWT_ISSUER=librechat
CODEAPI_JWT_AUDIENCE=codeapi
CODEAPI_JWT_TTL_SECONDS=300
CODEAPI_JWT_SINGLE_TENANT_ID=legacy
CODEAPI_JWT_PRIVATE_JWK_JSON='$LCJWK'
CODEAPI_BRIDGE_TOKEN=$BRIDGE
EOF
  ok "project .env, attached/mcp/.env, attached/librechat/librechat.env.generated"
else
  ok "project .env exists"
fi
[ -n "$(get_env attached/mcp/.env MCP_API_KEY)" ] || die "attached/mcp/.env has no MCP_API_KEY (remove the project's .env to generate every secret again)"
[ -n "$(get_env attached/pair-broker/.env PAIR_BROKER_SECRET)" ] || set_env attached/pair-broker/.env PAIR_BROKER_SECRET "$(rand_b64url 32)"
FILE_TOKEN=$(get_env attached/mcp/.env CONSOLE_FILE_TOKEN)
[ -n "$FILE_TOKEN" ] || { FILE_TOKEN=$(rand_b64url 32); set_env attached/mcp/.env CONSOLE_FILE_TOKEN "$FILE_TOKEN"; }
[ -n "$(get_env attached/mcp/.env CONSOLE_INTERNAL_URL)" ] || set_env attached/mcp/.env CONSOLE_INTERNAL_URL "http://sandbox_console:3141"
IPS=$(hostname -I 2>/dev/null | tr ' ' '\n' | grep -E '^(10|172\.(1[6-9]|2[0-9]|3[01])|192\.168)\.' | grep -vE '^172\.(1[7-9]|2[0-9]|3[01])\.' || true)
FIRST_IP=$(echo "$IPS" | head -1)
HOSTS="localhost,127.0.0.1,$(hostname)${IPS:+,$(echo "$IPS" | paste -sd, -)}"
if [ -z "$(get_env attached/console/.env CONSOLE_PASSWORD)" ]; then
  set_env attached/console/.env CONSOLE_PASSWORD "$(rand_b64url 18)"
  set_env attached/console/.env CONSOLE_SECRET "$(rand 32)"
  set_env attached/console/.env CONSOLE_FILE_TOKEN "$FILE_TOKEN"
  set_env attached/console/.env CONSOLE_TLS_HOSTS "$HOSTS"
  set_env attached/console/.env CONSOLE_PUBLIC_URL "$([ "$TLS" = 1 ] && echo https || echo http)://${FIRST_IP:-localhost}:3140"
fi
chmod 600 .env attached/mcp/.env attached/pair-broker/.env attached/console/.env attached/librechat/librechat.env.generated 2>/dev/null || true
umask 022
ok "pairing broker and console secrets"

# ---------------------------------------------------------------------------------------------------------------
step "workspace storage (XFS with reflink at /srv/code-workspaces)"
IMG=/var/lib/code-workspaces.xfs
if mountpoint -q /srv/code-workspaces; then
  ok "mounted"
else
  if [ ! -f "$IMG" ]; then
    sudo truncate -s "${STORAGE_GB}G" "$IMG"
    sudo mkfs.xfs -q -m reflink=1 "$IMG"
    ok "created $IMG (${STORAGE_GB} GB, sparse)"
  fi
  sudo mkdir -p /srv/code-workspaces
  grep -q "^$IMG " /etc/fstab || echo "$IMG /srv/code-workspaces xfs loop,noatime,nofail 0 0" | sudo tee -a /etc/fstab >/dev/null
  sudo mount /srv/code-workspaces
  ok "mounted (and in /etc/fstab)"
fi
sudo mkdir -p /srv/code-workspaces/tmp
sudo chown 100:101 /srv/code-workspaces && sudo chmod 700 /srv/code-workspaces
sudo chown 100:101 /srv/code-workspaces/tmp && sudo chmod 1777 /srv/code-workspaces/tmp

# ---------------------------------------------------------------------------------------------------------------
step "AppArmor profile"
sudo install -m 644 attached/apparmor/librechat-code-worker /etc/apparmor.d/librechat-code-worker
sudo apparmor_parser -r -W /etc/apparmor.d/librechat-code-worker
ok "librechat-code-worker loaded"

# ---------------------------------------------------------------------------------------------------------------
step "images (the first build takes a long time: the sandbox runner compiles its language runtimes)"
have() { docker image inspect "$1" >/dev/null 2>&1; }
need_build=()
for s in api service-worker egress_gateway file_server tool_call_server sandbox-runner; do
  have "code-interpreter-$s" || need_build+=("$s")
done
if [ ${#need_build[@]} -gt 0 ]; then
  docker compose -f docker-compose.yaml build "${need_build[@]}"
fi
for s in api service-worker egress_gateway; do
  have "code-interpreter-$s:$TAG" || docker tag "code-interpreter-$s" "code-interpreter-$s:$TAG"
done
have "librechat-code-worker:$TAG" || docker build -q -t "librechat-code-worker:$TAG" packages/code >/dev/null
have "librechat-code-worker-internet:$TAG" || docker build -q --build-arg "BASE=librechat-code-worker:$TAG" \
  -t "librechat-code-worker-internet:$TAG" attached/worker >/dev/null
if [ "$EDR" = 1 ]; then "${COMPOSE[@]}" build -q code_mcp sandbox_console edr_responder workspace_reaper
else "${COMPOSE[@]}" build -q code_mcp; fi
ok "images built"

# ---------------------------------------------------------------------------------------------------------------
if [ "$TLS" = 1 ]; then
  step "HTTPS (a private certificate authority for this install)"
  CA=attached/tls
  mkdir -p "$CA" && chmod 700 "$CA"
  if [ ! -f "$CA/ca.crt" ]; then
    openssl req -x509 -newkey ec -pkeyopt ec_paramgen_curve:P-256 -nodes -days 3650 -subj "/CN=Sandbox local CA ($(hostname))" \
      -keyout "$CA/ca.key" -out "$CA/ca.crt" 2>/dev/null
    ok "created $CA/ca.crt (trust it in your browser and MCP clients)"
  fi
  if [ ! -f "$CA/server.crt" ]; then
    SAN=$(echo "$HOSTS,code_mcp,sandbox_console" | tr ',' '\n' | awk '/^[0-9.]+$/ {print "IP:" $0; next} {print "DNS:" $0}' | paste -sd, -)
    openssl req -newkey ec -pkeyopt ec_paramgen_curve:P-256 -nodes -subj "/CN=$(hostname)" -keyout "$CA/server.key" -out "$CA/server.csr" 2>/dev/null
    printf 'subjectAltName=%s\nextendedKeyUsage=serverAuth\n' "$SAN" > "$CA/server.ext"
    openssl x509 -req -in "$CA/server.csr" -CA "$CA/ca.crt" -CAkey "$CA/ca.key" -CAcreateserial -days 825 \
      -extfile "$CA/server.ext" -out "$CA/server.crt" 2>/dev/null
    rm -f "$CA/server.csr" "$CA/server.ext"
    ok "server certificate for: $HOSTS"
  fi
  PROJECT=$(basename "$ROOT")
  docker volume create "${PROJECT}_code_mcp_tls" >/dev/null
  docker run --rm -v "${PROJECT}_code_mcp_tls:/tls" -v "$ROOT/$CA:/src:ro" alpine:3.22 sh -c \
    'cp /src/server.crt /tls/cert.pem && cp /src/server.key /tls/key.pem && chown 10001:10001 /tls/*.pem && chmod 600 /tls/key.pem'
  if [ "$EDR" = 1 ]; then
    docker volume create "${PROJECT}_console_data" >/dev/null
    docker run --rm -v "${PROJECT}_console_data:/data" -v "$ROOT/$CA:/src:ro" alpine:3.22 sh -c \
      'mkdir -p /data/tls && cp /src/server.crt /data/tls/cert.pem && cp /src/server.key /data/tls/key.pem && chown -R 100:101 /data/tls && chmod 600 /data/tls/key.pem'
  fi
  ok "certificates installed for code_mcp$([ "$EDR" = 1 ] && echo " and the console")"
fi

# ---------------------------------------------------------------------------------------------------------------
step "start"
"${COMPOSE[@]}" up -d
echo "  waiting for the worker to pair and pass its checks (1-3 minutes) ..."
for _ in $(seq 1 90); do
  docker logs code_worker 2>&1 | grep -q "connected and ready" && break
  sleep 4
done
docker logs code_worker 2>&1 | grep -q "connected and ready" || die "the worker is not ready yet: docker logs code_worker"
ok "worker connected and ready"

SCHEME=$([ "$TLS" = 1 ] && echo https || echo http)
step "done"
cat <<EOF
  MCP server:  $SCHEME://${FIRST_IP:-localhost}:3120/mcp
               Authorization: Bearer <MCP_API_KEY from attached/mcp/.env>
               X-Sandbox-Workspace: <any name>   (see README, "Use it from any MCP client")
EOF
[ "$EDR" = 1 ] && echo "  Console:     $SCHEME://${FIRST_IP:-localhost}:3140   password: CONSOLE_PASSWORD in attached/console/.env"
[ "$TLS" = 1 ] && echo "  Trust:       attached/tls/ca.crt (browsers; NODE_EXTRA_CA_CERTS or SSL_CERT_FILE for MCP clients)"
echo "  LibreChat:   attached/librechat/librechat.env.generated has the lines for LibreChat's .env (optional)"
