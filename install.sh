#!/usr/bin/env bash
set -euo pipefail

say()  { printf '\n==> %s\n' "$*"; }
stop() { printf '\nStopped: %s\n' "$*" >&2; exit 1; }

need_docker() {
  export PATH="$PATH:/usr/local/bin:/opt/homebrew/bin:/Applications/Docker.app/Contents/Resources/bin"
  if ! command -v docker >/dev/null 2>&1; then
    if [ "$(uname)" = Darwin ] && command -v brew >/dev/null 2>&1; then
      say "Installing Docker Desktop with Homebrew (it may ask for your Mac password)"
      brew install --cask docker-desktop </dev/tty || stop "Docker Desktop did not install. Get it from https://www.docker.com/products/docker-desktop/ and run this again."
    else
      stop "Docker is not installed. Get it from https://docs.docker.com/get-started/get-docker/ and run this again."
    fi
  fi
  if ! docker info >/dev/null 2>&1; then
    [ "$(uname)" = Darwin ] || stop "Docker is not running, or this user is not allowed to use it."
    say "Starting Docker. If a Docker window asks you to accept its terms, do that now"
    open -a Docker >/dev/null 2>&1 || true
    local i=0
    until docker info >/dev/null 2>&1; do
      i=$((i + 1)); [ "$i" -le 100 ] || stop "Docker did not start. Open it yourself, wait until it says it is running, then run this again."
      sleep 3
    done
  fi
  docker compose version >/dev/null 2>&1 || stop "This Docker has no 'docker compose'. Update Docker and run this again."
}

local_ip() {
  if [ "$(uname)" = Darwin ]; then
    ipconfig getifaddr "$(route -n get default 2>/dev/null | awk '/interface:/{print $2}')" 2>/dev/null || true
  else
    hostname -I 2>/dev/null | awk '{print $1}' || true
  fi
}

setting() {
  local old; old=$(sed -n "s/^$1=//p" .env 2>/dev/null | head -1)
  printf '%s' "${2:-${old:-$3}}"
}

main() {
  need_docker
  local dir="${DIR:-$HOME/.jfkeyring}" image="ghcr.io/farmergamer34yt/jfkeyring:latest" ip name names port bind code
  mkdir -p "$dir"; cd "$dir"

  say "Downloading JFkeyring"
  if ! docker pull "$image" </dev/null; then
    if command -v gh >/dev/null 2>&1 && gh auth status >/dev/null 2>&1; then
      say "Signing Docker in to GitHub"
      gh auth token | docker login ghcr.io -u Farmergamer34yt --password-stdin || stop "GitHub refused the sign-in."
      docker pull "$image" </dev/null || stop "The image did not download. Check that the build finished on GitHub. If it did, run: gh auth refresh -h github.com -s read:packages"
    else
      stop "The image did not download. If the repository is private, sign in on this machine first: docker login ghcr.io -u Farmergamer34yt"
    fi
  fi

  cat > docker-compose.yml <<'COMPOSE'
name: jfkeyring
services:
  vault:
    image: ghcr.io/farmergamer34yt/jfkeyring:latest
    restart: unless-stopped
    init: true
    ports:
      - "${BIND:-0.0.0.0}:${PORT:-8443}:8443"
    environment:
      SETUP_CODE: ${SETUP_CODE:?run install.sh first}
      HOSTNAMES: ${HOSTNAMES:-localhost}
    volumes:
      - vault-data:/data
    read_only: true
    tmpfs:
      - /tmp
    cap_drop: [ALL]
    security_opt: ["no-new-privileges:true"]
    mem_limit: 512m
    pids_limit: 100
volumes:
  vault-data:
COMPOSE

  ip=$(local_ip)
  if [ "$(uname)" = Darwin ]; then name="$(scutil --get LocalHostName 2>/dev/null || hostname -s).local"; else name=$(hostname); fi
  names="localhost,$name${ip:+,$ip}"
  port=$(setting PORT "${PORT:-}" 8443)
  bind=$(setting BIND "${BIND:-}" 0.0.0.0)
  code=$(setting SETUP_CODE "" "$(od -An -N16 -tx1 /dev/urandom | tr -d ' \n')")
  (umask 077; printf 'PORT=%s\nBIND=%s\nHOSTNAMES=%s\nSETUP_CODE=%s\n' "$port" "$bind" "$names" "$code" > .env)
  unset PORT BIND HOSTNAMES SETUP_CODE

  docker compose up -d --wait --wait-timeout 90 </dev/null \
    || stop "The app did not start. If port $port is taken, run this again with PORT=9443 in front. Logs: cd $dir && docker compose logs"

  local path="" base="https://localhost:$port"
  if curl -ksS --max-time 5 "$base/api/status" | grep -q '"needsSetup":true'; then path="/#setup=$code"; fi
  say "JFkeyring is running"
  if [ -n "$path" ]; then echo "    Create your admin account with one of these links. Keep them private until you have:"; fi
  echo "    On this computer:  $base$path"
  if [ "$bind" = 0.0.0.0 ] && [ -n "$ip" ]; then echo "    On your network:   https://$ip:$port$path"; fi
  echo "    Your browser will warn about the certificate, because this server made its own."
  if [ "$(uname)" = Darwin ] && [ -z "${SSH_CONNECTION:-}" ]; then open "$base$path" || true; fi
}

main
exit 0
