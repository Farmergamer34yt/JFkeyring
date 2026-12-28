#!/usr/bin/env bash
# Installs or updates JFkeyring on ZimaOS or CasaOS.
# Running it again updates the app and keeps your settings and data.
set -euo pipefail

APP=jfkeyring
NAME=JFkeyring
IMAGE=ghcr.io/farmergamer34yt/jfkeyring:latest
SCHEME=https
DATA=/DATA/AppData/jfkeyring/data

say()  { printf '\n==> %s\n' "$*"; }
stop() { printf '\nStopped: %s\n' "$*" >&2; exit 1; }

write_compose() {
  cat <<'COMPOSE'
name: jfkeyring
services:
  jfkeyring:
    image: ghcr.io/farmergamer34yt/jfkeyring:latest
    container_name: jfkeyring
    restart: unless-stopped
    init: true
    ports:
      - "8444:8443"
    environment:
      SETUP_CODE: __SETUP_CODE__
      HOSTNAMES: __HOSTNAMES__
    volumes:
      - type: bind
        source: /DATA/AppData/jfkeyring/data
        target: /data
    read_only: true
    tmpfs:
      - /tmp
    cap_drop: [ALL]
    security_opt: ["no-new-privileges:true"]

x-casaos:
  id: com.farmergamer34yt.jfkeyring
  main: jfkeyring
  architectures:
    - amd64
    - arm64
  title:
    en_us: JFkeyring
  tagline:
    en_us: A private vault for recovery keys
  description:
    en_us: Keeps recovery keys and backup codes in a separate encrypted vault for each person.
  category: Utilities
  author: Farmergamer34yt
  developer: Farmergamer34yt
  icon: https://raw.githubusercontent.com/Farmergamer34yt/JFkeyring/main/public/icon.png
  scheme: https
  port_map: "8444"
  index: /
COMPOSE
}

wait_ready() {
  local i=0
  until curl -ksSf --max-time 3 "$1/api/status" >/dev/null 2>&1; do
    i=$((i + 1)); [ "$i" -lt 60 ] || return 1
    sleep 2
  done
}

container_port() {
  local p; p=$(docker port "$APP" 2>/dev/null | sed -n 's/.*://p' | head -1)
  [ -n "$p" ] || p=$(docker inspect -f '{{range .Config.Env}}{{println .}}{{end}}' "$APP" | sed -n 's/^PORT=//p' | head -1)
  printf '%s' "${p:-$1}"
}

update() {
  local file project
  project=$(docker inspect -f '{{index .Config.Labels "com.docker.compose.project"}}' "$APP")
  file=$(docker inspect -f '{{index .Config.Labels "com.docker.compose.project.config_files"}}' "$APP")
  file=${file%%,*}
  if [ -n "$project" ] && [ -f "$file" ]; then
    say "Updating $NAME and keeping your settings"
    docker compose -p "$project" -f "$file" up -d
    return 0
  fi
  return 1
}

install_app() {
  local port="$1" ip="$2" file="/DATA/AppData/$APP/docker-compose.yml" i=0
  mkdir -p "$DATA" "${file%/*}"
  write_compose > "$file"

  local code; code=$(od -An -N16 -tx1 /dev/urandom | tr -d ' \n')
  sed -i "s/__SETUP_CODE__/$code/; s/__HOSTNAMES__/localhost,$(hostname),$(hostname).local${ip:+,$ip}/" "$file"
  chmod 600 "$file"
  chown 1000:1000 "$DATA"

  sed -i "s/8444/$port/g" "$file"
  docker compose -f "$file" config -q || stop "The app definition did not pass Docker's check."

  if command -v casaos-cli >/dev/null 2>&1; then
    say "Adding $NAME to the dashboard"
    if casaos-cli app-management install -f "$file"; then
      until docker container inspect "$APP" >/dev/null 2>&1 || [ "$i" -ge 45 ]; do i=$((i + 1)); sleep 2; done
    fi
  fi
  if ! docker container inspect "$APP" >/dev/null 2>&1; then
    say "Starting $NAME with Docker directly"
    docker compose -f "$file" up -d
  fi
}

main() {
  [ "$(id -u)" = 0 ] || stop "Run this with sudo."
  command -v docker >/dev/null 2>&1 || stop "Docker was not found. This script is for ZimaOS and CasaOS."
  docker info >/dev/null 2>&1 || stop "Docker is not running."
  export DOCKER_CONFIG="${DOCKER_CONFIG:-$([ -f /DATA/.docker/config.json ] && echo /DATA/.docker || echo "${HOME:-/root}/.docker")}"
  local port="${PORT:-8444}" ip old="" base
  unset PORT
  ip=$(ip route get 1.1.1.1 2>/dev/null | sed -n 's/.* src \([0-9.]*\).*/\1/p' | head -1) || true
  [ -n "$ip" ] || ip=$(hostname -I 2>/dev/null | awk '{print $1}') || true

  say "Downloading $NAME"
  docker pull "$IMAGE" || {
    stop "The image could not be downloaded. If the package is private, sign in on this server first: sudo docker login ghcr.io -u Farmergamer34yt"
  }

  if docker container inspect "$APP" >/dev/null 2>&1; then
    port=$(container_port "$port")
    if ! update; then
      say "Replacing the old container. Your data in $DATA stays where it is"
      old="$APP-old-$(date +%Y%m%d%H%M%S)"
      docker rename "$APP" "$old"
      docker stop "$old" >/dev/null
      if ! (install_app "$port" "$ip") || ! wait_ready "$SCHEME://localhost:$port"; then
        docker rm -f "$APP" >/dev/null 2>&1 || true
        docker rename "$old" "$APP"
        docker start "$APP" >/dev/null
        stop "The new version did not start, so the old one was put back."
      fi
    fi
  else
    if (exec 3<>"/dev/tcp/127.0.0.1/$port") 2>/dev/null; then
      stop "Port $port is already in use. Choose another by adding PORT=12345 after sudo."
    fi
    install_app "$port" "$ip"
  fi

  base="$SCHEME://localhost:$port"
  wait_ready "$base" || stop "$NAME did not answer. Look at the log with: sudo docker logs $APP"
  say "$NAME is running at $SCHEME://${ip:-localhost}:$port"
  echo "    Your browser warns about the certificate the first time. That is expected."
  if curl -ksS --max-time 5 "$base/api/status" | grep -q '"needsSetup":true'; then
    code=$(docker inspect -f '{{range .Config.Env}}{{println .}}{{end}}' "$APP" | sed -n 's/^SETUP_CODE=//p')
    echo "    Create your admin account with this private link:"
    echo "    $SCHEME://${ip:-localhost}:$port/#setup=$code"
  fi
  if [ -n "$old" ]; then echo "    The old container is stopped. Once you are happy, remove it with: sudo docker rm $old"; fi
}

main
exit 0
