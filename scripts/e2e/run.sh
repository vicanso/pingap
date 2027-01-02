#!/usr/bin/env bash
# End-to-end checks of a built pingap: what the unit tests cannot see,
# because it takes a process, a socket, another server or a second process.
#
#   scripts/e2e/run.sh [path to pingap]      default: target/release/pingap
#
#   E2E_ONLY="reload restart"   run only these cases (names as listed below)
#   E2E_KEEP=1                  leave the working directory behind
#   E2E_PORT_BASE=28100         the first of the ports that are used
#
#   E2E_SYSTEMD=1               also run `systemd`: installs a unit made
#                               from pingap.service under /run, and so
#                               needs systemd and a sudo that asks nothing
#
# Needs bash, curl, python3 and openssl. nginx is used where it is
# installed, as a backend that reads the PROXY protocol; node, or the
# brotli command, as a strict brotli decoder (`compression` skips its
# decoding without either). The cases that
# hand listening sockets from one process to the next (`restart`,
# `restart_guard`, `upgrade`, `systemd`) run on Linux only: pingora does
# not do it anywhere else.
#
# Every check prints one line, `ok` or `FAIL`; the exit status is the
# number of checks that failed. A case that fails prints the end of the
# logs of the processes it ran.
set -u

CASES="samples proxy mcp compression retry_cache reload webhook abnormal_exit foreground proxy_protocol stream direction_d v017 v019 v020 daemon restart restart_guard upgrade systemd"

BIN_ARG=${1:-target/release/pingap}
if [ ! -x "$BIN_ARG" ]; then
  echo "no pingap at $BIN_ARG: build one (make release) or pass its path" >&2
  exit 2
fi
BIN=$(cd "$(dirname "$BIN_ARG")" && pwd)/$(basename "$BIN_ARG")
HERE=$(cd "$(dirname "$0")" && pwd)
ROOT=$(cd "$HERE/../.." && pwd)
# Short: the upgrade socket of a daemon is a path in it, and a socket
# path has room for a hundred characters or so.
WORK=$(mktemp -d /tmp/pingap-e2e.XXXXXX)
PORT_BASE=${E2E_PORT_BASE:-28100}
LINUX=0
[ "$(uname -s)" = "Linux" ] && LINUX=1

PASSED=0
FAILED=0
SKIPPED=0
CASE=
PIDS=()
LOGS=()

ok() {
  PASSED=$((PASSED + 1))
  printf 'ok    %s: %s\n' "$CASE" "$1"
}

# fail <what> [detail]...
fail() {
  FAILED=$((FAILED + 1))
  printf 'FAIL  %s: %s\n' "$CASE" "$1"
  shift
  for line in "$@"; do printf '        %s\n' "$line"; done
}

skip() {
  SKIPPED=$((SKIPPED + 1))
  printf 'skip  %s: %s\n' "$CASE" "$1"
}

# expect <what> <wanted> <got>
expect() {
  if [ "$2" = "$3" ]; then ok "$1"; else fail "$1" "wanted: $2" "got:    $3"; fi
}

# expect_match <what> <extended regex> <got>
expect_match() {
  if printf '%s' "$3" | grep -Eq -- "$2"; then
    ok "$1"
  else
    fail "$1" "wanted something like: $2" "got: $3"
  fi
}

plain() { sed $'s/\x1b\\[[0-9;]*m//g'; }

# run_bg <log file> <command>...: in the background, to be killed at the end
run_bg() {
  local log=$1
  shift
  "$@" >"$log" 2>&1 &
  LAST_PID=$!
  PIDS+=("$LAST_PID")
  LOGS+=("$log")
}

alive() { kill -0 "$1" 2>/dev/null; }

stop() {
  [ -n "${1:-}" ] || return 0
  kill -9 "$1" 2>/dev/null
  wait "$1" 2>/dev/null
  return 0
}

# wait_port <port> [tenths of a second]
wait_port() {
  local _
  for _ in $(seq "${2:-100}"); do
    (exec 3<>"/dev/tcp/127.0.0.1/$1") 2>/dev/null && return 0
    sleep 0.1
  done
  return 1
}

# wait_for <seconds> <command>...: until the command succeeds. By the
# clock, not by the number of tries: a try may take seconds itself.
wait_for() {
  local end=$((SECONDS + $1))
  shift
  while [ "$SECONDS" -lt "$end" ]; do
    "$@" >/dev/null 2>&1 && return 0
    sleep 0.2
  done
  "$@" >/dev/null 2>&1
}

status() { curl -s -o /dev/null -m 8 -w '%{http_code}' "$@"; }
body() { curl -s -m 8 "$@"; }
# status_is <code> <curl arguments>...
status_is() {
  local code=$1
  shift
  [ "$(status "$@")" = "$code" ]
}

backend() { # <port> <name> [plain|proxy]
  run_bg "$DIR/$2.out" python3 "$HERE/backend.py" "$1" "$DIR/$2.log" "${3:-plain}"
  wait_port "$1" || fail "backend $2 listens on $1"
}

# pingap <log file> <arguments>...: in the foreground of a background job
pingap() {
  local log=$1
  shift
  run_bg "$log" "$BIN" "$@"
}

cleanup() {
  local pid file
  # What a case started as root, ahead of the rest: nobody else can end
  # it, and waiting for it would wait for ever. The pattern is written so
  # that it is not the command line of the pkill that looks for it.
  if [ "$LINUX" = 1 ] && sudo -n true 2>/dev/null; then
    sudo pkill -9 -f "[/]${WORK#/}" 2>/dev/null
    sudo chown -R "$(id -u)" "$WORK" 2>/dev/null
  fi
  for pid in "${PIDS[@]:-}"; do stop "$pid"; done
  [ "${E2E_SYSTEMD:-0}" = 1 ] && systemd_cleanup
  # daemons are nobody's child: by their pid files, and by the directory
  # every one of them was started with
  for file in "$WORK"/*/pingap.pid; do
    [ -f "$file" ] && kill -9 "$(cat "$file")" 2>/dev/null
  done
  pkill -9 -f "$WORK" 2>/dev/null
  if [ "${E2E_KEEP:-0}" = 1 ]; then
    echo "kept: $WORK"
  else
    rm -rf "$WORK"
  fi
}
trap cleanup EXIT

# The settings every case starts from. A second is as often as a change
# of the configuration is looked for. LOG_LEVEL= leaves the level out.
basic_conf() { # <directory> [more lines of [basic]]
  mkdir -p "$1"
  {
    echo '[basic]'
    [ -n "${LOG_LEVEL-info}" ] && echo "log_level = \"${LOG_LEVEL-info}\""
    echo 'auto_restart_check_interval = "1s"'
    echo "pid_file = \"$DIR/pingap.pid\""
    echo "upgrade_sock = \"$DIR/pingap_upgrade.sock\""
    [ $# -gt 1 ] && printf '%s\n' "${@:2}"
  } >"$1/basic.toml"
}

# ---------------------------------------------------------------------------
# samples: what the repository tells people to copy is a configuration this
# binary takes, without a key it does not know.
case_samples() {
  local out name
  # The samples name directories under /opt/pingap (a cache, the files of
  # a site), and validating builds the plugins that use them: they are
  # pointed into the directory of this case, which is all that is changed.
  local_paths() {
    find "$1" -type f \( -name '*.toml' -o -name '*.hcl' -o -name '*.kdl' \) \
      -exec sed -i.orig "s#/opt/pingap#$DIR/opt#g" {} \;
    find "$1" -name '*.orig' -delete
  }
  cp -R "$ROOT/conf" "$DIR/conf"
  local_paths "$DIR/conf"
  out=$("$BIN" -t --strict -c "$DIR/conf" 2>&1 | plain)
  expect_match "conf/ validates with --strict" 'Validate config success' "$out"

  "$BIN" --template >"$DIR/template.toml" 2>/dev/null
  out=$("$BIN" -t --strict -c "$DIR/template.toml" 2>&1 | plain)
  expect_match "--template validates" 'Validate config success' "$out"

  for name in "$ROOT"/examples/*/; do
    name=$(basename "$name")
    cp -R "$ROOT/examples/$name" "$DIR/$name"
    rm -f "$DIR/$name/README.md"
    local_paths "$DIR/$name"
    out=$("$BIN" -t --strict -c "$DIR/$name" 2>&1 | plain)
    expect_match "examples/$name validates" 'Validate config success' "$out"
  done

  # what one format writes the other reads
  for name in hcl kdl; do
    if "$BIN" -c "$DIR/conf" "--to-$name" >"$DIR/converted.$name" 2>"$DIR/convert.err"; then
      out=$("$BIN" -t -c "$DIR/converted.$name" 2>&1 | plain)
      expect_match "--to-$name gives a configuration that validates" \
        'Validate config success' "$out"
    else
      fail "--to-$name" "$(plain <"$DIR/convert.err" | tail -3)"
    fi
  done

  out=$("$BIN" --version 2>&1)
  expect_match "--version names the version of Cargo.toml" \
    "$(sed -n 's/^version = "\(.*\)"$/\1/p' "$ROOT/Cargo.toml" | head -1 | sed 's/\./\\./g')" "$out"
  # A binary that was built from a checkout says which commit it is: one
  # that says `unknown` was built where git could not be asked, which has
  # happened to released binaries.
  if [ -n "${GITHUB_ACTIONS:-}" ]; then
    expect_match "--version names the commit" '\([0-9a-f]{40}, tls=' "$out"
  fi

  # Every page of a plugin is in the sidebar of the documentation site:
  # one that is not can only be reached from the index.
  out=
  for name in "$ROOT"/pingap-plugin/docs/*.md; do
    name=$(basename "$name" .md)
    grep -q "/plugins/$name\`" "$ROOT/website/.vitepress/config.mts" || out="$out $name"
  done
  expect "every plugin page is in the sidebar of the site" "" "$out"

  # Importers (--from-nginx on :80 and --from-caddy on :443) emit valid TOML.
  cat >"$DIR/import.nginx.conf" <<'NGX'
http {
    server {
        listen 80;
        server_name alpha.example.test;
        location / {
            proxy_pass http://127.0.0.1:8001;
        }
    }
    server {
        listen 80;
        server_name beta.example.test;
        location / {
            proxy_pass http://127.0.0.1:8002;
        }
    }
}
NGX
  if "$BIN" --from-nginx "$DIR/import.nginx.conf" >"$DIR/from_nginx.toml" 2>"$DIR/from_nginx.err"; then
    out=$("$BIN" -t -c "$DIR/from_nginx.toml" 2>&1 | plain)
    expect_match "--from-nginx multi-vhost :80 validates" 'Validate config success' "$out"
    if grep -q '0\.0\.0\.0:80' "$DIR/from_nginx.toml" &&
      grep -q '127\.0\.0\.1:8001' "$DIR/from_nginx.toml" &&
      grep -q '127\.0\.0\.1:8002' "$DIR/from_nginx.toml"; then
      ok "--from-nginx merges multi-vhost :80 sites and preserves upstreams"
    else
      fail "--from-nginx merges multi-vhost :80 sites" "$(cat "$DIR/from_nginx.toml")"
    fi
  else
    fail "--from-nginx" "$(plain <"$DIR/from_nginx.err" | tail -5)"
  fi

  mkdir -p "$DIR/nginx-dir/conf.d" "$DIR/nginx-dir/snippets"
  cat >"$DIR/nginx-dir/snippets/proxy.conf" <<'NGX_SNIP'
proxy_set_header X-Real-IP $remote_addr;
NGX_SNIP
  cat >"$DIR/nginx-dir/nginx.conf" <<'NGX_MAIN'
http {
    gzip on;
    include conf.d/*.conf;
}
NGX_MAIN
  cat >"$DIR/nginx-dir/conf.d/app.conf" <<'NGX_APP'
server {
    listen 8081;
    server_name dir.example.test;
    location / {
        include snippets/proxy.conf;
        proxy_pass http://127.0.0.1:8003;
    }
}
NGX_APP
  if "$BIN" --from-nginx "$DIR/nginx-dir" >"$DIR/from_nginx_dir.toml" 2>"$DIR/from_nginx_dir.err"; then
    out=$("$BIN" -t --strict -c "$DIR/from_nginx_dir.toml" 2>&1 | plain)
    expect_match "--from-nginx directory with includes validates with --strict" 'Validate config success' "$out"
  else
    fail "--from-nginx directory" "$(plain <"$DIR/from_nginx_dir.err" | tail -5)"
  fi

  cat >"$DIR/Caddyfile" <<'CADDY'
api.example.test {
    reverse_proxy 127.0.0.1:3001
}
admin.example.test {
    reverse_proxy 127.0.0.1:3002
}
CADDY
  if "$BIN" --from-caddy "$DIR/Caddyfile" >"$DIR/from_caddy.toml" 2>"$DIR/from_caddy.err"; then
    out=$("$BIN" -t -c "$DIR/from_caddy.toml" 2>&1 | plain)
    expect_match "--from-caddy multi-site :443 validates" 'Validate config success' "$out"
    if grep -q '0\.0\.0\.0:443' "$DIR/from_caddy.toml" &&
      grep -q 'global_certificates = true' "$DIR/from_caddy.toml"; then
      ok "--from-caddy merges multi-site :443 config with global_certificates"
    else
      fail "--from-caddy merges multi-site :443 config" "$(cat "$DIR/from_caddy.toml")"
    fi
  else
    fail "--from-caddy" "$(plain <"$DIR/from_caddy.err" | tail -5)"
  fi

  # --save-conf persists quick-start config to a fresh path and refuses overwriting a non-empty file.
  local save_proxy=$((PORT_BASE + 1)) save_up=$((PORT_BASE + 2)) save_pid before_save
  pingap "$DIR/save.log" --upstream "127.0.0.1:$save_up" \
    --addr "127.0.0.1:$save_proxy" --save-conf "$DIR/saved.toml"
  save_pid=$LAST_PID
  wait_port "$save_proxy" || fail "--save-conf quick-start listens on $save_proxy"
  stop "$save_pid"
  out=$("$BIN" -t -c "$DIR/saved.toml" 2>&1 | plain)
  expect_match "--save-conf output validates" 'Validate config success' "$out"
  if grep -q "127\\.0\\.0\\.1:$save_up" "$DIR/saved.toml"; then
    ok "--save-conf wrote upstream into $DIR/saved.toml"
  else
    fail "--save-conf wrote upstream" "$(cat "$DIR/saved.toml")"
  fi
  before_save=$(cat "$DIR/saved.toml")
  if "$BIN" --upstream "127.0.0.1:$save_up" --addr "127.0.0.1:$save_proxy" \
    --save-conf "$DIR/saved.toml" >"$DIR/save_overwrite.out" 2>&1; then
    fail "--save-conf refuses overwriting non-empty file" "unexpected exit 0"
  else
    ok "--save-conf refuses overwriting non-empty file"
  fi
  expect "--save-conf refusal leaves existing file intact" "$before_save" "$(cat "$DIR/saved.toml")"

  # Braced single-token, paren single-token, and tab-separated two-token rewrites pass -t.
  cat >"$DIR/rewrite_forms.toml" <<'CONF'
[upstreams.u1]
addrs = ["127.0.0.1:8001"]

[locations.l_braced]
host = '~^(?P<subd>[^.]+)\.example\.test$'
path = "/any"
upstream = "u1"
rewrite = "/t/${subd}"

[locations.l_paren]
path = "/items"
upstream = "u1"
rewrite = "/(v1$1"

[locations.l_tab]
host = '~^(?P<subd>[^.]+)\.example\.test$'
path = "/api/"
upstream = "u1"
rewrite = "^/api/(.*)\t/v2/${subd}/$1"
CONF
  out=$("$BIN" -t -c "$DIR/rewrite_forms.toml" 2>&1 | plain)
  expect_match "braced/paren/tab rewrite forms validate with -t" 'Validate config success' "$out"
}

# ---------------------------------------------------------------------------
# proxy: a request goes through to a backend, and the admin is in the
# binary with its page.
case_proxy() {
  local proxy=$((PORT_BASE + 10)) admin=$((PORT_BASE + 11)) up=$((PORT_BASE + 12))
  backend $up b1
  basic_conf "$DIR/c"
  printf '[upstreams.b1]\naddrs = ["127.0.0.1:%s"]\n' $up >"$DIR/c/upstreams.toml"
  cat >"$DIR/c/plugins.toml" <<'CONF'
[plugins.health]
category = "health"
path = "/health"
CONF
  cat >"$DIR/c/locations.toml" <<'CONF'
[locations.health]
path = "/health"
plugins = ["health"]

[locations.b1]
upstream = "b1"
path = "/"
CONF
  printf '[servers.main]\naddr = "127.0.0.1:%s"\nlocations = ["health", "b1"]\n' $proxy >"$DIR/c/servers.toml"
  pingap "$DIR/pingap.log" -c "$DIR/c" --admin "127.0.0.1:$admin"
  wait_port $proxy || fail "pingap listens on $proxy"

  local health_resp
  health_resp=$(curl -s -m 8 -w '\n%{http_code}' "http://127.0.0.1:$proxy/health")
  expect "GET /health returns 200 ready without draining" ok "$(
    python3 - "$health_resp" <<'PY'
import json, sys
body_text, code = sys.argv[1].rsplit("\n", 1)
assert code == "200", (code, body_text)
data = json.loads(body_text)
assert data.get("ready") is True, data
assert "draining" not in data, data
print("ok")
PY
  )"
  expect "GET through the proxy" "plain - - - path=/hello?a=1 200" \
    "$(curl -s -m 8 -w ' %{http_code}' "http://127.0.0.1:$proxy/hello?a=1" | tr -d '\n' | sed 's/ conn=[0-9]* req=[0-9]*//')"
  expect "POST with a body" 200 \
    "$(status -X POST --data-binary @"$HERE/backend.py" "http://127.0.0.1:$proxy/upload")"
  # the admin page and its assets are built into the binary
  wait_port $admin || fail "the admin listens on $admin"
  expect_match "the admin serves its page" '<div id="root"' "$(body "http://127.0.0.1:$admin/")"
  local asset
  asset=$(body "http://127.0.0.1:$admin/" | grep -o 'assets/index-[A-Za-z0-9_-]*\.js' | head -1)
  expect "the admin serves the script the page names ($asset)" 200 \
    "$(status "http://127.0.0.1:$admin/$asset")"
  expect "the admin API answers" 200 "$(status "http://127.0.0.1:$admin/api/basic")"
  expect "POST /api/mcp returns 404 when enable_mcp is omitted" 404 \
    "$(status -X POST -H 'Content-Type: application/json' -d '{}' "http://127.0.0.1:$admin/api/mcp")"

  # A key that takes a cargo feature. A build that has it reads the key;
  # one that has not says so, and refuses it with --strict.
  local features out strict
  features=$(body "http://127.0.0.1:$admin/api/basic" |
    python3 -c 'import json,sys; print(" ".join(json.load(sys.stdin)["features"]))' 2>/dev/null)
  # The plugins that are registered when the factory is first used, not
  # before `main`: the ones of the binary, and image_optim in a full build.
  local supported
  supported=$(body "http://127.0.0.1:$admin/api/basic" |
    python3 -c 'import json,sys; print(" ".join(json.load(sys.stdin)["supported_plugins"]))' 2>/dev/null)
  expect_match "the plugins of the binary are registered (admin, health, stats)" \
    ' admin .* health .* stats ' " $supported "
  case " $features " in
  *" full "*)
    expect_match "and image_optim, in a full build" ' image_optim ' " $supported " ;;
  esac
  mkdir -p "$DIR/m" && cp "$DIR"/c/*.toml "$DIR/m/"
  printf 'prometheus_metrics = "/metrics"\n' >>"$DIR/m/servers.toml"
  out=$("$BIN" -t -c "$DIR/m" 2>&1 | plain)
  strict=$("$BIN" -t --strict -c "$DIR/m" 2>&1 | plain)
  case " $features " in
  *" tracing "*)
    expect_match "prometheus_metrics, in a build with tracing: taken with --strict" \
      'Validate config success' "$strict"
    expect "and nothing is said about the build" 0 "$(printf '%s' "$out" | grep -c 'needs a build')"
    ;;
  *)
    expect_match "prometheus_metrics, in a build without tracing: said" \
      'server\(main\): "prometheus_metrics" needs a build with the tracing feature' "$out"
    expect_match "as a warning: the configuration validates" 'Validate config success' "$out"
    expect_match "and as an error with --strict" 'this build of pingap does not read' "$strict"
    expect "which does not validate" 0 "$(printf '%s' "$strict" | grep -c 'Validate config success')"
    ;;
  esac

  # Full config response includes non-empty KDL, and /api/traffic exposes streams & cache_memory_evictions.
  local full_json base_toml traffic_json diff_up_json diff_srv_json
  full_json=$(body "http://127.0.0.1:$admin/api/configs/full")
  expect "GET /api/configs/full returns non-empty kdl" ok "$(
    python3 - "$full_json" <<'PY'
import json, sys
data = json.loads(sys.argv[1])
kdl = data.get("kdl", "")
assert kdl.strip() and 'server "main"' in kdl and 'upstream "b1"' in kdl, f"bad kdl: {kdl!r}"
print("ok")
PY
  )"
  base_toml=$(python3 -c 'import json,sys; print(json.loads(sys.argv[1])["original"])' "$full_json")

  traffic_json=$(body "http://127.0.0.1:$admin/api/traffic")
  expect "GET /api/traffic exposes streams and cache_memory_evictions" ok "$(
    python3 - "$traffic_json" <<'PY'
import json, sys
data = json.loads(sys.argv[1])
assert isinstance(data.get("streams"), dict), f"missing streams: {data}"
assert isinstance(data.get("cache_memory_evictions"), int), f"missing cache_memory_evictions: {data}"
print("ok")
PY
  )"

  # POST /api/configs/diff distinguishes hot-reloadable upstream edits from listener addr restarts.
  diff_up_json=$(python3 - "$base_toml" "$up" <<'PY' | curl -s -m 8 -X POST --data-binary @- "http://127.0.0.1:$admin/api/configs/diff"
import sys
toml_text = sys.argv[1]
up_port = sys.argv[2]
print(toml_text.replace(f'addrs = ["127.0.0.1:{up_port}"]', f'addrs = ["127.0.0.1:{up_port}"]\nremark = "diff-only"'))
PY
  )
  expect "POST /api/configs/diff marks upstream-only edit as hot-reloadable" ok "$(
    python3 - "$diff_up_json" <<'PY'
import json, sys
data = json.loads(sys.argv[1])
assert data.get("valid") is True, data
assert data.get("restart_required") is False, data
assert data.get("left_for_restart") == [], data
assert any("upstream:b1" in line for line in data.get("diff", [])), data
print("ok")
PY
  )"

  local diff_srv_remark_json
  diff_srv_remark_json=$(python3 - "$base_toml" "$proxy" <<'PY' | curl -s -m 8 -X POST --data-binary @- "http://127.0.0.1:$admin/api/configs/diff"
import sys
toml_text, proxy_port = sys.argv[1], sys.argv[2]
print(toml_text.replace(f'addr = "127.0.0.1:{proxy_port}"', f'addr = "127.0.0.1:{proxy_port}"\nremark = "xxxx"'))
PY
  )
  expect "POST /api/configs/diff marks server remark edit as hot-reloadable" ok "$(
    python3 - "$diff_srv_remark_json" <<'PY'
import json, sys
data = json.loads(sys.argv[1])
assert data.get("valid") is True, data
assert data.get("restart_required") is False, data
assert data.get("left_for_restart") == [], data
assert any("server:main" in line for line in data.get("diff", [])), data
print("ok")
PY
  )"

  local diff_moved=$((PORT_BASE + 13))
  diff_srv_json=$(python3 - "$base_toml" "$proxy" "$diff_moved" <<'PY' | curl -s -m 8 -X POST --data-binary @- "http://127.0.0.1:$admin/api/configs/diff"
import sys
toml_text, old_p, new_p = sys.argv[1], sys.argv[2], sys.argv[3]
print(toml_text.replace(f'127.0.0.1:{old_p}', f'127.0.0.1:{new_p}'))
PY
  )
  expect "POST /api/configs/diff marks server addr change as restart_required" ok "$(
    python3 - "$diff_srv_json" "$diff_moved" <<'PY'
import json, sys
data = json.loads(sys.argv[1])
moved = sys.argv[2]
assert data.get("valid") is True, data
assert data.get("restart_required") is True, data
left = "\n".join(data.get("left_for_restart", []))
assert moved in left, data
print("ok")
PY
  )"

  # Manual snapshot + automatic before_update snapshot + rollback via /api/configs/import.
  local snap_resp upd_code snaps_json rollback_toml imp_code
  snap_resp=$(curl -s -m 8 -X POST -w '\n%{http_code}' -H 'Content-Type: application/json' \
    -d '{"remark":"e2e-manual"}' "http://127.0.0.1:$admin/api/configs/snapshots")
  expect "POST /api/configs/snapshots creates manual snapshot" ok "$(
    python3 - "$snap_resp" <<'PY'
import json, sys
body, code = sys.argv[1].rsplit("\n", 1)
assert code == "200", (code, body)
item = json.loads(body)
assert item.get("source") == "manual", item
assert item.get("remark") == "e2e-manual", item
assert item.get("toml"), item
print("ok")
PY
  )"

  upd_code=$(status -X POST -H 'Content-Type: application/json' \
    -d "{\"addrs\":[\"127.0.0.1:$up\"],\"remark\":\"e2e-mutated\"}" \
    "http://127.0.0.1:$admin/api/configs/upstream/b1")
  expect "POST /api/configs/upstream/b1 updates upstream" 204 "$upd_code"
  expect "GET /api/configs/upstream sees e2e-mutated" e2e-mutated "$(
    body "http://127.0.0.1:$admin/api/configs/upstream" |
      python3 -c 'import json,sys; print(json.load(sys.stdin)["b1"].get("remark",""))' 2>/dev/null
  )"

  snaps_json=$(body "http://127.0.0.1:$admin/api/configs/snapshots")
  expect "GET /api/configs/snapshots contains both before_update and manual" ok "$(
    python3 - "$snaps_json" <<'PY'
import json, sys
snaps = json.loads(sys.argv[1]).get("snapshots", [])
sources = [s.get("source") for s in snaps]
assert "before_update" in sources and "manual" in sources, snaps
assert any(s.get("source") == "manual" and s.get("remark") == "e2e-manual" for s in snaps), snaps
print("ok")
PY
  )"

  rollback_toml=$(python3 - "$snaps_json" <<'PY'
import json, sys
snaps = json.loads(sys.argv[1]).get("snapshots", [])
manual = next(s for s in snaps if s.get("source") == "manual" and s.get("remark") == "e2e-manual")
print(manual["toml"], end="")
PY
  )
  imp_code=$(printf '%s' "$rollback_toml" | curl -s -o /dev/null -m 8 -w '%{http_code}' -X POST --data-binary @- "http://127.0.0.1:$admin/api/configs/import")
  expect "POST /api/configs/import rolls back to manual snapshot" 204 "$imp_code"
  expect "after rollback, upstream remark is cleared" "" "$(
    body "http://127.0.0.1:$admin/api/configs/upstream" |
      python3 -c 'import json,sys; print(json.load(sys.stdin)["b1"].get("remark") or "")' 2>/dev/null
  )"
  expect "GET through proxy still returns 200 after rollback" 200 \
    "$(status "http://127.0.0.1:$proxy/hello?a=1")"

  # ?dry_run=1 validates valid/invalid config updates without mutating stored config or snapshots.
  local before_snaps dry_ok_resp dry_bad_code after_snaps
  before_snaps=$(body "http://127.0.0.1:$admin/api/configs/snapshots" |
    python3 -c 'import json,sys; print(len(json.load(sys.stdin).get("snapshots", [])))' 2>/dev/null)
  dry_ok_resp=$(curl -s -m 8 -w '\n%{http_code}' -X POST -H 'Content-Type: application/json' \
    -d "{\"addrs\":[\"127.0.0.1:$up\"],\"remark\":\"dry-run-only\"}" \
    "http://127.0.0.1:$admin/api/configs/upstream/b1?dry_run=1")
  expect "POST ?dry_run=1 previews valid edit without mutating storage" ok "$(
    python3 - "$dry_ok_resp" <<'PY'
import json, sys
body_text, code = sys.argv[1].rsplit("\n", 1)
assert code == "200", (code, body_text)
data = json.loads(body_text)
assert data.get("valid") is True, data
assert any("dry-run-only" in line for line in data.get("diff", [])), data
print("ok")
PY
  )"
  expect "?dry_run=1 leaves stored upstream remark untouched" "" "$(
    body "http://127.0.0.1:$admin/api/configs/upstream" |
      python3 -c 'import json,sys; print(json.load(sys.stdin)["b1"].get("remark") or "")' 2>/dev/null
  )"
  after_snaps=$(body "http://127.0.0.1:$admin/api/configs/snapshots" |
    python3 -c 'import json,sys; print(len(json.load(sys.stdin).get("snapshots", [])))' 2>/dev/null)
  expect "?dry_run=1 creates no snapshot" "$before_snaps" "$after_snaps"

  dry_bad_code=$(status -X POST -H 'Content-Type: application/json' \
    -d '{"addrs":[]}' \
    "http://127.0.0.1:$admin/api/configs/upstream/b1?dry_run=1")
  expect "invalid POST ?dry_run=1 returns 400" 400 "$dry_bad_code"
  expect "invalid ?dry_run=1 leaves stored upstream intact" "127.0.0.1:$up" "$(
    body "http://127.0.0.1:$admin/api/configs/upstream" |
      python3 -c 'import json,sys; print(",".join(json.load(sys.stdin)["b1"].get("addrs", [])))' 2>/dev/null
  )"

  # Read-only account and token mask secrets (`crc32:`) in full config & snapshots and receive 403 on writes.
  local ro_proxy=$((PORT_BASE + 14)) ro_admin=$((PORT_BASE + 15))
  local rw_tok="e2e-rw-tok" ro_tok="e2e-ro-tok" rw_sha ro_sha ro_acct_hdr ro_pid
  local rw_full ro_snap masked_full masked_snap masked_acct
  rw_sha=$(printf '%s' "$rw_tok" | python3 -c 'import hashlib,sys; print(hashlib.sha256(sys.stdin.buffer.read()).hexdigest())')
  ro_sha=$(printf '%s' "$ro_tok" | python3 -c 'import hashlib,sys; print(hashlib.sha256(sys.stdin.buffer.read()).hexdigest())')
  mkdir -p "$DIR/ro"
  cat >"$DIR/ro/basic.toml" <<CONF
[basic]
log_level = "info"
pid_file = "$DIR/ro.pid"
upgrade_sock = "$DIR/ro_upgrade.sock"
CONF
  printf '[upstreams.b1]\naddrs = ["127.0.0.1:%s"]\n' "$up" >"$DIR/ro/upstreams.toml"
  printf '[locations.b1]\nupstream = "b1"\npath = "/"\n' >"$DIR/ro/locations.toml"
  cat >"$DIR/ro/plugins.toml" <<'CONF'
[plugins.ro_sec]
category = "key_auth"
header = "X-Api-Key"
keys = ["e2e-top-secret-key"]
CONF
  printf '[servers.main]\naddr = "127.0.0.1:%s"\nlocations = ["b1"]\n' "$ro_proxy" >"$DIR/ro/servers.toml"
  pingap "$DIR/ro_pingap.log" -c "$DIR/ro" \
    --admin "admin:adminpass@127.0.0.1:$ro_admin/?token=rw:$rw_sha&readonly=viewer:viewpass&readonly_token=ro:$ro_sha"
  ro_pid=$LAST_PID
  wait_port "$ro_admin" || fail "ro admin listens on $ro_admin"

  expect "RW token creates manual snapshot with raw secret" ok "$(
    ro_snap=$(curl -s -m 8 -w '\n%{http_code}' -X POST -H 'Content-Type: application/json' \
      -H "Authorization: Bearer $rw_tok" -d '{"remark":"ro-mask-check"}' \
      "http://127.0.0.1:$ro_admin/api/configs/snapshots")
    python3 - "$ro_snap" <<'PY'
import json, sys
body_text, code = sys.argv[1].rsplit("\n", 1)
assert code == "200", (code, body_text)
item = json.loads(body_text)
assert "e2e-top-secret-key" in item.get("toml", ""), item
print("ok")
PY
  )"
  rw_full=$(body -H "Authorization: Bearer $rw_tok" "http://127.0.0.1:$ro_admin/api/configs/full")
  expect "RW token sees raw secret in /api/configs/full" ok "$(
    python3 - "$rw_full" <<'PY'
import json, sys
data = json.loads(sys.argv[1])
assert "e2e-top-secret-key" in data.get("original", ""), data
print("ok")
PY
  )"

  masked_full=$(body -H "Authorization: Bearer $ro_tok" "http://127.0.0.1:$ro_admin/api/configs/full")
  expect "RO token masks secrets (crc32:) in /api/configs/full" ok "$(
    python3 - "$masked_full" <<'PY'
import json, sys
data = json.loads(sys.argv[1])
orig = data.get("original", "")
assert "e2e-top-secret-key" not in orig, orig
assert "crc32:" in orig, orig
print("ok")
PY
  )"
  masked_snap=$(body -H "Authorization: Bearer $ro_tok" "http://127.0.0.1:$ro_admin/api/configs/snapshots")
  expect "RO token masks secrets (crc32:) in /api/configs/snapshots" ok "$(
    python3 - "$masked_snap" <<'PY'
import json, sys
snaps = json.loads(sys.argv[1]).get("snapshots", [])
assert snaps, snaps
toml = "\n".join(s.get("toml", "") for s in snaps)
assert "e2e-top-secret-key" not in toml, toml
assert "crc32:" in toml, toml
print("ok")
PY
  )"
  expect "RO token gets read_only=true in /api/basic" ok "$(
    body -H "Authorization: Bearer $ro_tok" "http://127.0.0.1:$ro_admin/api/basic" |
      python3 -c 'import json,sys; d=json.load(sys.stdin); assert d.get("read_only") is True, d; print("ok")'
  )"
  expect "RO token receives 403 on upstream write" 403 "$(
    status -X POST -H 'Content-Type: application/json' \
      -H "Authorization: Bearer $ro_tok" \
      -d "{\"addrs\":[\"127.0.0.1:$up\"],\"remark\":\"ro-write\"}" \
      "http://127.0.0.1:$ro_admin/api/configs/upstream/b1"
  )"
  expect "RO token receives 403 on snapshot create" 403 "$(
    status -X POST -H 'Content-Type: application/json' \
      -H "Authorization: Bearer $ro_tok" -d '{"remark":"nope"}' \
      "http://127.0.0.1:$ro_admin/api/configs/snapshots"
  )"
  expect "RO token receives 403 on config import" 403 "$(
    printf '%s' "$rw_full" | python3 -c 'import json,sys; print(json.load(sys.stdin)["original"], end="")' |
      curl -s -o /dev/null -m 8 -w '%{http_code}' -X POST \
        -H "Authorization: Bearer $ro_tok" --data-binary @- \
        "http://127.0.0.1:$ro_admin/api/configs/import"
  )"

  ro_acct_hdr=$(python3 -c 'import hashlib,time; ts=int(time.time()); cred="viewer:viewpass:" + str(ts); print(hashlib.sha256(cred.encode()).hexdigest() + ":" + str(ts))')
  masked_acct=$(body -H "Authorization: $ro_acct_hdr" "http://127.0.0.1:$ro_admin/api/configs/full")
  expect "RO account masks secrets (crc32:) in /api/configs/full" ok "$(
    python3 - "$masked_acct" <<'PY'
import json, sys
orig = json.loads(sys.argv[1]).get("original", "")
assert "e2e-top-secret-key" not in orig, orig
assert "crc32:" in orig, orig
print("ok")
PY
  )"
  expect "RO account receives 403 on upstream write" 403 "$(
    status -X POST -H 'Content-Type: application/json' \
      -H "Authorization: $ro_acct_hdr" \
      -d "{\"addrs\":[\"127.0.0.1:$up\"],\"remark\":\"ro-acct-write\"}" \
      "http://127.0.0.1:$ro_admin/api/configs/upstream/b1"
  )"
  stop "$ro_pid"
}

# ---------------------------------------------------------------------------
# mcp: opt-in stateless Admin MCP endpoint (?enable_mcp=true), RO filtering &
# crc32 masking, RW dry_run/live upserts, snapshot restore, and admin-plugin guardrails.
case_mcp() {
  local proxy=$((PORT_BASE + 200)) admin=$((PORT_BASE + 201)) up=$((PORT_BASE + 202))
  local rw_tok="mcp-rw-tok" ro_tok="mcp-ro-tok" rw_sha ro_sha
  rw_sha=$(printf '%s' "$rw_tok" | python3 -c 'import hashlib,sys; print(hashlib.sha256(sys.stdin.buffer.read()).hexdigest())')
  ro_sha=$(printf '%s' "$ro_tok" | python3 -c 'import hashlib,sys; print(hashlib.sha256(sys.stdin.buffer.read()).hexdigest())')
  backend "$up" b1
  basic_conf "$DIR/c"
  printf '[upstreams.b1]\naddrs = ["127.0.0.1:%s"]\n' "$up" >"$DIR/c/upstreams.toml"
  printf '[locations.b1]\nupstream = "b1"\npath = "/"\n' >"$DIR/c/locations.toml"
  cat >"$DIR/c/plugins.toml" <<'CONF'
[plugins.mcp_sec]
category = "key_auth"
header = "X-Api-Key"
keys = ["mcp-top-secret-key"]

[plugins.protected_admin]
category = "admin"
path = "/extra-admin"
authorizations = ["YWRtaW46cGFzcw=="]
CONF
  printf '[servers.main]\naddr = "127.0.0.1:%s"\nlocations = ["b1"]\n' "$proxy" >"$DIR/c/servers.toml"
  pingap "$DIR/pingap.log" -c "$DIR/c" \
    --admin "admin:adminpass@127.0.0.1:$admin/?token=rw:$rw_sha&readonly_token=ro:$ro_sha&enable_mcp=true"
  wait_port "$admin" || fail "mcp admin listens on $admin"
  wait_port "$proxy" || fail "mcp proxy listens on $proxy"

  expect "GET /api/basic reports mcp_enabled=true" ok "$(
    body -H "Authorization: Bearer $rw_tok" "http://127.0.0.1:$admin/api/basic" |
      python3 -c 'import json,sys; d=json.load(sys.stdin); assert d.get("mcp_enabled") is True, d; print("ok")'
  )"
  expect "GET /api/mcp returns 405 Method Not Allowed" 405 \
    "$(status -H "Authorization: Bearer $rw_tok" "http://127.0.0.1:$admin/api/mcp")"
  expect "unauthenticated POST /api/mcp returns 401" 401 \
    "$(status -X POST -H 'Content-Type: application/json' -d '{}' "http://127.0.0.1:$admin/api/mcp")"

  expect "MCP initialize, notifications/initialized, tools/list, masking, upserts, guards, and snapshot restore" ok "$(
    python3 - "$admin" "$rw_tok" "$ro_tok" "$up" "$proxy" <<'PY'
import json, sys, time, urllib.error, urllib.request

port, rw_tok, ro_tok, up_port, proxy_port = sys.argv[1], sys.argv[2], sys.argv[3], sys.argv[4], sys.argv[5]
url = f"http://127.0.0.1:{port}/api/mcp"

def post_mcp(token, payload):
    data = json.dumps(payload).encode()
    req = urllib.request.Request(
        url,
        data=data,
        method="POST",
        headers={
            "Content-Type": "application/json",
            "Authorization": f"Bearer {token}",
        },
    )
    with urllib.request.urlopen(req, timeout=8) as resp:
        body = resp.read().decode()
        return resp.status, (json.loads(body) if body else None)

def call_tool(token, name, arguments):
    st, doc = post_mcp(token, {
        "jsonrpc": "2.0",
        "id": 1,
        "method": "tools/call",
        "params": {"name": name, "arguments": arguments},
    })
    assert st == 200, (name, st, doc)
    return doc

# 1. initialize & notifications/initialized
st, init = post_mcp(ro_tok, {
    "jsonrpc": "2.0",
    "id": 1,
    "method": "initialize",
    "params": {"protocolVersion": "2025-03-26"},
})
assert st == 200 and init["result"]["protocolVersion"] == "2025-03-26", init

st, notif = post_mcp(ro_tok, {"jsonrpc": "2.0", "method": "notifications/initialized"})
assert st == 202 and notif is None, (st, notif)

# 2. tools/list RO=14, RW=23 (no restart)
_, ro_tools = post_mcp(ro_tok, {"jsonrpc": "2.0", "id": 2, "method": "tools/list"})
ro_names = [t["name"] for t in ro_tools["result"]["tools"]]
assert len(ro_names) == 14, ro_names
assert "upsert_config" not in ro_names, ro_names
assert "get_upstreams_status" in ro_names, ro_names
assert "get_cache_status" in ro_names and "lookup_cache" in ro_names, ro_names
assert "get_recent_requests" in ro_names and "list_banned_ips" in ro_names, ro_names

_, rw_tools = post_mcp(rw_tok, {"jsonrpc": "2.0", "id": 3, "method": "tools/list"})
rw_names = [t["name"] for t in rw_tools["result"]["tools"]]
assert len(rw_names) == 23, rw_names
assert "create_snapshot" in rw_names and "purge_cache" in rw_names and "clear_traffic" in rw_names, rw_names
assert not any("restart" in n for n in rw_names), rw_names

# 2b. get_recent_requests activates lease, captures proxied request, and masks secrets for RO
lease_res = call_tool(ro_tok, "get_recent_requests", {"lease_secs": 15, "limit": 5})
lease_data = json.loads(lease_res["result"]["content"][0]["text"])
assert lease_data["active"] is True, lease_data
req_probe = urllib.request.Request(
    f"http://127.0.0.1:{proxy_port}/mcp-probe?access_token=mcp-secret-999&ok=1",
    headers={"Host": "mcp-live.local"},
)
with urllib.request.urlopen(req_probe, timeout=5) as pr:
    assert pr.status == 200
captured_ro = None
for _ in range(15):
    res = call_tool(ro_tok, "get_recent_requests", {"host": "mcp-live.local", "limit": 5})
    data = json.loads(res["result"]["content"][0]["text"])
    if data["requests"]:
        captured_ro = data["requests"][0]
        break
    time.sleep(0.1)
assert captured_ro is not None, "expected captured request via MCP get_recent_requests"
assert captured_ro["path"] == "/mcp-probe", captured_ro
assert "ok=1" in captured_ro["uri"] and "mcp-secret-999" not in captured_ro["uri"], captured_ro
captured_rw = json.loads(
    call_tool(rw_tok, "get_recent_requests", {"host": "mcp-live.local", "limit": 5})["result"]["content"][0]["text"]
)["requests"][0]
assert "mcp-secret-999" in captured_rw["uri"], captured_rw

traffic_res = call_tool(ro_tok, "get_traffic", {"window": "24h"})
traffic_data = json.loads(traffic_res["result"]["content"][0]["text"])
assert traffic_data["window"] == "24h", traffic_data

up_status_res = call_tool(ro_tok, "get_upstreams_status", {})
up_status_data = json.loads(up_status_res["result"]["content"][0]["text"])
assert isinstance(up_status_data.get("upstreams"), list), up_status_data

cache_status_res = call_tool(ro_tok, "get_cache_status", {})
cache_status_data = json.loads(cache_status_res["result"]["content"][0]["text"])
assert isinstance(cache_status_data.get("backends"), list), cache_status_data

# 3. RO get_config masks secrets; RW sees raw; schema template works
ro_cfg = call_tool(ro_tok, "get_config", {"category": "plugin"})
ro_cfg_text = ro_cfg["result"]["content"][0]["text"]
assert "mcp-top-secret-key" not in ro_cfg_text and "crc32:" in ro_cfg_text, ro_cfg_text

rw_cfg = call_tool(rw_tok, "get_config", {"category": "plugin"})
assert "mcp-top-secret-key" in rw_cfg["result"]["content"][0]["text"], rw_cfg

_, schema = post_mcp(ro_tok, {
    "jsonrpc": "2.0",
    "id": 4,
    "method": "resources/read",
    "params": {"uri": "pingap://schema/upstream"},
})
assert "addrs" in schema["result"]["contents"][0]["text"], schema

# 4. RO write rejected
for ro_tool, ro_args in [
    ("upsert_config", {"category": "upstream", "name": "u_mcp", "config": {"addrs": [f"127.0.0.1:{up_port}"]}}),
    ("create_snapshot", {"remark": "ro-blocked"}),
    ("purge_cache", {"url": "https://mcp.example/a"}),
    ("clear_traffic", {}),
]:
    ro_write = call_tool(ro_tok, ro_tool, ro_args)
    assert ro_write["error"]["code"] == -32003, (ro_tool, ro_write)

clr_traffic_res = call_tool(rw_tok, "clear_traffic", {})
clr_traffic_data = json.loads(clr_traffic_res["result"]["content"][0]["text"])
assert clr_traffic_data["cleared"] is True, clr_traffic_data

# 5. RW create_snapshot + dry_run + live upsert_config
manual_snap = call_tool(rw_tok, "create_snapshot", {"remark": "mcp-e2e-snap"})
manual_snap_data = json.loads(manual_snap["result"]["content"][0]["text"])
assert manual_snap_data["source"] == "manual" and manual_snap_data["remark"] == "mcp-e2e-snap", manual_snap_data

dry = call_tool(rw_tok, "upsert_config", {
    "category": "upstream",
    "name": "u_mcp",
    "config": {"addrs": [f"127.0.0.1:{up_port}"]},
    "dry_run": True,
})
dry_data = json.loads(dry["result"]["content"][0]["text"])
assert dry_data["valid"] is True, dry_data

before_up = json.loads(call_tool(rw_tok, "get_config", {"category": "upstream"})["result"]["content"][0]["text"])
assert "u_mcp" not in before_up, before_up

live = call_tool(rw_tok, "upsert_config", {
    "category": "upstream",
    "name": "u_mcp",
    "config": {"addrs": [f"127.0.0.1:{up_port}"]},
})
assert json.loads(live["result"]["content"][0]["text"])["saved"] is True, live
after_up = json.loads(call_tool(rw_tok, "get_config", {"category": "upstream"})["result"]["content"][0]["text"])
assert "u_mcp" in after_up, after_up

# 6. Prohibited admin plugin create/modify/delete rejected
for res in [
    call_tool(rw_tok, "upsert_config", {
        "category": "plugin",
        "name": "new_adm",
        "config": {"category": "admin", "path": "/x"},
    }),
    call_tool(rw_tok, "upsert_config", {
        "category": "plugin",
        "name": "protected_admin",
        "config": {"category": "ping", "path": "/p"},
    }),
    call_tool(rw_tok, "delete_config", {
        "category": "plugin",
        "name": "protected_admin",
    }),
]:
    assert res["error"]["code"] == -32003, res

# 7. restore_snapshot rolls back u_mcp while keeping protected_admin
snaps = json.loads(call_tool(rw_tok, "list_snapshots", {})["result"]["content"][0]["text"])["snapshots"]
assert snaps, snaps
snap_id = snaps[0]["id"]
restored = call_tool(rw_tok, "restore_snapshot", {"snapshot_id": snap_id})
assert json.loads(restored["result"]["content"][0]["text"])["restored"] is True, restored
final_up = json.loads(call_tool(rw_tok, "get_config", {"category": "upstream"})["result"]["content"][0]["text"])
assert "u_mcp" not in final_up, final_up
final_pl = json.loads(call_tool(rw_tok, "get_config", {"category": "plugin"})["result"]["content"][0]["text"])
assert "protected_admin" in final_pl, final_pl
print("ok")
PY
  )"
}

# ---------------------------------------------------------------------------
# compression: a `br` body is a whole brotli stream, which a strict decoder
# reads to its end (pingora 0.9.0 leaves the end out, pingap#256), coded by
# pingora's module for a response of a plugin and of an upstream, and by
# the plugin in upstream mode. An empty body is sent as it is.
case_compression() {
  local proxy=$((PORT_BASE + 110)) origin=$((PORT_BASE + 111))
  local decoder route
  if command -v node >/dev/null; then
    decoder=node
  elif command -v brotli >/dev/null; then
    decoder=brotli
  fi
  mkdir -p "$DIR/www"
  seq 1 20000 | sed 's|^|upstream location /api/|' >"$DIR/www/page.txt"
  : >"$DIR/www/empty.txt"
  basic_conf "$DIR/c"
  printf '[upstreams.origin]\naddrs = ["127.0.0.1:%s"]\n' $origin >"$DIR/c/upstreams.toml"
  cat >"$DIR/c/locations.toml" <<CONF
[locations.static]
path = "/"
plugins = ["files", "compress"]

[locations.up]
path = "/up/"
upstream = "origin"
rewrite = "^/up/(.*)$ /\$1"
plugins = ["compress"]

[locations.upmode]
path = "/upmode/"
upstream = "origin"
rewrite = "^/upmode/(.*)$ /\$1"
plugins = ["compressUp"]

[locations.origin]
plugins = ["files"]
CONF
  cat >"$DIR/c/servers.toml" <<CONF
[servers.web]
addr = "127.0.0.1:$proxy"
locations = ["static", "up", "upmode"]

[servers.origin]
addr = "127.0.0.1:$origin"
locations = ["origin"]
CONF
  cat >"$DIR/c/plugins.toml" <<CONF
[plugins.files]
category = "directory"
path = "$DIR/www"

[plugins.compress]
category = "compression"
br_level = 5

[plugins.compressUp]
category = "compression"
br_level = 5
mode = "upstream"
CONF
  pingap "$DIR/pingap.log" -c "$DIR/c"
  wait_port $proxy || fail "pingap listens on $proxy"
  wait_port $origin || fail "pingap listens on $origin"

  for route in / /up/ /upmode/; do
    curl -s -m 8 -H 'Accept-Encoding: br' -D "$DIR/h" -o "$DIR/br" \
      "http://127.0.0.1:$proxy${route}page.txt"
    expect "${route}page.txt is coded as br" br \
      "$(grep -i '^content-encoding:' "$DIR/h" | tr -d '\r' | awk '{print $2}')"
    case $decoder in
    node)
      node -e 'process.stdout.write(require("zlib").brotliDecompressSync(require("fs").readFileSync(0)))' \
        <"$DIR/br" >"$DIR/decoded" 2>"$DIR/decode.err" ;;
    brotli) brotli -dc "$DIR/br" >"$DIR/decoded" 2>"$DIR/decode.err" ;;
    *)
      skip "${route}page.txt read by a strict decoder: no node, no brotli"
      continue ;;
    esac
    expect "${route}page.txt is a whole stream of the file ($decoder)" same \
      "$(cmp -s "$DIR/decoded" "$DIR/www/page.txt" && echo same || head -c 200 "$DIR/decode.err")"
  done
  # Nothing passes the body filter of an empty body, so nothing would be
  # coded under the Content-Encoding.
  expect "/upmode/empty.txt is sent without a Content-Encoding" 0 \
    "$(curl -s -m 8 -H 'Accept-Encoding: br' -D - -o /dev/null \
      "http://127.0.0.1:$proxy/upmode/empty.txt" | grep -ci '^content-encoding:')"
}

# ---------------------------------------------------------------------------
# retry_cache: status-code retries without fallback spillover, use_stale on
# error/503/429 with stale_if_error, min_uses threshold, and prefix / tag PURGE.
case_retry_cache() {
  local proxy=$((PORT_BASE + 170)) up1=$((PORT_BASE + 171)) up2=$((PORT_BASE + 172))
  local fb=$((PORT_BASE + 173)) origin=$((PORT_BASE + 174)) err_origin=$((PORT_BASE + 175))
  local err_pid i status_code cache_status body_out purged_count total_post

  cat >"$DIR/rc_origin.py" <<'PY'
import sys
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

PORT = int(sys.argv[1])
LOG = sys.argv[2]
MODE = sys.argv[3]

LOCK = threading.Lock()
STATUS = 200
COUNTS = {}


def log_req(method, path, code):
    with LOCK:
        with open(LOG, "a") as f:
            f.write(f"{method} {path} {code}\n")


class Handler(BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"

    def log_message(self, format, *args):
        pass

    def _send(self, code, body, extra_headers=None):
        data = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", "text/plain")
        self.send_header("Content-Length", str(len(data)))
        if extra_headers:
            for k, v in extra_headers:
                self.send_header(k, v)
        self.end_headers()
        self.wfile.write(data)

    def _drain_body(self):
        length = int(self.headers.get("Content-Length", "0") or "0")
        if length > 0:
            self.rfile.read(length)

    def do_GET(self):
        self._handle("GET")

    def do_POST(self):
        global STATUS
        self._drain_body()
        if MODE == "cache" and self.path.startswith("/__mode/"):
            with LOCK:
                STATUS = int(self.path.split("/__mode/", 1)[1])
            self._send(200, f"mode={STATUS}\n")
            return
        self._handle("POST")

    def _handle(self, method):
        if MODE == "fail_503":
            log_req(method, self.path, 503)
            self._send(503, "fail-503\n")
            return
        if MODE == "retry_ok":
            if self.path.startswith("/retry/"):
                log_req(method, self.path, 200)
                self._send(200, "from-ok\n")
            else:
                log_req(method, self.path, 503)
                self._send(503, "up2-503\n")
            return
        if MODE == "fallback":
            log_req(method, self.path, 200)
            self._send(200, "from-fallback\n")
            return
        if MODE == "cache_err":
            log_req(method, self.path, 200)
            self._send(200, "err-cached\n")
            return

        with LOCK:
            code = STATUS
            n = COUNTS.get(self.path, 0) + 1
            COUNTS[self.path] = n
        log_req(method, self.path, code)
        if code == 200:
            headers = []
            if self.path in ("/items/1", "/other/1"):
                headers.append(("Cache-Tag", "group-a, all"))
            elif self.path == "/items/2":
                headers.append(("Cache-Tag", "group-b"))
            elif self.path == "/other/2":
                headers.append(("Cache-Tag", "group-c"))
            elif self.path == "/vary-star-raw":
                headers.append(("Vary", "*, \xff"))
            elif self.path == "/vary-field-raw":
                headers.append(("Vary", "X-Region, \xff"))
                region = self.headers.get("X-Region", "none")
                self._send(200, f"origin:{self.path}:{region}:n={n}\n", headers)
                return
            self._send(200, f"origin:{self.path}:n={n}\n", headers)
        else:
            self._send(code, f"err:{code}\n")


class ReuseServer(ThreadingHTTPServer):
    allow_reuse_address = True


ReuseServer(("127.0.0.1", PORT), Handler).serve_forever()
PY

  run_bg "$DIR/up1.out" python3 "$DIR/rc_origin.py" $up1 "$DIR/up1.log" fail_503
  run_bg "$DIR/up2.out" python3 "$DIR/rc_origin.py" $up2 "$DIR/up2.log" retry_ok
  run_bg "$DIR/fb.out" python3 "$DIR/rc_origin.py" $fb "$DIR/fb.log" fallback
  run_bg "$DIR/origin.out" python3 "$DIR/rc_origin.py" $origin "$DIR/origin.log" cache
  run_bg "$DIR/err_origin.out" python3 "$DIR/rc_origin.py" $err_origin "$DIR/err_origin.log" cache_err
  err_pid=$LAST_PID

  wait_port $up1 || fail "up1 listens on $up1"
  wait_port $up2 || fail "up2 listens on $up2"
  wait_port $fb || fail "fb listens on $fb"
  wait_port $origin || fail "origin listens on $origin"
  wait_port $err_origin || fail "err_origin listens on $err_origin"

  : >"$DIR/up1.log"
  : >"$DIR/up2.log"
  : >"$DIR/fb.log"
  : >"$DIR/origin.log"
  : >"$DIR/err_origin.log"

  basic_conf "$DIR/c"
  cat >"$DIR/c/upstreams.toml" <<CONF
[upstreams.retry_pair]
addrs = ["127.0.0.1:$up1", "127.0.0.1:$up2"]
algo = "round_robin"

[upstreams.fb_up]
addrs = ["127.0.0.1:$fb"]

[upstreams.origin_up]
addrs = ["127.0.0.1:$origin"]

[upstreams.err_up]
addrs = ["127.0.0.1:$err_origin"]
CONF
  cat >"$DIR/c/locations.toml" <<CONF
[locations.retry_loc]
path = "/retry"
upstream = "retry_pair"
fallback_upstream = "fb_up"
retry_status_codes = "502,503"
max_retries = 1

[locations.post_loc]
path = "/post-503"
upstream = "retry_pair"
fallback_upstream = "fb_up"
retry_status_codes = "502,503"
max_retries = 1

[locations.stale_loc]
path = "/stale/"
upstream = "origin_up"
rewrite = "^/stale/(.*)$ /\$1"
plugins = ["cache_stale"]

[locations.stale_err_loc]
path = "/stale-err/"
upstream = "err_up"
rewrite = "^/stale-err/(.*)$ /\$1"
plugins = ["cache_stale"]

[locations.min_loc]
path = "/min/"
upstream = "origin_up"
rewrite = "^/min/(.*)$ /\$1"
plugins = ["cache_min"]

[locations.purge_loc]
path = "/purge/"
upstream = "origin_up"
rewrite = "^/purge/(.*)$ /\$1"
plugins = ["cache_purge"]
CONF
  cat >"$DIR/c/servers.toml" <<CONF
[servers.main]
addr = "127.0.0.1:$proxy"
locations = ["retry_loc", "post_loc", "stale_loc", "stale_err_loc", "min_loc", "purge_loc"]
CONF
  cat >"$DIR/c/plugins.toml" <<CONF
[plugins.cache_stale]
category = "cache"
directory = "$DIR/cache-stale"
default_ttl = "1s"
stale_if_error = "60s"
use_stale = ["error", "http_503", "http_429"]

[plugins.cache_min]
category = "cache"
directory = "$DIR/cache-min"
default_ttl = "30s"
min_uses = 2
predictor = true

[plugins.cache_purge]
category = "cache"
directory = "$DIR/cache-purge"
default_ttl = "60s"
purge_ip_list = ["127.0.0.1"]
CONF

  pingap "$DIR/pingap.log" -c "$DIR/c"
  wait_port $proxy || fail "pingap listens on $proxy"

  rc_get() {
    local path=$1
    shift
    status_code=$(curl -s -m 8 "$@" -D "$DIR/rc.h" -o "$DIR/rc.b" -w '%{http_code}' "http://127.0.0.1:$proxy$path")
    cache_status=$(grep -i '^x-cache-status:' "$DIR/rc.h" | tr -d '\r' | awk '{print $2}')
    body_out=$(tr -d '\r\n' <"$DIR/rc.b")
  }

  # 1. Status-code retry: GET 503 -> 200 failover across backends; exhausted retry
  #    and POST stay 503; never spills over to fallback_upstream.
  for i in 1 2 3 4; do
    rc_get "/retry/ping"
    expect "GET /retry/ping #$i returns 200 from healthy backend" "200 from-ok" "$status_code $body_out"
  done
  expect_match "at least one GET /retry/ping hit up1 and retried from 503" '^[1-9]' \
    "$(grep -c 'GET /retry/ping 503' "$DIR/up1.log")"
  expect "GET /retry/ping never spilled over to fallback_upstream" 0 \
    "$(wc -l <"$DIR/fb.log" | tr -d ' ')"

  rc_get "/retry-exhausted"
  expect "exhausted status retry returns 503 instead of fallback" 503 "$status_code"
  expect "exhausted status retry still never uses fallback_upstream" 0 \
    "$(wc -l <"$DIR/fb.log" | tr -d ' ')"

  status_code=$(curl -s -m 8 -o /dev/null -w '%{http_code}' -X POST -d 'hello' "http://127.0.0.1:$proxy/post-503")
  expect "POST is non-idempotent and stays 503" 503 "$status_code"
  total_post=$(($(grep -c 'POST /post-503' "$DIR/up1.log") + $(grep -c 'POST /post-503' "$DIR/up2.log")))
  expect "POST /post-503 sent to upstream once (no retry)" 1 "$total_post"

  # 2. use_stale + stale_if_error + default_ttl: warm -> sleep past 1s TTL ->
  #    origin 503, 429, and connection error all serve stale 200; 404 does not.
  rc_get "/stale/a"
  expect "stale warmup returns 200 miss" "200 miss origin:/a:n=1" "$status_code $cache_status $body_out"
  rc_get "/stale/a"
  expect "warm entry returns 200 hit" "200 hit origin:/a:n=1" "$status_code $cache_status $body_out"
  rc_get "/stale-err/b"
  expect "stale-err warmup returns 200 miss" "200 miss err-cached" "$status_code $cache_status $body_out"

  sleep 2
  curl -s -m 5 -X POST "http://127.0.0.1:$origin/__mode/503" >/dev/null
  rc_get "/stale/a"
  expect "expired + origin 503 serves stale 200" "200 stale origin:/a:n=1" "$status_code $cache_status $body_out"

  curl -s -m 5 -X POST "http://127.0.0.1:$origin/__mode/429" >/dev/null
  rc_get "/stale/a"
  expect "expired + origin 429 serves stale 200" "200 stale origin:/a:n=1" "$status_code $cache_status $body_out"

  curl -s -m 5 -X POST "http://127.0.0.1:$origin/__mode/404" >/dev/null
  rc_get "/stale/a"
  expect "expired + unconfigured 404 is not served stale" 404 "$status_code"
  curl -s -m 5 -X POST "http://127.0.0.1:$origin/__mode/200" >/dev/null

  stop "$err_pid"
  rc_get "/stale-err/b"
  expect "expired + connection refused (error) serves stale 200" "200 stale err-cached" \
    "$status_code $cache_status $body_out"

  # 3. min_uses = 2: 1st GET does not store, 2nd GET stores, 3rd GET hits.
  rc_get "/min/hot"
  expect "min_uses #1 misses without storing" "200 origin:/hot:n=1" "$status_code $body_out"
  rc_get "/min/hot"
  expect "min_uses #2 misses and stores" "200 miss origin:/hot:n=2" "$status_code $cache_status $body_out"
  rc_get "/min/hot"
  expect "min_uses #3 serves from cache" "200 hit origin:/hot:n=2" "$status_code $cache_status $body_out"

  # 4. Prefix PURGE /items/* and Cache-Tag PURGE evict only matching entries.
  for p in /purge/items/1 /purge/items/2 /purge/other/1 /purge/other/2; do
    rc_get "$p"
    expect "warm $p miss" "200 miss" "$status_code $cache_status"
    rc_get "$p"
    expect "warm $p hit" "200 hit" "$status_code $cache_status"
  done

  status_code=$(curl -s -m 8 -X PURGE -D "$DIR/purge_prefix.h" -o /dev/null -w '%{http_code}' \
    "http://127.0.0.1:$proxy/purge/items/*")
  purged_count=$(grep -i '^x-purged-count:' "$DIR/purge_prefix.h" | tr -d '\r' | awk '{print $2}')
  expect "prefix PURGE /items/* returns 204 count=2" "204 2" "$status_code $purged_count"

  rc_get "/purge/items/1"
  expect "prefix PURGE evicted /items/1" "200 miss" "$status_code $cache_status"
  rc_get "/purge/items/2"
  expect "prefix PURGE evicted /items/2" "200 miss" "$status_code $cache_status"
  rc_get "/purge/other/1"
  expect "prefix PURGE spared /other/1" "200 hit" "$status_code $cache_status"
  rc_get "/purge/other/2"
  expect "prefix PURGE spared /other/2" "200 hit" "$status_code $cache_status"

  # Re-verify /items/1 and /items/2 are warm hits after re-fetching above, then purge by Cache-Tag.
  rc_get "/purge/items/1"
  expect "/items/1 re-cached before tag purge" "200 hit" "$status_code $cache_status"
  rc_get "/purge/items/2"
  expect "/items/2 re-cached before tag purge" "200 hit" "$status_code $cache_status"

  status_code=$(curl -s -m 8 -X PURGE -H "Cache-Tag: group-a" -D "$DIR/purge_tag.h" -o /dev/null -w '%{http_code}' \
    "http://127.0.0.1:$proxy/purge/")
  purged_count=$(grep -i '^x-purged-count:' "$DIR/purge_tag.h" | tr -d '\r' | awk '{print $2}')
  expect "Cache-Tag: group-a PURGE returns 204 count=2" "204 2" "$status_code $purged_count"

  rc_get "/purge/items/1"
  expect "tag PURGE evicted /items/1 (group-a)" "200 miss" "$status_code $cache_status"
  rc_get "/purge/other/1"
  expect "tag PURGE evicted /other/1 (group-a)" "200 miss" "$status_code $cache_status"
  rc_get "/purge/items/2"
  expect "tag PURGE spared /items/2 (group-b)" "200 hit" "$status_code $cache_status"
  rc_get "/purge/other/2"
  expect "tag PURGE spared /other/2 (group-c)" "200 hit" "$status_code $cache_status"

  # 5. Live H1 non-UTF-8 Vary bytes neither panic pingap nor bypass Vary matching.
  rc_get "/purge/vary-star-raw"
  expect "Vary: *, \\xff returns 200 without crash (1st)" "200 origin:/vary-star-raw:n=1" "$status_code $body_out"
  rc_get "/purge/vary-star-raw"
  expect "Vary: *, \\xff bypasses cache (2nd)" "200 origin:/vary-star-raw:n=2" "$status_code $body_out"

  rc_get "/purge/vary-field-raw" -H "X-Region: us"
  expect "Vary: X-Region, \\xff us miss" "200 miss origin:/vary-field-raw:us:n=1" "$status_code $cache_status $body_out"
  rc_get "/purge/vary-field-raw" -H "X-Region: eu"
  expect "Vary: X-Region, \\xff eu miss" "200 miss origin:/vary-field-raw:eu:n=2" "$status_code $cache_status $body_out"
  rc_get "/purge/vary-field-raw" -H "X-Region: us"
  expect "Vary: X-Region, \\xff us hit" "200 hit origin:/vary-field-raw:us:n=1" "$status_code $cache_status $body_out"
  rc_get "/purge/vary-field-raw" -H "X-Region: eu"
  expect "Vary: X-Region, \\xff eu hit" "200 hit origin:/vary-field-raw:eu:n=2" "$status_code $cache_status $body_out"
}

# ---------------------------------------------------------------------------
# reload: with --autoreload a change of the configuration is applied by
# the process that runs, and one that is no configuration is left out.
case_reload() {
  local proxy=$((PORT_BASE + 20)) up1=$((PORT_BASE + 21)) up2=$((PORT_BASE + 22))
  local moved=$((PORT_BASE + 23))
  backend $up1 b1
  backend $up2 b2
  basic_conf "$DIR/c"
  printf '[upstreams.b1]\naddrs = ["127.0.0.1:%s"]\n\n[upstreams.b2]\naddrs = ["127.0.0.1:%s"]\n' \
    $up1 $up2 >"$DIR/c/upstreams.toml"
  printf '[locations.one]\nupstream = "b1"\nhost = "one.test"\npath = "/"\n' >"$DIR/c/locations.toml"
  printf '[servers.main]\naddr = "127.0.0.1:%s"\nlocations = ["one"]\n' $proxy >"$DIR/c/servers.toml"
  pingap "$DIR/pingap.log" -c "$DIR/c" --autoreload
  local pid=$LAST_PID
  wait_port $proxy || fail "pingap listens on $proxy"
  expect "before: one.test is served" 200 "$(status -H 'Host: one.test' "http://127.0.0.1:$proxy/")"
  expect "before: two.test is not" 404 "$(status -H 'Host: two.test' "http://127.0.0.1:$proxy/")"

  # The level of the log is taken out of the configuration: the log goes
  # on at the level it has without one, and does not fall silent.
  LOG_LEVEL='' basic_conf "$DIR/c"
  wait_for 10 grep -q 'reload log level' "$DIR/pingap.log"

  # a location more, and the server that has it
  printf '\n[locations.two]\nupstream = "b2"\nhost = "two.test"\npath = "/"\n' >>"$DIR/c/locations.toml"
  printf '[servers.main]\naddr = "127.0.0.1:%s"\nlocations = ["one", "two"]\n' $proxy >"$DIR/c/servers.toml"
  wait_for 15 status_is 200 -H 'Host: two.test' "http://127.0.0.1:$proxy/"
  expect "after the change: two.test is served" 200 \
    "$(status -H 'Host: two.test' "http://127.0.0.1:$proxy/")"
  expect "by the same process" yes "$(alive "$pid" && echo yes || echo no)"
  expect_match "and said in the log, which has no level of its own any more" '^[1-9]' \
    "$(plain <"$DIR/pingap.log" | sed -n '/reload log level/,$p' | grep -c 'reload location success')"

  put() { # <file of the configuration> <printf arguments>...
    local file=$1
    shift
    # shellcheck disable=SC2059
    printf "$@" >"$DIR/put.next" && mv -f "$DIR/put.next" "$DIR/c/$file"
  }

  # Adding remark to [servers.main] hot-reloads in place without a restart warning.
  put servers.toml '[servers.main]\naddr = "127.0.0.1:%s"\nlocations = ["one", "two"]\nremark = "xxxx"\n' "$proxy"
  wait_for 10 grep -q 'reload server runtime success' "$DIR/pingap.log"
  expect "adding server remark triggers no restart warning" 0 \
    "$(plain <"$DIR/pingap.log" | grep -c 'takes a restart to apply')"
  expect "server keeps serving after remark hot-reload" 200 \
    "$(status -H 'Host: one.test' "http://127.0.0.1:$proxy/")"

  # -t rejects tls_min_version on a plain HTTP server (requires global_certificates = true).
  mkdir -p "$DIR/bad_tls_opts"
  basic_conf "$DIR/bad_tls_opts"
  printf '[servers.plain]\naddr = "127.0.0.1:%s"\ntls_min_version = "tlsv1.2"\n' "$proxy" >"$DIR/bad_tls_opts/servers.toml"
  expect_match "plain HTTP server rejects tls_min_version on -t" \
    'needs a TLS listener \(global_certificates = true\)' \
    "$("$BIN" -t -c "$DIR/bad_tls_opts" 2>&1 | plain)"

  runtime_reloads() {
    plain <"$DIR/pingap.log" | grep -c 'reload server runtime success'
  }
  reloads_exceeded() {
    [ "$(runtime_reloads)" -gt "$1" ]
  }
  has_access_log() {
    grep -qs -- "$2" "$DIR/$1".log* 2>/dev/null
  }

  # Live HTTP server.access_log file sink switch (access_a -> access_b) under --autoreload.
  local prev_reloads
  prev_reloads=$(runtime_reloads)
  put servers.toml '[servers.main]\naddr = "127.0.0.1:%s"\nlocations = ["one", "two"]\naccess_log = "%s/access_a.log?flush_timeout=100ms {path}"\n' "$proxy" "$DIR"
  wait_for 10 reloads_exceeded "$prev_reloads"
  status -H 'Host: one.test' "http://127.0.0.1:$proxy/sink-before" >/dev/null
  wait_for 10 has_access_log access_a /sink-before
  expect_match "pre-reload request flushed to access_a.log" '/sink-before' \
    "$(cat "$DIR"/access_a.log* 2>/dev/null)"

  prev_reloads=$(runtime_reloads)
  put servers.toml '[servers.main]\naddr = "127.0.0.1:%s"\nlocations = ["one", "two"]\naccess_log = "%s/access_b.log?flush_timeout=100ms {path}"\n' "$proxy" "$DIR"
  wait_for 10 reloads_exceeded "$prev_reloads"
  status -H 'Host: one.test' "http://127.0.0.1:$proxy/sink-after" >/dev/null
  wait_for 10 has_access_log access_b /sink-after
  expect_match "post-reload request written to access_b.log" '/sink-after' \
    "$(cat "$DIR"/access_b.log* 2>/dev/null)"
  expect "post-reload request did not go to access_a.log" 0 \
    "$(grep -hc '/sink-after' "$DIR"/access_a.log* 2>/dev/null | awk '{s+=$1} END{print s+0}')"
  expect "access_log file sink switch emits zero restart warnings" 0 \
    "$(plain <"$DIR/pingap.log" | grep -c 'takes a restart to apply')"

  # Live server.keepalive_request_limit = 2 hot reload: 2nd HTTP/1.1 response closes connection.
  prev_reloads=$(runtime_reloads)
  put servers.toml '[servers.main]\naddr = "127.0.0.1:%s"\nlocations = ["one", "two"]\nkeepalive_request_limit = 2\n' "$proxy"
  wait_for 10 reloads_exceeded "$prev_reloads"
  expect "keepalive_request_limit = 2 hot-reloads and closes after 2nd request" ok "$(
    python3 - "$proxy" <<'PY'
import socket, sys

port = int(sys.argv[1])

def read_http_response(sock, buf):
    while b"\r\n\r\n" not in buf:
        chunk = sock.recv(4096)
        assert chunk, "unexpected EOF reading headers"
        buf += chunk
    head, rest = buf.split(b"\r\n\r\n", 1)
    lines = head.decode("latin1").split("\r\n")
    status_line = lines[0]
    headers = {}
    for line in lines[1:]:
        if ":" in line:
            k, v = line.split(":", 1)
            headers[k.strip().lower()] = v.strip().lower()
    body_len = int(headers.get("content-length", "0"))
    while len(rest) < body_len:
        chunk = sock.recv(4096)
        assert chunk, "unexpected EOF reading body"
        rest += chunk
    return status_line, headers, rest[:body_len], rest[body_len:]

with socket.create_connection(("127.0.0.1", port), timeout=5) as s:
    buf = b""
    s.sendall(b"GET /ka-1 HTTP/1.1\r\nHost: one.test\r\n\r\n")
    st1, hdr1, _, buf = read_http_response(s, buf)
    assert st1.startswith("HTTP/1.1 200"), st1
    assert hdr1.get("connection") != "close", hdr1

    s.sendall(b"GET /ka-2 HTTP/1.1\r\nHost: one.test\r\n\r\n")
    st2, hdr2, _, buf = read_http_response(s, buf)
    assert st2.startswith("HTTP/1.1 200"), st2
    assert hdr2.get("connection") == "close", hdr2
    assert buf == b"", f"trailing bytes: {buf!r}"
    assert s.recv(1024) == b"", "expected EOF after 2nd response"
print("ok", end="")
PY
  )"
  expect "keepalive_request_limit hot-reload emits zero restart warnings" 0 \
    "$(plain <"$DIR/pingap.log" | grep -c 'takes a restart to apply')"

  # basic.upgrade_sock change emits cold-start warning without 'takes a restart to apply'.
  sed "s#^upgrade_sock = .*#upgrade_sock = \"$DIR/pingap_upgrade_next.sock\"#" "$DIR/c/basic.toml" >"$DIR/basic.next"
  mv -f "$DIR/basic.next" "$DIR/c/basic.toml"
  wait_for 10 grep -q 'basic.upgrade_sock only takes effect on a cold start' "$DIR/pingap.log"
  expect_match "basic.upgrade_sock change emits cold-start warning" \
    'basic\.upgrade_sock only takes effect on a cold start' \
    "$(plain <"$DIR/pingap.log" | grep 'basic\.upgrade_sock')"
  expect "basic.upgrade_sock change emits zero restart warnings" 0 \
    "$(plain <"$DIR/pingap.log" | grep -c 'takes a restart to apply')"

  # Restore clean servers.toml before testing listener address change.
  prev_reloads=$(runtime_reloads)
  put servers.toml '[servers.main]\naddr = "127.0.0.1:%s"\nlocations = ["one", "two"]\n' "$proxy"
  wait_for 10 reloads_exceeded "$prev_reloads"

  # A change only a restart applies, in a process that never restarts by
  # itself: it says so, and goes on as it was started. The files are put
  # in place whole: a file read while it is written is another change.
  put servers.toml '[servers.main]\naddr = "127.0.0.1:%s"\nlocations = ["one", "two"]\n' $moved
  wait_for 10 grep -q 'takes a restart to apply' "$DIR/pingap.log"
  expect_match "a new addr of a server: the log says it takes a restart, and what" \
    "takes a restart to apply.*127.0.0.1:$moved" "$(plain <"$DIR/pingap.log" | grep 'takes a restart to apply')"
  expect "the address it was started with is still served" 200 \
    "$(status -H 'Host: one.test' "http://127.0.0.1:$proxy/")"
  expect "and the new one is not listened on" 000 "$(status "http://127.0.0.1:$moved/")"
  # Another change that leaves the same waiting: not said a second time.
  put locations.toml '%s\n[locations.four]\nupstream = "b1"\nhost = "four.test"\npath = "/"\n' \
    "$(cat "$DIR/c/locations.toml")"
  put servers.toml '[servers.main]\naddr = "127.0.0.1:%s"\nlocations = ["one", "two", "four"]\n' $moved
  wait_for 15 status_is 200 -H 'Host: four.test' "http://127.0.0.1:$proxy/"
  expect "what a reload does apply is applied all the same" 200 \
    "$(status -H 'Host: four.test' "http://127.0.0.1:$proxy/")"
  expect "and the wait for a restart is said once" 1 \
    "$(plain <"$DIR/pingap.log" | grep -c 'takes a restart to apply')"
  put servers.toml '[servers.main]\naddr = "127.0.0.1:%s"\nlocations = ["one", "two", "four"]\n' $proxy

  # A change that is no configuration: what runs stays as it is.
  printf '\n[locations.three]\nupstream = "nowhere"\nhost = "three.test"\npath = "/"\n' >>"$DIR/c/locations.toml"
  wait_for 15 grep -q 'nowhere' "$DIR/pingap.log"
  expect "a location of an upstream there is none of: one.test is still served" 200 \
    "$(status -H 'Host: one.test' "http://127.0.0.1:$proxy/")"
  expect "and the process is still there" yes "$(alive "$pid" && echo yes || echo no)"
  expect_match "and the log says why" 'nowhere' "$(plain <"$DIR/pingap.log" | grep -i 'error\|invalid\|fail' | tail -5)"
}

# ---------------------------------------------------------------------------
# webhook: a notification for ntfy is posted the way ntfy takes it, to a
# receiver that writes down what it was sent.
case_webhook() {
  local proxy=$((PORT_BASE + 90)) hook=$((PORT_BASE + 91)) out
  run_bg "$DIR/hook.out" python3 "$HERE/hook.py" $hook "$DIR/hook.log"
  wait_port $hook || fail "the receiver listens on $hook"
  # The deployment has a name and labels, one of them from its
  # environment: what tells it from another that runs the same
  # configuration.
  export E2E_CLUSTER=sh-e2e
  basic_conf "$DIR/c" "webhook = \"http://127.0.0.1:$hook/alerts?from=e2e\"" \
    'webhook_type = "ntfy"' 'webhook_notifications = ["*"]' \
    'webhook_batch_window = "0s"' 'webhook_headers = ["Authorization: Bearer tk_e2e"]' \
    'name = "edge-e2e"' 'labels = ["cluster:$ENV:E2E_CLUSTER", "env:test"]'
  printf '[upstreams.b1]\naddrs = ["127.0.0.1:9"]\n' >"$DIR/c/upstreams.toml"
  printf '[locations.b1]\nupstream = "b1"\npath = "/"\n' >"$DIR/c/locations.toml"
  printf '[servers.main]\naddr = "127.0.0.1:%s"\nlocations = ["b1"]\naccess_log = "{$name} {$label:cluster} {$label:none}- {path}"\n' \
    $proxy >"$DIR/c/servers.toml"
  pingap "$DIR/pingap.log" -c "$DIR/c" --autoreload
  wait_port $proxy || fail "pingap listens on $proxy"

  # A line of the access log says which deployment it is from.
  status "http://127.0.0.1:$proxy/who" >/dev/null
  wait_for 10 grep -q 'edge-e2e sh-e2e - /who' "$DIR/pingap.log"
  expect_match "the access log has the name and a label of the deployment" \
    'edge-e2e sh-e2e - /who' "$(plain <"$DIR/pingap.log" | grep '/who')"

  # A change that is reloaded is one of the things that are told.
  printf '[locations.b1]\nupstream = "b1"\npath = "/api"\n' >"$DIR/locations.next"
  mv -f "$DIR/locations.next" "$DIR/c/locations.toml"
  wait_for 15 grep -q reload_config "$DIR/hook.log"
  out=$(grep reload_config "$DIR/hook.log" 2>/dev/null | head -1)
  expect_match "ntfy: posted to the server, not to the topic, with what follows the ?" \
    '^POST /\?from=e2e ' "$out"
  expect_match "with the header it was given" ' auth=Bearer tk_e2e ' "$out"
  expect_match "the topic is named in the body" '"topic":"alerts"' "$out"
  expect_match "the title is the category, after the name of the deployment" \
    '"title":"edge-e2e: reload_config"' "$out"
  expect_match "the level is the priority" '"priority":3[,}]' "$out"
  expect_match "and the first of the tags, ahead of the category and the labels" \
    '"tags":\["information_source","reload_config","cluster=sh-e2e","env=test"\]' "$out"
  wait_for 5 grep -q 'send webhook success' "$DIR/pingap.log"
  expect_match "and pingap takes it for sent" 'send webhook success' "$(plain <"$DIR/pingap.log")"
  # `*` is every category: the difference of the reload came as well.
  wait_for 5 grep -q '"title":"edge-e2e: diff_config"' "$DIR/hook.log"
  expect_match "webhook_notifications = [\"*\"] sends the other categories too" '^[1-9]' \
    "$(grep -c '"title":"edge-e2e: diff_config"' "$DIR/hook.log")"

  # a label without a value, and one whose variable is not there
  mkdir -p "$DIR/label" && cp "$DIR"/c/*.toml "$DIR/label/"
  sed -i.orig 's#"env:test"#"env"#' "$DIR/label/basic.toml" && rm -f "$DIR/label/basic.toml.orig"
  expect_match "a label that is no key:value is a configuration error" \
    'labels: "env" should be `key:value`' "$("$BIN" -t -c "$DIR/label" 2>&1 | plain)"
  expect_match "and so is one whose variable is not set" \
    'basic: labels\[0\]: environment variable E2E_CLUSTER is not set' \
    "$(env -u E2E_CLUSTER "$BIN" -t -c "$DIR/c" 2>&1 | plain)"

  # the url of a server is no url of a topic
  mkdir -p "$DIR/bad" && cp "$DIR"/c/*.toml "$DIR/bad/"
  sed -i.orig 's#/alerts?from=e2e##' "$DIR/bad/basic.toml" && rm -f "$DIR/bad/basic.toml.orig"
  expect_match "a url that names no topic is a configuration error" \
    'the url of ntfy names no topic' "$("$BIN" -t -c "$DIR/bad" 2>&1 | plain)"

  # basic.name and basic.labels hot-reload in place: subsequent webhooks and
  # access log lines reflect the new identity without a restart warning.
  sed -e 's#"edge-e2e"#"edge-live"#' -e 's#"env:test"#"env:prod"#' "$DIR/c/basic.toml" >"$DIR/basic.next"
  mv -f "$DIR/basic.next" "$DIR/c/basic.toml"
  wait_for 15 grep -q '"title":"edge-live: diff_config"' "$DIR/hook.log"
  out=$(grep '"title":"edge-live: diff_config"' "$DIR/hook.log" 2>/dev/null | head -1)
  expect_match "hot-reloaded identity updates webhook title" '"title":"edge-live: diff_config"' "$out"
  expect_match "hot-reloaded identity updates webhook env=prod tag" '"tags":\[[^]]*"env=prod"' "$out"
  status "http://127.0.0.1:$proxy/who-after" >/dev/null
  wait_for 10 grep -q 'edge-live sh-e2e - /who-after' "$DIR/pingap.log"
  expect_match "access log reflects hot-reloaded basic.name and labels" \
    'edge-live sh-e2e - /who-after' "$(plain <"$DIR/pingap.log" | grep '/who-after')"
  expect "basic.name and basic.labels hot-reload without restart warning" 0 \
    "$(plain <"$DIR/pingap.log" | grep -c 'takes a restart to apply')"
  unset E2E_CLUSTER
}

# ---------------------------------------------------------------------------
# abnormal_exit: a process that was killed is told of by the next start, in
# the log and to the webhook; one that was stopped is not, and two
# instances of one machine have marks of their own.
case_abnormal_exit() {
  local proxy=$((PORT_BASE + 100)) hook=$((PORT_BASE + 101)) other=$((PORT_BASE + 102))
  local pid mark third
  run_bg "$DIR/hook.out" python3 "$HERE/hook.py" $hook "$DIR/hook.log"
  wait_port $hook || fail "the receiver listens on $hook"
  basic_conf "$DIR/c" "webhook = \"http://127.0.0.1:$hook/alerts\"" 'webhook_type = "ntfy"' \
    'webhook_notifications = ["abnormal_exit"]' 'webhook_batch_window = "0s"' \
    'grace_period = "1s"' 'graceful_shutdown_timeout = "1s"'
  printf '[upstreams.b1]\naddrs = ["127.0.0.1:9"]\n' >"$DIR/c/upstreams.toml"
  printf '[locations.b1]\nupstream = "b1"\npath = "/"\n' >"$DIR/c/locations.toml"
  printf '[servers.main]\naddr = "127.0.0.1:%s"\nlocations = ["b1"]\n' $proxy >"$DIR/c/servers.toml"

  pingap "$DIR/first.log" -c "$DIR/c"
  pid=$LAST_PID
  wait_port $proxy || fail "pingap listens on $proxy"
  wait_for 10 sh -c "ls '$DIR'/pingap-*.state"
  mark=$(ls "$DIR"/pingap-*.state 2>/dev/null | head -1)
  expect_match "the process leaves a mark beside its pid file" "\"pid\":$pid[,}]" \
    "$(cat "$mark" 2>/dev/null)"

  # Stopped: the mark is taken away, and the next start tells nothing.
  kill -TERM "$pid"
  wait_for 20 gone "$pid"
  expect "a stop takes the mark away" no "$([ -e "$mark" ] && echo yes || echo no)"
  pingap "$DIR/second.log" -c "$DIR/c"
  pid=$LAST_PID
  wait_port $proxy || fail "pingap listens on $proxy again"
  wait_for 10 test -e "$mark"
  expect "a start after a stop tells nothing" 0 \
    "$(plain <"$DIR/second.log" | grep -c 'did not end cleanly')"

  # Killed, as by the kernel out of memory: the next start tells it.
  kill -9 "$pid"
  wait "$pid" 2>/dev/null
  expect "a kill leaves the mark" yes "$([ -e "$mark" ] && echo yes || echo no)"
  pingap "$DIR/third.log" -c "$DIR/c"
  third=$LAST_PID
  wait_port $proxy || fail "pingap listens on $proxy after the kill"
  wait_for 10 grep -q 'did not end cleanly' "$DIR/third.log"
  expect_match "the start after a kill tells it, with the pid of the run" \
    "the last run of pingap \(pid $pid, started [^)]+\) did not end cleanly" \
    "$(plain <"$DIR/third.log")"
  wait_for 10 grep -q abnormal_exit "$DIR/hook.log"
  expect_match "and posts an abnormal_exit notification, as an error" \
    '"priority":5,"tags":\["rotating_light","abnormal_exit"\],"title":"abnormal_exit"' \
    "$(cat "$DIR/hook.log" 2>/dev/null)"

  # A stop that takes longer than the supervisor waits, which ends it with
  # a SIGKILL during the grace period (pingora waits the whole of it): a
  # stop all the same, since the mark goes as it begins.
  kill -TERM "$third"
  wait_for 20 gone "$third"
  sed 's/^grace_period = .*/grace_period = "30s"/' "$DIR/c/basic.toml" >"$DIR/basic.next"
  mv -f "$DIR/basic.next" "$DIR/c/basic.toml"
  pingap "$DIR/fourth.log" -c "$DIR/c"
  pid=$LAST_PID
  wait_port $proxy || fail "pingap listens on $proxy with a grace period of 30s"
  wait_for 10 test -e "$mark"
  kill -TERM "$pid"
  wait_for 5 sh -c "! test -e '$mark'"
  expect "a stop that has begun has taken the mark away" "no yes" \
    "$([ -e "$mark" ] && echo yes || echo no) $(alive "$pid" && echo yes || echo no)"
  kill -9 "$pid"
  wait "$pid" 2>/dev/null
  pingap "$DIR/fifth.log" -c "$DIR/c"
  wait_port $proxy || fail "pingap listens on $proxy after the stop that was cut short"
  wait_for 10 test -e "$mark"
  expect "a start after a stop that was cut short tells nothing" 0 \
    "$(plain <"$DIR/fifth.log" | grep -c 'did not end cleanly')"

  # Another instance of the machine, on a configuration of its own.
  mkdir -p "$DIR/d" && cp "$DIR"/c/*.toml "$DIR/d/"
  sed "s/$proxy/$other/" "$DIR/c/servers.toml" >"$DIR/d/servers.toml"
  pingap "$DIR/other.log" -c "$DIR/d"
  wait_port $other || fail "the second instance listens on $other"
  wait_for 10 sh -c "[ \$(ls '$DIR'/pingap-*.state | wc -l) -eq 2 ]"
  expect "two instances, a mark each" 2 "$(ls "$DIR"/pingap-*.state 2>/dev/null | wc -l | tr -d ' ')"
  expect "and the second tells nothing" 0 \
    "$(plain <"$DIR/other.log" | grep -c 'did not end cleanly')"
}

# ---------------------------------------------------------------------------
# foreground: a restart hands the sockets to a daemon and lets the process
# that was started exit, which is the end of the service to whatever
# started it - of the container, where it is the first process of one.
# A process that is no daemon makes no such restart: it says why, and
# with --autorestart it reloads and reports what waits.
case_foreground() {
  local proxy=$((PORT_BASE + 100)) admin=$((PORT_BASE + 101)) moved=$((PORT_BASE + 102))
  local proxy1=$((PORT_BASE + 103)) admin1=$((PORT_BASE + 104)) pid out want
  basic_info() { # <admin port> <field>
    body "http://127.0.0.1:$1/api/basic" |
      python3 -c 'import json,sys; print(json.load(sys.stdin)[sys.argv[1]])' "$2" 2>/dev/null
  }
  restart_asked() { # <admin port>: the answer and its status
    curl -s -m 20 -X POST -w ' %{http_code}' "http://127.0.0.1:$1/api/restart"
  }
  basic_conf "$DIR/c"
  printf '[upstreams.b1]\naddrs = ["127.0.0.1:9"]\n' >"$DIR/c/upstreams.toml"
  printf '[locations.b1]\nupstream = "b1"\npath = "/"\n' >"$DIR/c/locations.toml"
  printf '[servers.main]\naddr = "127.0.0.1:%s"\nlocations = ["b1"]\n' $proxy >"$DIR/c/servers.toml"
  pingap "$DIR/pingap.log" -c "$DIR/c" --admin "127.0.0.1:$admin" --autorestart
  pid=$LAST_PID
  wait_port $proxy || fail "pingap listens on $proxy"
  wait_port $admin || fail "the admin listens on $admin"

  want=platform
  [ "$LINUX" = 1 ] && want=foreground
  expect "the admin is told why no restart is made from it" "$want" \
    "$(basic_info $admin restart_unsupported)"
  out=$(restart_asked $admin)
  expect_match "a restart that is asked for is refused, with the reason" \
    '(runs in the foreground|on Linux only).* 400$' "$out"
  expect "and nothing is started for it" 0 \
    "$(plain <"$DIR/pingap.log" | grep -c 'new pingap process spawned')"
  expect_match "--autorestart says that it only reloads here" \
    'autorestart only reloads here' "$(plain <"$DIR/pingap.log")"

  # What only a restart applies is said, and waits for one.
  printf '[servers.main]\naddr = "127.0.0.1:%s"\nlocations = ["b1"]\n' $moved >"$DIR/servers.next"
  mv -f "$DIR/servers.next" "$DIR/c/servers.toml"
  wait_for 10 grep -q 'takes a restart to apply' "$DIR/pingap.log"
  expect_match "a new addr of a server is reported as waiting for a restart" \
    "takes a restart to apply.*127.0.0.1:$moved" \
    "$(plain <"$DIR/pingap.log" | grep 'takes a restart to apply')"
  expect "by the process that was started, which goes on" "yes $proxy" \
    "$(alive "$pid" && echo yes || echo no) $(wait_port $proxy 10 && echo $proxy)"

  # The first process of a container: of a pid namespace of its own here,
  # which is what a container makes of it.
  if [ "$LINUX" != 1 ] || ! command -v unshare >/dev/null || ! sudo -n true 2>/dev/null ||
    ! sudo unshare --pid --fork --kill-child --mount-proc true 2>/dev/null; then
    skip "as the first process of a container: takes Linux, a sudo that asks nothing and an unshare that is allowed"
    return
  fi
  cp -R "$DIR/c" "$DIR/c1"
  printf '[servers.main]\naddr = "127.0.0.1:%s"\nlocations = ["b1"]\n' $proxy1 >"$DIR/c1/servers.toml"
  # --kill-child: the process ends with the unshare that started it
  run_bg "$DIR/pid1.log" sudo unshare --pid --fork --kill-child --mount-proc \
    "$BIN" -c "$DIR/c1" --admin "127.0.0.1:$admin1" --autorestart
  wait_port $admin1 || fail "the first process of the namespace listens on $admin1"
  expect "as the first process of a container: its pid is 1" 1 "$(basic_info $admin1 pid)"
  expect "the admin is told that it is one" container "$(basic_info $admin1 restart_unsupported)"
  out=$(restart_asked $admin1)
  expect_match "a restart is refused, with the container as the thing to restart" \
    'first process of a container.*restart the container.* 400$' "$out"
  sleep 1
  expect "and the process goes on serving" 200 "$(status "http://127.0.0.1:$admin1/api/basic")"
  # root's, like what it wrote; see cleanup for the pattern
  sudo pkill -9 -f "[/]${DIR#/}/c1" 2>/dev/null
  sudo chown -R "$(id -u)" "$DIR" 2>/dev/null
  return 0
}

# ---------------------------------------------------------------------------
# proxy_protocol: `send_proxy_protocol` of an upstream tells the backend
# which client a connection is for, a connection is kept for that client,
# the health check says it is nobody's, and a listener that reads the
# header itself passes the address on.
case_proxy_protocol() {
  local proxy=$((PORT_BASE + 30)) behind=$((PORT_BASE + 31)) py=$((PORT_BASE + 32))
  local other=$((PORT_BASE + 33)) ng=$((PORT_BASE + 34)) ngtls=$((PORT_BASE + 35))
  local names='"v1", "v2", "plain"' nginx=0 fastopen=0 out port

  backend $py py proxy
  backend $other other

  # nginx as a backend that reads the header, where there is one
  if command -v nginx >/dev/null && command -v openssl >/dev/null; then
    mkdir -p "$DIR/ng/tmp"
    openssl req -x509 -newkey rsa:2048 -nodes -keyout "$DIR/ng/key.pem" \
      -out "$DIR/ng/cert.pem" -days 2 -subj /CN=nginx.test \
      -addext "subjectAltName=DNS:nginx.test" 2>/dev/null
    cat >"$DIR/ng/nginx.conf" <<EOT
daemon off;
master_process off;
error_log $DIR/ng/error.log info;
pid $DIR/ng/nginx.pid;
events { worker_connections 128; }
http {
  access_log off;
  client_body_temp_path $DIR/ng/tmp/a;
  proxy_temp_path $DIR/ng/tmp/b;
  fastcgi_temp_path $DIR/ng/tmp/c;
  uwsgi_temp_path $DIR/ng/tmp/d;
  scgi_temp_path $DIR/ng/tmp/e;
  server {
    listen 127.0.0.1:$ng proxy_protocol;
    listen 127.0.0.1:$ngtls ssl proxy_protocol;
    ssl_certificate $DIR/ng/cert.pem;
    ssl_certificate_key $DIR/ng/key.pem;
    location / {
      default_type text/plain;
      return 200 "nginx \$scheme client=\$proxy_protocol_addr:\$proxy_protocol_port to=\$proxy_protocol_server_port\n";
    }
  }
}
EOT
    run_bg "$DIR/ng/stderr.log" nginx -c "$DIR/ng/nginx.conf" -p "$DIR/ng"
    if wait_port $ng 50; then
      nginx=1
      names="$names, \"ng\", \"ngtls\""
    else
      skip "nginx did not start: $(tail -2 "$DIR/ng/stderr.log" | tr '\n' ' ')"
    fi
  else
    skip "no nginx on this machine: the backend of the checks stands in for it"
  fi
  # TCP fast open towards the backend, where the kernel does it for clients
  if [ "$LINUX" = 1 ] && [ $(($(cat /proc/sys/net/ipv4/tcp_fastopen 2>/dev/null || echo 0) & 1)) = 1 ]; then
    fastopen=1
    names="$names, \"fastopen\""
  fi

  basic_conf "$DIR/c" 'trusted_proxies = ["127.0.0.1"]'
  cat >"$DIR/c/upstreams.toml" <<EOT
[upstreams.v1]
addrs = ["127.0.0.1:$py"]
send_proxy_protocol = "v1"

[upstreams.v2]
addrs = ["127.0.0.1:$py"]
send_proxy_protocol = "v2"
health_check = "http://v2.test/ping"

[upstreams.plain]
addrs = ["127.0.0.1:$other"]

[upstreams.ng]
addrs = ["127.0.0.1:$ng"]
send_proxy_protocol = "v2"

[upstreams.ngtls]
addrs = ["127.0.0.1:$ngtls"]
sni = "nginx.test"
verify_cert = false
send_proxy_protocol = "v1"

[upstreams.fastopen]
addrs = ["127.0.0.1:$py"]
send_proxy_protocol = "v2"
tcp_fast_open = true
EOT
  : >"$DIR/c/locations.toml"
  for name in v1 v2 plain ng ngtls fastopen; do
    printf '[locations.%s]\nupstream = "%s"\nhost = "%s.test"\npath = "/"\n\n' \
      $name $name $name >>"$DIR/c/locations.toml"
  done
  cat >"$DIR/c/servers.toml" <<EOT
[servers.main]
addr = "127.0.0.1:$proxy"
locations = [$names]

[servers.behind]
addr = "127.0.0.1:$behind"
proxy_protocol = true
locations = [$names]
EOT
  pingap "$DIR/pingap.log" -c "$DIR/c"
  wait_port $proxy || fail "pingap listens on $proxy"
  wait_port $behind || fail "pingap listens on $behind"

  # What the backend was told, with the port curl really came from put
  # in the place of PORT.
  told() { # <host>
    out=$(curl -s -m 8 -H "Host: $1.test" -w '\n%{local_port}' "http://127.0.0.1:$proxy/")
    port=$(printf '%s' "$out" | tail -1)
    printf '%s' "$out" | head -1 | sed "s/:$port /:PORT /; s/ conn=.*//"
  }
  expect "v1 names the client and where it came to" \
    "v1 TCP4 127.0.0.1:PORT 127.0.0.1:$proxy" "$(told v1)"
  expect "v2 names the client and where it came to" \
    "v2 TCP4 127.0.0.1:PORT 127.0.0.1:$proxy" "$(told v2)"
  if [ $nginx = 1 ]; then
    expect "nginx reads version 2" "nginx http client=127.0.0.1:PORT to=$proxy" "$(told ng)"
    expect "nginx reads version 1 ahead of TLS" \
      "nginx https client=127.0.0.1:PORT to=$proxy" "$(told ngtls)"
  fi
  if [ $fastopen = 1 ]; then
    expect "with tcp_fast_open" "v2 TCP4 127.0.0.1:PORT 127.0.0.1:$proxy" "$(told fastopen)"
  fi

  # Three requests of one client connection, then one of another client:
  # which connections of the backend they came on.
  conns() { # <host>
    {
      curl -s -m 8 -H "Host: $1.test" "http://127.0.0.1:$proxy/a" \
        "http://127.0.0.1:$proxy/b" "http://127.0.0.1:$proxy/c"
      curl -s -m 8 -H "Host: $1.test" "http://127.0.0.1:$proxy/d"
    } | sed -n 's/.* conn=\([0-9]*\) req=\([0-9]*\) .*/\1/p' | uniq -c | awk '{printf "%s ", $1}'
  }
  expect "a kept connection is for the client connection it was opened for" "3 1 " "$(conns v2)"
  expect "and is shared without the option" "4 " "$(conns plain)"

  # A listener that reads the header: the client it names is passed on.
  out=$(python3 - "$behind" <<'EOT'
import socket, sys
s = socket.create_connection(("127.0.0.1", int(sys.argv[1])), timeout=8)
s.sendall(b"PROXY TCP4 203.0.113.9 198.51.100.7 4444 443\r\n"
          b"GET / HTTP/1.1\r\nHost: v2.test\r\nConnection: close\r\n\r\n")
data = b""
while True:
    chunk = s.recv(4096)
    if not chunk:
        break
    data += chunk
print(data.decode(errors="replace").split("\r\n\r\n", 1)[-1].strip())
EOT
  )
  expect "the client a load balancer named is the one the backend is told" \
    "v2 TCP4 203.0.113.9:4444 127.0.0.1:$behind" "$(printf '%s' "$out" | sed 's/ conn=.*//')"

  # The checks of the upstreams came with a header that names nobody,
  # and nothing came without one.
  expect_match "the health checks send a header of their own" '^[1-9]' \
    "$(grep -c ' local ' "$DIR/py.log")"
  expect "no connection came without a header" 0 "$(grep -c 'no header' "$DIR/py.log")"
  if [ $nginx = 1 ]; then
    expect "nginx saw no broken header" 0 \
      "$(grep -c 'broken header' "$DIR/ng/error.log" 2>/dev/null)"
  fi

  # a version there is none of is refused
  sed 's/send_proxy_protocol = "v1"/send_proxy_protocol = "v3"/' "$DIR/c/upstreams.toml" >"$DIR/bad.toml"
  mkdir -p "$DIR/bad" && cp "$DIR"/c/*.toml "$DIR/bad/" && cp "$DIR/bad.toml" "$DIR/bad/upstreams.toml"
  expect_match "send_proxy_protocol = \"v3\" is a configuration error" \
    'send proxy protocol should be one of v1, v2' "$("$BIN" -t -c "$DIR/bad" 2>&1 | plain)"
}

# ---------------------------------------------------------------------------
# What the cases below share: a daemon with its pid file, its sockets and
# its log in the directory of the case, started from a copy of the binary
# that a case may put something else in the place of.
TOKEN=e2e-token
TOKEN_SHA=$(printf '%s' "$TOKEN" | python3 -c 'import hashlib,sys; print(hashlib.sha256(sys.stdin.buffer.read()).hexdigest())')

daemon_setup() { # <proxy port> <backend port>
  cp "$BIN" "$DIR/pingap"
  backend "$2" b1
  basic_conf "$DIR/c" 'grace_period = "3s"' 'graceful_shutdown_timeout = "2s"' \
    'restart_ready_timeout = "8s"'
  printf '[upstreams.b1]\naddrs = ["127.0.0.1:%s"]\n' "$2" >"$DIR/c/upstreams.toml"
  printf '[locations.b1]\nupstream = "b1"\npath = "/"\n' >"$DIR/c/locations.toml"
  printf '[servers.main]\naddr = "127.0.0.1:%s"\nlocations = ["b1"]\n' "$1" >"$DIR/c/servers.toml"
  LOGS+=("$DIR/pingap.log" "$DIR/launcher.out")
}

# daemon_start <admin port> [more flags]: the exit status of what started it
daemon_start() {
  local admin=$1
  shift
  "$DIR/pingap" -c "$DIR/c" --log "$DIR/pingap.log?rolling=never" \
    --admin "127.0.0.1:$admin?token=ci:$TOKEN_SHA" -d "$@" >>"$DIR/launcher.out" 2>&1
}

daemon_pid() { cat "$DIR/pingap.pid" 2>/dev/null; }
gone() { ! alive "$1"; }
# the pid of the process that answers on the admin port
serving_pid() { # <admin port>
  curl -s -m 5 -H "Authorization: Bearer $TOKEN" "http://127.0.0.1:$1/api/basic" |
    python3 -c 'import json,sys; print(json.load(sys.stdin)["pid"])' 2>/dev/null
}
# the pid file names a process that runs and is not <pid>
daemon_pid_is_not() {
  local now
  now=$(daemon_pid)
  [ -n "$now" ] && [ "$now" != "$1" ] && alive "$now"
}
restart_by_admin() { # <admin port>: the status and the body
  curl -s -m 20 -X POST -H "Authorization: Bearer $TOKEN" -w ' %{http_code}' \
    "http://127.0.0.1:$1/api/restart"
}

# hammer <url>: a request on a connection of its own every 50 ms until
# hammer_stop, which says how many were made and how many failed.
hammer() {
  : >"$DIR/hammer.failed"
  : >"$DIR/hammer.made"
  (
    while :; do
      code=$(curl -s -o /dev/null -m 5 -w '%{http_code}' "$1")
      echo >>"$DIR/hammer.made"
      [ "$code" = 200 ] || echo "$code" >>"$DIR/hammer.failed"
      sleep 0.05
    done
  ) &
  HAMMER=$!
  PIDS+=("$HAMMER")
}
hammer_stop() {
  stop "$HAMMER"
  HAMMERED=$(wc -l <"$DIR/hammer.made" | tr -d ' ')
  HAMMER_FAILED=$(wc -l <"$DIR/hammer.failed" | tr -d ' ')
  # The status codes that were not 200, in the order they happened.
  HAMMER_CODES=$(tr '\n' ' ' <"$DIR/hammer.failed" | sed 's/ $//')
}
# handover_drops <what> <max>: how many requests a hand-over may lose.
#
# pingora's HttpProxy::handle_new_request races the request read against
# shutdown. A connection it has already accept()ed, whose request bytes
# are not readable yet, is closed when the old process stops accepting
# (after the 5s it keeps accepting once the sockets are sent). hammer
# has one request in flight, so that is one lost request per process
# that exits. A stretch where nothing is listening loses one every 50ms
# and lands past <max>.
handover_drops() {
  if [ "$HAMMER_FAILED" -le "$2" ]; then
    if [ "$HAMMER_FAILED" = 0 ]; then
      ok "$1"
    else
      ok "$1 ($HAMMER_FAILED dropped: $HAMMER_CODES)"
    fi
  else
    fail "$1" "wanted: at most $2" "got:    $HAMMER_FAILED ($HAMMER_CODES)"
  fi
}
# Puts a script in the place of the binary a restart starts.
replace_binary() { # <the lines of the script>
  printf '#!/bin/sh\n%s\n' "$1" >"$DIR/pingap.next"
  chmod +x "$DIR/pingap.next"
  mv -f "$DIR/pingap.next" "$DIR/pingap"
}
restore_binary() {
  cp "$BIN" "$DIR/pingap.next"
  mv -f "$DIR/pingap.next" "$DIR/pingap"
}

# ---------------------------------------------------------------------------
# daemon: -d leaves a process behind that is nobody's child, says who it
# is in the pid file, and ends on SIGTERM once the requests it has are
# answered.
case_daemon() {
  local proxy=$((PORT_BASE + 40)) admin=$((PORT_BASE + 41)) up=$((PORT_BASE + 42)) pid
  daemon_setup $proxy $up
  daemon_start $admin
  expect "what starts the daemon exits with 0" 0 $?
  wait_for 10 test -s "$DIR/pingap.pid"
  wait_port $proxy || fail "the daemon listens on $proxy"
  pid=$(daemon_pid)
  expect "the pid file names a process that runs" yes "$(alive "$pid" && echo yes || echo no)"
  expect "which is not a child of what started it" no \
    "$([ "$(ps -o ppid= -p "$pid" | tr -d ' ')" = "$$" ] && echo yes || echo no)"
  expect "and is the one that serves" "$pid" "$(serving_pid $admin)"
  expect "a request through the daemon" 200 "$(status "http://127.0.0.1:$proxy/")"
  expect_match "the log is written" 'server is running' "$(plain <"$DIR/pingap.log")"

  # SIGTERM: no new connection, the request that is under way is answered
  # (the backend takes two seconds for /slow), then the process is gone.
  status "http://127.0.0.1:$proxy/slow" >"$DIR/slow.status" &
  local slow=$!
  wait_for 5 grep -q 'start path=/slow' "$DIR/up.log"
  kill -TERM "$pid"
  wait_for 10 status_is 000 "http://127.0.0.1:$proxy/"
  expect "after SIGTERM no new connection is taken" 000 "$(status "http://127.0.0.1:$proxy/")"
  wait "$slow"
  expect "the request that was under way is answered" 200 "$(cat "$DIR/slow.status")"
  wait_for 15 gone "$pid"
  expect "and the process ends" yes "$(gone "$pid" && echo yes || echo no)"

  # Two-phase draining with basic.shutdown_drain_delay: /health immediately
  # answers 503 draining:true on SIGTERM while listeners stay open during the
  # drain delay window, then close once the delay expires.
  local drain_proxy=$((PORT_BASE + 43)) drain_admin=$((PORT_BASE + 44))
  local drain_up=$((PORT_BASE + 45)) drain_pid drain_health_resp
  backend "$drain_up" drain_b1
  mkdir -p "$DIR/drain/c"
  cat >"$DIR/drain/c/basic.toml" <<CONF
[basic]
log_level = "info"
auto_restart_check_interval = "1s"
pid_file = "$DIR/drain/pingap.pid"
upgrade_sock = "$DIR/drain/pingap_upgrade.sock"
grace_period = "1s"
graceful_shutdown_timeout = "1s"
shutdown_drain_delay = "3s"
CONF
  printf '[upstreams.b1]\naddrs = ["127.0.0.1:%s"]\n' "$drain_up" >"$DIR/drain/c/upstreams.toml"
  cat >"$DIR/drain/c/plugins.toml" <<'CONF'
[plugins.health]
category = "health"
path = "/health"
CONF
  cat >"$DIR/drain/c/locations.toml" <<'CONF'
[locations.health]
path = "/health"
plugins = ["health"]

[locations.b1]
upstream = "b1"
path = "/"
CONF
  printf '[servers.main]\naddr = "127.0.0.1:%s"\nlocations = ["health", "b1"]\n' "$drain_proxy" >"$DIR/drain/c/servers.toml"
  LOGS+=("$DIR/drain/pingap.log" "$DIR/drain/launcher.out")
  "$DIR/pingap" -c "$DIR/drain/c" --log "$DIR/drain/pingap.log?rolling=never" \
    --admin "127.0.0.1:$drain_admin?token=ci:$TOKEN_SHA" -d >>"$DIR/drain/launcher.out" 2>&1
  expect "drain daemon starts with 0" 0 $?
  wait_for 10 test -s "$DIR/drain/pingap.pid"
  wait_port "$drain_proxy" || fail "the drain daemon listens on $drain_proxy"
  drain_pid=$(cat "$DIR/drain/pingap.pid" 2>/dev/null)
  expect "drain daemon pid runs" yes "$(alive "$drain_pid" && echo yes || echo no)"

  drain_health_resp=$(curl -s -m 8 -w '\n%{http_code}' "http://127.0.0.1:$drain_proxy/health")
  expect "before SIGTERM GET /health returns 200 ready without draining" ok "$(
    python3 - "$drain_health_resp" <<'PY'
import json, sys
body_text, code = sys.argv[1].rsplit("\n", 1)
assert code == "200", (code, body_text)
data = json.loads(body_text)
assert data.get("ready") is True, data
assert "draining" not in data, data
print("ok")
PY
  )"

  kill -TERM "$drain_pid"
  wait_for 2 status_is 503 "http://127.0.0.1:$drain_proxy/health"
  drain_health_resp=$(curl -s -m 8 -w '\n%{http_code}' "http://127.0.0.1:$drain_proxy/health")
  expect "during shutdown_drain_delay GET /health returns 503 ready:false draining:true" ok "$(
    python3 - "$drain_health_resp" <<'PY'
import json, sys
body_text, code = sys.argv[1].rsplit("\n", 1)
assert code == "503", (code, body_text)
data = json.loads(body_text)
assert data.get("ready") is False, data
assert data.get("draining") is True, data
print("ok")
PY
  )"
  expect "during shutdown_drain_delay listeners stay open (/ returns 200)" 200 \
    "$(status "http://127.0.0.1:$drain_proxy/")"

  wait_for 10 status_is 000 "http://127.0.0.1:$drain_proxy/"
  expect "after shutdown_drain_delay expires listeners close" 000 \
    "$(status "http://127.0.0.1:$drain_proxy/")"
  wait_for 15 gone "$drain_pid"
  expect "drain daemon exits cleanly" yes "$(gone "$drain_pid" && echo yes || echo no)"
}

# ---------------------------------------------------------------------------
# restart: a restart hands the listening sockets to a new process without
# a request being refused, and one that cannot be completed leaves the
# old process serving.
case_restart() {
  if [ "$LINUX" != 1 ]; then
    skip "the hand-over of listening sockets is Linux only"
    return
  fi
  local proxy=$((PORT_BASE + 50)) admin=$((PORT_BASE + 51)) up=$((PORT_BASE + 52))
  local second=$((PORT_BASE + 53)) first out new
  # Without a level of its own in the configuration: the replacement logs
  # at the default one as the first process does.
  LOG_LEVEL='' daemon_setup $proxy $up
  daemon_start $admin --autorestart
  wait_for 10 test -s "$DIR/pingap.pid"
  wait_port $proxy || fail "the daemon listens on $proxy"
  wait_port $admin || fail "the admin listens on $admin"
  first=$(daemon_pid)

  # A replacement that exits before it is ready: nothing changes.
  replace_binary 'exit 3'
  out=$(restart_by_admin $admin)
  expect_match "a replacement that exits at once: the restart is refused" \
    'before it was ready.* 400$' "$out"
  expect "and the process that ran still serves" "$first 200" \
    "$(serving_pid $admin) $(status "http://127.0.0.1:$proxy/")"

  # One that never says it is ready: given up after restart_ready_timeout.
  replace_binary 'exec sleep 311'
  out=$(restart_by_admin $admin)
  expect_match "a replacement that does not report: given up after 8s" \
    'did not report readiness within 8s.* 400$' "$out"
  expect "and the process that ran still serves" "$first 200" \
    "$(serving_pid $admin) $(status "http://127.0.0.1:$proxy/")"
  pkill -9 -f 'sleep 311' 2>/dev/null
  expect "the socket the report was waited for on is gone" no \
    "$([ -e "$DIR/pingap_upgrade.sock.ready" ] && echo yes || echo no)"

  # The real thing, asked for through the admin, under requests.
  restore_binary
  hammer "http://127.0.0.1:$proxy/"
  out=$(restart_by_admin $admin)
  expect_match "a restart through the admin is taken" ' 204$' "$out"
  # The replacement writes its pid as it starts. For some seconds both
  # processes take connections from the one socket, so which of them
  # answers says nothing until the first has ended.
  wait_for 30 daemon_pid_is_not "$first"
  new=$(daemon_pid)
  expect "the pid file names another process" yes \
    "$([ -n "$new" ] && [ "$new" != "$first" ] && echo yes || echo no)"
  wait_for 30 gone "$first"
  expect "the process before it has ended" yes "$(gone "$first" && echo yes || echo no)"
  expect "and the new one serves" "$new" "$(serving_pid $admin)"
  sleep 1
  hammer_stop
  handover_drops "no request failed during the hand-over ($HAMMERED made)" 1
  expect_match "the old process waited for the report" 'new pingap process is ready for the sockets' \
    "$(plain <"$DIR/pingap.log")"
  expect_match "which the new one gave" 'reported readiness to the previous pingap process' \
    "$(plain <"$DIR/pingap.log")"
  expect_match "the replacement logs at the level the first process had" '^[2-9]' \
    "$(plain <"$DIR/pingap.log" | grep -c 'server is running')"

  # --autorestart: a change that takes a new listener is applied by a
  # restart of its own, a minute after it is seen.
  first=$new
  hammer "http://127.0.0.1:$proxy/"
  printf '\n[servers.second]\naddr = "127.0.0.1:%s"\nlocations = ["b1"]\n' $second >>"$DIR/c/servers.toml"
  wait_for 100 status_is 200 "http://127.0.0.1:$second/"
  expect "a server that is added listens after the restart" 200 "$(status "http://127.0.0.1:$second/")"
  new=$(daemon_pid)
  expect "in another process again" yes "$([ -n "$new" ] && [ "$new" != "$first" ] && echo yes || echo no)"
  wait_for 30 gone "$first"
  expect "which is the one that serves" "$new" "$(serving_pid $admin)"
  sleep 1
  hammer_stop
  handover_drops "no request failed during that hand-over either ($HAMMERED made)" 1
  expect "one process is left" 1 "$(pgrep -f "$DIR/c" | wc -l | tr -d ' ')"
  # A restart is no abnormal exit: the process that took over has the
  # mark, the ones before took none of theirs along with it and left none.
  expect "after the restarts one mark is left" 1 \
    "$(ls "$DIR"/pingap-*.state 2>/dev/null | wc -l | tr -d ' ')"
  expect "and it is of the process that serves" "$new" \
    "$(python3 -c 'import json,sys; print(json.load(open(sys.argv[1]))["pid"])' "$DIR"/pingap-*.state 2>/dev/null)"
}

# ---------------------------------------------------------------------------
# restart_guard: what the stored configuration asks for that a replacement
# could not have does not cost the process that runs. A new address that
# is taken is found before anything is started, and a changed upgrade
# socket is not what the two processes meet on.
case_restart_guard() {
  if [ "$LINUX" != 1 ]; then
    skip "the hand-over of listening sockets is Linux only"
    return
  fi
  local proxy=$((PORT_BASE + 70)) admin=$((PORT_BASE + 71)) up=$((PORT_BASE + 72))
  local taken=$((PORT_BASE + 73)) first out new
  daemon_setup $proxy $up
  # Without --autorestart: the restarts here are the ones asked for.
  daemon_start $admin
  wait_for 10 test -s "$DIR/pingap.pid"
  wait_port $proxy || fail "the daemon listens on $proxy"
  wait_port $admin || fail "the admin listens on $admin"
  first=$(daemon_pid)

  # Another program has the port a new server is given.
  backend $taken squatter
  cp "$DIR/c/servers.toml" "$DIR/servers.keep"
  printf '\n[servers.taken]\naddr = "127.0.0.1:%s"\nlocations = ["b1"]\n' $taken >>"$DIR/c/servers.toml"
  out=$(restart_by_admin $admin)
  expect_match "a new address another program listens on: the restart is refused" \
    "127.0.0.1:$taken.*cannot be bound here.* 400\$" "$out"
  expect "nothing was started for it" 0 \
    "$(plain <"$DIR/pingap.log" | grep -c 'new pingap process spawned')"
  sleep 6
  expect "and the process that ran still serves" "$first 200" \
    "$(serving_pid $admin) $(status "http://127.0.0.1:$proxy/")"
  cp "$DIR/servers.keep" "$DIR/c/servers.toml"

  # basic.upgrade_sock is changed while the process runs. The replacement
  # waits on the path the running process sends to.
  sed -i.orig "s#^upgrade_sock = .*#upgrade_sock = \"$DIR/other_upgrade.sock\"#" "$DIR/c/basic.toml"
  rm -f "$DIR/c/basic.toml.orig"
  hammer "http://127.0.0.1:$proxy/"
  out=$(restart_by_admin $admin)
  expect_match "a changed upgrade_sock: the restart is taken" ' 204$' "$out"
  wait_for 30 daemon_pid_is_not "$first"
  new=$(daemon_pid)
  wait_for 30 gone "$first"
  expect "the process before it has ended" yes "$(gone "$first" && echo yes || echo no)"
  expect "and the new one serves" "$new" "$(serving_pid $admin)"
  expect_match "which says that the socket in use is kept" \
    'basic.upgrade_sock is not the one the running process hands its sockets over on' \
    "$(plain <"$DIR/pingap.log")"
  # And from that process to the next, which is told the same path.
  first=$new
  out=$(restart_by_admin $admin)
  expect_match "the restart after that one is taken as well" ' 204$' "$out"
  wait_for 30 daemon_pid_is_not "$first"
  new=$(daemon_pid)
  wait_for 30 gone "$first"
  expect "and ends with the next process serving" "$new" "$(serving_pid $admin)"
  sleep 1
  hammer_stop
  # Two processes exit under this one hammer, so two such drops.
  handover_drops "no request failed during the two hand-overs ($HAMMERED made)" 2
  expect "one process is left" 1 "$(pgrep -f "$DIR/c" | wc -l | tr -d ' ')"
}

# ---------------------------------------------------------------------------
# systemd: the unit of the repository, with its paths pointed at this
# case, starts the daemon, follows it through a restart and stops it.
UNIT=pingap-e2e
case_systemd() {
  if [ "${E2E_SYSTEMD:-0}" != 1 ]; then
    skip "not asked for: E2E_SYSTEMD=1 installs a unit, which takes systemd and sudo"
    return
  fi
  if [ "$LINUX" != 1 ] || [ ! -d /run/systemd/system ] || ! sudo -n true 2>/dev/null; then
    skip "no systemd here, or no sudo that asks nothing"
    return
  fi
  local proxy=$((PORT_BASE + 80)) admin=$((PORT_BASE + 81)) up=$((PORT_BASE + 82))
  local pid_file=/run/$UNIT.pid first new out started
  unit() { systemctl show -p "$1" --value $UNIT; }
  unit_pid_is_not() { [ "$(unit MainPID)" != "$1" ] && [ "$(unit MainPID)" != 0 ]; }
  # The processes are root's: asked as anybody else, every one is gone.
  root_gone() { ! sudo kill -0 "$1" 2>/dev/null; }

  daemon_setup $proxy $up
  # Where a service keeps them, and where root is the one who writes.
  sed -i.orig -e "s#^pid_file = .*#pid_file = \"$pid_file\"#" \
    -e "s#^upgrade_sock = .*#upgrade_sock = \"/run/${UNIT}_upgrade.sock\"#" "$DIR/c/basic.toml"
  rm -f "$DIR/c/basic.toml.orig"
  # The unit as it is installed, with the paths of this case in it.
  sed -e "s#/usr/sbin/pingap#$DIR/pingap#g" \
    -e "s#/etc/pingap/conf?separation#$DIR/c#g" \
    -e "s#--log=/var/log/pingap#--log=$DIR/pingap.log?rolling=never#" \
    -e "s#^PIDFile=.*#PIDFile=$pid_file#" "$ROOT/pingap.service" >"$DIR/$UNIT.service"
  expect "the unit is one of a daemon that forks" "Type=forking" "$(grep '^Type=' "$DIR/$UNIT.service")"
  sudo mkdir -p "/run/systemd/system/$UNIT.service.d"
  sudo cp "$DIR/$UNIT.service" "/run/systemd/system/$UNIT.service"
  printf '[Service]\nEnvironment=PINGAP_ADMIN_ADDR=127.0.0.1:%s?token=ci:%s\n' $admin "$TOKEN_SHA" |
    sudo tee "/run/systemd/system/$UNIT.service.d/admin.conf" >/dev/null
  sudo systemctl daemon-reload

  sudo systemctl start $UNIT
  expect "systemctl start comes back with 0" 0 $?
  expect "the unit is active" active "$(systemctl is-active $UNIT)"
  wait_port $proxy || fail "the service listens on $proxy"
  wait_port $admin || fail "the admin listens on $admin"
  first=$(sudo cat $pid_file 2>/dev/null)
  expect "its main process is the one of the pid file" "$first" "$(unit MainPID)"
  expect "which is the one that serves" "$first" "$(serving_pid $admin)"
  expect "a request through the service" 200 "$(status "http://127.0.0.1:$proxy/")"

  # A restart of pingap's own: the unit goes on with the new process.
  hammer "http://127.0.0.1:$proxy/"
  out=$(restart_by_admin $admin)
  expect_match "a restart through the admin is taken" ' 204$' "$out"
  wait_for 30 unit_pid_is_not "$first"
  wait_for 30 root_gone "$first"
  expect "the process before it has ended" yes "$(root_gone "$first" && echo yes || echo no)"
  new=$(sudo cat $pid_file 2>/dev/null)
  expect "the pid file names another process" yes \
    "$([ -n "$new" ] && [ "$new" != "$first" ] && echo yes || echo no)"
  expect "which systemd takes for the main process" "$new" "$(unit MainPID)"
  expect "of a unit that is still active" active "$(systemctl is-active $UNIT)"
  expect "and it is the one that serves" "$new" "$(serving_pid $admin)"
  sleep 1
  hammer_stop
  handover_drops "no request failed during the hand-over ($HAMMERED made)" 1
  # Past the time the first process took to end: nothing of the unit is
  # killed along with it.
  sleep 6
  expect "the unit is active after the old process is long gone" "active 200" \
    "$(systemctl is-active $UNIT) $(status "http://127.0.0.1:$proxy/")"

  started=$SECONDS
  sudo systemctl stop $UNIT
  expect "systemctl stop comes back with 0" 0 $?
  expect_match "within the time the unit gives it ($((SECONDS - started))s)" '^yes$' \
    "$([ $((SECONDS - started)) -le 15 ] && echo yes || echo no)"
  expect "the unit is inactive, and did not fail" "inactive success" \
    "$(systemctl is-active $UNIT) $(unit Result)"
  expect "nothing listens any more" 000 "$(status "http://127.0.0.1:$proxy/")"
  expect "and no process of it is left" 0 "$(pgrep -f "$DIR/c" | wc -l | tr -d ' ')"

  if [ "$FAILED" -gt "${CASE_FAILED_BEFORE:-0}" ]; then
    echo "---- systemctl status $UNIT"
    systemctl status $UNIT --no-pager -l 2>&1 | tail -30
    echo "---- journalctl -u $UNIT"
    sudo journalctl -u $UNIT --no-pager -n 40 2>&1
  fi
  systemd_cleanup
}

systemd_cleanup() {
  [ -e "/run/systemd/system/$UNIT.service" ] || return 0
  sudo systemctl stop $UNIT 2>/dev/null
  sudo rm -rf "/run/systemd/system/$UNIT.service" "/run/systemd/system/$UNIT.service.d" \
    "/run/$UNIT.pid" "/run/$UNIT.pid.old" "/run/${UNIT}_upgrade.sock"
  sudo systemctl daemon-reload
  sudo systemctl reset-failed $UNIT 2>/dev/null
  # what root wrote into the directory of the case
  sudo chown -R "$(id -u)" "$WORK" 2>/dev/null
  return 0
}

# ---------------------------------------------------------------------------
# upgrade: a second process started with -u takes the sockets over when
# the first is told to quit.
case_upgrade() {
  if [ "$LINUX" != 1 ]; then
    skip "the hand-over of listening sockets is Linux only"
    return
  fi
  local proxy=$((PORT_BASE + 60)) admin=$((PORT_BASE + 61)) up=$((PORT_BASE + 62)) first new
  daemon_setup $proxy $up
  daemon_start $admin
  wait_for 10 test -s "$DIR/pingap.pid"
  wait_port $proxy || fail "the daemon listens on $proxy"
  wait_port $admin || fail "the admin listens on $admin"
  first=$(daemon_pid)

  hammer "http://127.0.0.1:$proxy/"
  daemon_start $admin -u
  expect "what starts the second process exits with 0" 0 $?
  # Wait until the replacement has written its pid before signalling the old one.
  wait_for 15 daemon_pid_is_not "$first"
  new=$(daemon_pid)
  expect "the pid file names the second process" yes \
    "$([ -n "$new" ] && [ "$new" != "$first" ] && alive "$new" && echo yes || echo no)"
  kill -QUIT "$first"
  wait_for 30 gone "$first"
  expect "the first has ended" yes "$(gone "$first" && echo yes || echo no)"
  expect "and the second serves" "$new" "$(serving_pid $admin)"
  sleep 1
  hammer_stop
  handover_drops "no request failed during the upgrade ($HAMMERED made)" 1
  expect "a request through the second process" 200 "$(status "http://127.0.0.1:$proxy/")"
}

# ---------------------------------------------------------------------------
# stream: native L4 TCP + TLS SNI passthrough alongside L7 HTTP, fallback,
# half-close, live `--autoreload` SNI route switch, and `left_for_restart`.
case_stream() {
  if ! command -v openssl >/dev/null; then
    skip "openssl is required for case_stream"
    return
  fi
  local http_proxy=$((PORT_BASE + 160)) http_up=$((PORT_BASE + 161))
  local tcp_stream=$((PORT_BASE + 162)) tls_stream=$((PORT_BASE + 163))
  local moved_stream=$((PORT_BASE + 164)) tcp_up=$((PORT_BASE + 165))
  local tls_a_up=$((PORT_BASE + 166)) tls_b_up=$((PORT_BASE + 167))
  local stream_admin=$((PORT_BASE + 168))

  backend $http_up http

  openssl req -x509 -newkey rsa:2048 -nodes \
    -keyout "$DIR/a.key" -out "$DIR/a.crt" -days 2 \
    -subj "/CN=alpha.sni.test" \
    -addext "subjectAltName=DNS:alpha.sni.test" 2>/dev/null
  openssl req -x509 -newkey rsa:2048 -nodes \
    -keyout "$DIR/b.key" -out "$DIR/b.crt" -days 2 \
    -subj "/CN=beta.sni.test" \
    -addext "subjectAltName=DNS:beta.sni.test,DNS:*.beta.sni.test,DNS:alpha.sni.test" 2>/dev/null
  cat "$DIR/a.crt" "$DIR/b.crt" >"$DIR/ca.pem"

  cat >"$DIR/stream_server.py" <<'PY'
import socket, ssl, sys, threading

mode, port_s, tag = sys.argv[1], sys.argv[2], sys.argv[3]
cert = sys.argv[4] if len(sys.argv) > 4 else None
key = sys.argv[5] if len(sys.argv) > 5 else None
ctx = None
if mode == "tls":
    ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    ctx.load_cert_chain(cert, key)

def serve_plain(conn):
    try:
        chunks = []
        while True:
            data = conn.recv(4096)
            if not data:
                break
            if not chunks and data.startswith(b"INTERACTIVE:"):
                conn.sendall(b"ACK:" + data)
                continue
            chunks.append(data)
        if chunks:
            conn.sendall(b"PLAIN:" + b"".join(chunks))
        try:
            conn.shutdown(socket.SHUT_WR)
        except OSError:
            pass
    finally:
        conn.close()

def serve_tls(conn):
    tls_conn = None
    try:
        tls_conn = ctx.wrap_socket(conn, server_side=True)
        data = tls_conn.recv(4096)
        tls_conn.sendall(tag.encode() + b":" + data + b"\n")
    except Exception:
        pass
    finally:
        try:
            (tls_conn or conn).close()
        except Exception:
            pass

srv = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
srv.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
srv.bind(("127.0.0.1", int(port_s)))
srv.listen(64)
while True:
    conn, _ = srv.accept()
    fn = serve_tls if mode == "tls" else serve_plain
    threading.Thread(target=fn, args=(conn,), daemon=True).start()
PY

  cat >"$DIR/stream_client.py" <<'PY'
import socket, ssl, sys

mode = sys.argv[1]
port = int(sys.argv[2])
if mode == "tcp":
    msg = sys.argv[3].encode()
    with socket.create_connection(("127.0.0.1", port), timeout=5) as s:
        s.sendall(msg)
        s.shutdown(socket.SHUT_WR)
        out = bytearray()
        while True:
            buf = s.recv(4096)
            if not buf:
                break
            out.extend(buf)
    print(out.decode(), end="")
elif mode == "tls":
    sni, ca, msg = sys.argv[3], sys.argv[4], sys.argv[5].encode()
    ctx = ssl.create_default_context(cafile=ca)
    ctx.check_hostname = False
    with socket.create_connection(("127.0.0.1", port), timeout=5) as raw:
        with ctx.wrap_socket(raw, server_hostname=sni) as tls:
            cert = tls.getpeercert()
            cn = ""
            for rdn in cert.get("subject", ()):
                for k, v in rdn:
                    if k == "commonName":
                        cn = v
            tls.sendall(msg)
            out = bytearray()
            while True:
                buf = tls.recv(4096)
                if not buf:
                    break
                out.extend(buf)
                if out.endswith(b"\n"):
                    break
    print(f"cn={cn} {out.decode().strip()}", end="")
elif mode == "interactive":
    with socket.create_connection(("127.0.0.1", port), timeout=3) as s:
        s.sendall(b"INTERACTIVE:hi\n")
        out = bytearray()
        while True:
            buf = s.recv(4096)
            if not buf:
                break
            out.extend(buf)
            if out.endswith(b"\n"):
                break
    print(out.decode().strip(), end="")
PY

  run_bg "$DIR/tcp_up.out" python3 "$DIR/stream_server.py" plain $tcp_up PLAIN
  run_bg "$DIR/tls_a.out" python3 "$DIR/stream_server.py" tls $tls_a_up ALPHA_TLS "$DIR/a.crt" "$DIR/a.key"
  run_bg "$DIR/tls_b.out" python3 "$DIR/stream_server.py" tls $tls_b_up BETA_TLS "$DIR/b.crt" "$DIR/b.key"
  wait_port $tcp_up || fail "tcp backend listens on $tcp_up"
  wait_port $tls_a_up || fail "tls A backend listens on $tls_a_up"
  wait_port $tls_b_up || fail "tls B backend listens on $tls_b_up"

  basic_conf "$DIR/c"
  cat >"$DIR/c/upstreams.toml" <<EOT
[upstreams.http_up]
addrs = ["127.0.0.1:$http_up"]

[upstreams.tcp_up]
addrs = ["127.0.0.1:$tcp_up"]

[upstreams.tls_a]
addrs = ["127.0.0.1:$tls_a_up"]

[upstreams.tls_b]
addrs = ["127.0.0.1:$tls_b_up"]
EOT
  cat >"$DIR/c/locations.toml" <<'EOT'
[locations.http_root]
upstream = "http_up"
path = "/"
EOT
  cat >"$DIR/c/servers.toml" <<EOT
[servers.http]
addr = "127.0.0.1:$http_proxy"
locations = ["http_root"]
EOT
  cat >"$DIR/c/streams.toml" <<EOT
[streams.tcp_plain]
addr = "127.0.0.1:$tcp_stream"
upstream = "tcp_up"
idle_timeout = "10s"

[streams.tls_mux]
addr = "127.0.0.1:$tls_stream"
upstream = "tcp_up"
sni_routes = { "alpha.sni.test" = "tls_a", "*.beta.sni.test" = "tls_b" }
sni_read_timeout = "3s"
idle_timeout = "10s"
EOT

  pingap "$DIR/pingap.log" -c "$DIR/c" --autoreload --admin "127.0.0.1:$stream_admin"
  local pid=$LAST_PID
  wait_port $http_proxy || fail "L7 http listens on $http_proxy"
  wait_port $tcp_stream || fail "L4 tcp_plain listens on $tcp_stream"
  wait_port $tls_stream || fail "L4 tls_mux listens on $tls_stream"
  wait_port $stream_admin || fail "L4 admin listens on $stream_admin"

  expect "L7 HTTP proxy runs alongside L4 streams" 200 \
    "$(status "http://127.0.0.1:$http_proxy/")"
  expect "L4 plain TCP passthrough with half-close" "PLAIN:ping-l4" \
    "$(python3 "$DIR/stream_client.py" tcp $tcp_stream ping-l4)"
  expect "L4 small interactive frame flushes without EOF" "ACK:INTERACTIVE:hi" \
    "$(python3 "$DIR/stream_client.py" interactive $tcp_stream)"
  expect "L4 TLS SNI exact match passthrough" "cn=alpha.sni.test ALPHA_TLS:hello-a" \
    "$(python3 "$DIR/stream_client.py" tls $tls_stream alpha.sni.test "$DIR/ca.pem" hello-a)"
  expect "L4 TLS SNI wildcard passthrough" "cn=beta.sni.test BETA_TLS:hello-b" \
    "$(python3 "$DIR/stream_client.py" tls $tls_stream app.beta.sni.test "$DIR/ca.pem" hello-b)"
  expect "L4 non-TLS fallback on SNI listener" "PLAIN:raw-fallback" \
    "$(python3 "$DIR/stream_client.py" tcp $tls_stream raw-fallback)"
  expect "GET /api/traffic reports live L4 stream counters" ok "$(
    python3 - "$(body "http://127.0.0.1:$stream_admin/api/traffic")" <<'PY'
import json, sys
streams = json.loads(sys.argv[1]).get("streams", {})
for name, min_conns in [("tcp_plain", 2), ("tls_mux", 3)]:
    s = streams.get(name) or {}
    assert s.get("connections_total", 0) >= min_conns, (name, streams)
    assert s.get("rx_bytes", 0) > 0 and s.get("tx_bytes", 0) > 0, (name, streams)
print("ok")
PY
  )"

  # Live hot reload of SNI routing table without process restart
  cat >"$DIR/streams.next" <<EOT
[streams.tcp_plain]
addr = "127.0.0.1:$tcp_stream"
upstream = "tcp_up"
idle_timeout = "10s"

[streams.tls_mux]
addr = "127.0.0.1:$tls_stream"
upstream = "tcp_up"
sni_routes = { "alpha.sni.test" = "tls_b", "*.beta.sni.test" = "tls_b" }
sni_read_timeout = "3s"
idle_timeout = "10s"
EOT
  mv -f "$DIR/streams.next" "$DIR/c/streams.toml"
  wait_for 15 sh -c "[ \"\$(python3 '$DIR/stream_client.py' tls $tls_stream alpha.sni.test '$DIR/ca.pem' after)\" = 'cn=beta.sni.test BETA_TLS:after' ]"
  expect "L4 SNI route hot-reloaded" "cn=beta.sni.test BETA_TLS:after" \
    "$(python3 "$DIR/stream_client.py" tls $tls_stream alpha.sni.test "$DIR/ca.pem" after)"
  expect "hot reload kept same process" yes "$(alive "$pid" && echo yes || echo no)"

  # Listener addr change under --autoreload logs left_for_restart and keeps old socket
  cat >"$DIR/streams.next" <<EOT
[streams.tcp_plain]
addr = "127.0.0.1:$moved_stream"
upstream = "tcp_up"
idle_timeout = "10s"

[streams.tls_mux]
addr = "127.0.0.1:$tls_stream"
upstream = "tcp_up"
sni_routes = { "alpha.sni.test" = "tls_b", "*.beta.sni.test" = "tls_b" }
sni_read_timeout = "3s"
idle_timeout = "10s"
EOT
  mv -f "$DIR/streams.next" "$DIR/c/streams.toml"
  wait_for 10 sh -c "plain() { sed \$'s/\\x1b\\[[0-9;]*m//g'; }; plain <'$DIR/pingap.log' | grep -q 'takes a restart to apply.*127.0.0.1:$moved_stream'"
  expect_match "stream addr change reports restart required" \
    "takes a restart to apply.*127.0.0.1:$moved_stream" \
    "$(plain <"$DIR/pingap.log" | grep 'takes a restart to apply')"
  expect "old L4 socket keeps serving" "PLAIN:still-up" \
    "$(python3 "$DIR/stream_client.py" tcp $tcp_stream still-up)"
  expect "moved L4 port is not bound before restart" 000 \
    "$(status "http://127.0.0.1:$moved_stream/")"
}

case_direction_d() {
  if ! command -v openssl >/dev/null || ! command -v python3 >/dev/null; then
    skip "openssl and python3 are required for case_direction_d"
    return
  fi
  local stream_tls=$((PORT_BASE + 190)) stream_be=$((PORT_BASE + 191))
  local http_tlv=$((PORT_BASE + 192)) http_tlv_be=$((PORT_BASE + 193))
  local mtls_srv=$((PORT_BASE + 194)) mtls_be=$((PORT_BASE + 195))

  mkdir -p "$DIR/ca/newcerts"
  : >"$DIR/ca/index.txt"
  printf '01\n' >"$DIR/ca/serial"
  printf '01\n' >"$DIR/ca/crlnumber"
  cat >"$DIR/ca/ca.cnf" <<EOT
[ req ]
distinguished_name = req_dn
x509_extensions = v3_ca
[ req_dn ]
[ ca ]
default_ca = CA_default
[ CA_default ]
dir = $DIR/ca
database = \$dir/index.txt
new_certs_dir = \$dir/newcerts
certificate = \$dir/ca.crt
private_key = \$dir/ca.key
serial = \$dir/serial
crlnumber = \$dir/crlnumber
default_md = sha256
default_days = 2
default_crl_days = 2
policy = policy_any
x509_extensions = usr_cert
[ policy_any ]
commonName = supplied
[ v3_ca ]
subjectKeyIdentifier = hash
basicConstraints = critical, CA:true
keyUsage = critical, digitalSignature, cRLSign, keyCertSign
[ usr_cert ]
basicConstraints = CA:FALSE
subjectKeyIdentifier = hash
authorityKeyIdentifier = keyid,issuer
keyUsage = digitalSignature, keyEncipherment
[ server_cert ]
basicConstraints = CA:FALSE
subjectKeyIdentifier = hash
authorityKeyIdentifier = keyid,issuer
keyUsage = digitalSignature, keyEncipherment
subjectAltName = DNS:stream.d.test,DNS:mtls.d.test
EOT

  openssl req -x509 -newkey rsa:2048 -nodes -days 2 \
    -keyout "$DIR/ca/ca.key" -out "$DIR/ca/ca.crt" \
    -subj "/CN=Pingap-E2E-CA" -config "$DIR/ca/ca.cnf" -extensions v3_ca 2>/dev/null
  openssl req -newkey rsa:2048 -nodes -keyout "$DIR/ca/server.key" \
    -out "$DIR/ca/server.csr" -subj "/CN=stream.d.test" 2>/dev/null
  openssl ca -batch -config "$DIR/ca/ca.cnf" -extensions server_cert \
    -in "$DIR/ca/server.csr" -out "$DIR/ca/server.crt" 2>/dev/null
  openssl req -newkey rsa:2048 -nodes -keyout "$DIR/ca/valid.key" \
    -out "$DIR/ca/valid.csr" -subj "/CN=client-valid" 2>/dev/null
  openssl ca -batch -config "$DIR/ca/ca.cnf" \
    -in "$DIR/ca/valid.csr" -out "$DIR/ca/valid.crt" 2>/dev/null
  openssl req -newkey rsa:2048 -nodes -keyout "$DIR/ca/revoked.key" \
    -out "$DIR/ca/revoked.csr" -subj "/CN=client-revoked" 2>/dev/null
  openssl ca -batch -config "$DIR/ca/ca.cnf" \
    -in "$DIR/ca/revoked.csr" -out "$DIR/ca/revoked.crt" 2>/dev/null
  openssl ca -batch -config "$DIR/ca/ca.cnf" -revoke "$DIR/ca/revoked.crt" 2>/dev/null
  openssl ca -batch -config "$DIR/ca/ca.cnf" -gencrl -out "$DIR/ca/ca.crl.pem" 2>/dev/null

  cat >"$DIR/pp2_tcp_backend.py" <<'PY'
import socket, struct, sys, threading

port = int(sys.argv[1])
SIG = b"\r\n\r\n\0\r\nQUIT\n"

def recv_exact(conn, n):
    buf = bytearray()
    while len(buf) < n:
        chunk = conn.recv(n - len(buf))
        if not chunk:
            return bytes(buf)
        buf.extend(chunk)
    return bytes(buf)

def handle(conn):
    try:
        head = recv_exact(conn, 16)
        if len(head) < 16 or head[:12] != SIG or head[12] != 0x21 or head[13] != 0x11:
            conn.sendall(b"NO_PP2")
            return
        alen = struct.unpack(">H", head[14:16])[0]
        addr_buf = recv_exact(conn, alen)
        src_ip = socket.inet_ntop(socket.AF_INET, addr_buf[:4])
        msg = bytearray()
        while not msg.endswith(b"\n"):
            chunk = conn.recv(4096)
            if not chunk:
                break
            msg.extend(chunk)
        conn.sendall(f"PP2_V2:{src_ip}:".encode() + bytes(msg))
    finally:
        conn.close()

srv = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
srv.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
srv.bind(("127.0.0.1", port))
srv.listen(32)
while True:
    c, _ = srv.accept()
    threading.Thread(target=handle, args=(c,), daemon=True).start()
PY

  cat >"$DIR/http_hdr_echo.py" <<'PY'
import json, sys
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

class Handler(BaseHTTPRequestHandler):
    def do_GET(self):
        hdrs = {k.lower(): v for k, v in self.headers.items()}
        body = json.dumps(hdrs).encode()
        self.send_response(200)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)
    def log_message(self, *args):
        pass

ThreadingHTTPServer(("127.0.0.1", int(sys.argv[1])), Handler).serve_forever()
PY

  run_bg "$DIR/stream_be.out" python3 "$DIR/pp2_tcp_backend.py" $stream_be
  run_bg "$DIR/http_tlv_be.out" python3 "$DIR/http_hdr_echo.py" $http_tlv_be
  backend $mtls_be mtls_be
  wait_port $stream_be || fail "pp2 tcp backend listens on $stream_be"
  wait_port $http_tlv_be || fail "http header echo backend listens on $http_tlv_be"

  basic_conf "$DIR/c" 'trusted_proxies = ["127.0.0.1"]'
  cat >"$DIR/c/certificates.toml" <<EOT
[certificates.d]
domains = "stream.d.test,mtls.d.test"
tls_cert = "$DIR/ca/server.crt"
tls_key = "$DIR/ca/server.key"
is_default = true
EOT
  cat >"$DIR/c/upstreams.toml" <<EOT
[upstreams.stream_pp2_up]
addrs = ["127.0.0.1:$stream_be"]

[upstreams.http_tlv_up]
addrs = ["127.0.0.1:$http_tlv_be"]

[upstreams.mtls_up]
addrs = ["127.0.0.1:$mtls_be"]
EOT
  cat >"$DIR/c/locations.toml" <<'EOT'
[locations.pp2_tlv]
upstream = "http_tlv_up"
host = "tlv.d.test"
path = "/"
proxy_set_headers = [
  "x-pp-alpn:$proxy_protocol_alpn",
  "x-pp-authority:$proxy_protocol_authority",
  "x-pp-uid:$proxy_protocol_unique_id",
  "x-pp-vpce:$proxy_protocol_aws_vpce_id",
  "x-pp-custom:$proxy_protocol_tlv_0xe1",
]

[locations.mtls_root]
upstream = "mtls_up"
path = "/"
EOT
  cat >"$DIR/c/servers.toml" <<EOT
[servers.pp2_tlv]
addr = "127.0.0.1:$http_tlv"
proxy_protocol = true
locations = ["pp2_tlv"]

[servers.mtls_acl]
addr = "127.0.0.1:$mtls_srv"
global_certificates = true
proxy_protocol = true
tls_client_ca = "$DIR/ca/ca.crt"
tls_client_crl = "$DIR/ca/ca.crl.pem"
deny_ips = ["198.51.100.9"]
locations = ["mtls_root"]
EOT
  cat >"$DIR/c/streams.toml" <<EOT
[streams.tls_pp2]
addr = "127.0.0.1:$stream_tls"
upstream = "stream_pp2_up"
global_certificates = true
sni_routes = { "stream.d.test" = "stream_pp2_up" }
send_proxy_protocol = "v2"
access_log = "$DIR/stream_access.log?flush_timeout=100ms {\"stream\":\"{stream}\",\"sni\":\"{sni}\",\"upstream\":\"{upstream}\",\"tls_version\":\"{tls_version}\",\"tls_cipher\":\"{tls_cipher}\",\"result\":\"{result}\"}"
idle_timeout = "10s"
EOT

  pingap "$DIR/pingap.log" -c "$DIR/c"
  wait_port $stream_tls || fail "L4 TLS stream listens on $stream_tls"
  wait_port $http_tlv || fail "HTTP PROXY v2 TLV server listens on $http_tlv"
  wait_port $mtls_srv || fail "mTLS ACL server listens on $mtls_srv"

  # 1. L4 TLS termination + send_proxy_protocol = "v2" + JSON stream access_log
  expect "L4 TLS termination forwards PROXY v2 header and payload" "PP2_V2:127.0.0.1:hello-d" "$(
    python3 - "$stream_tls" "$DIR/ca/ca.crt" <<'PY'
import socket, ssl, sys
port, ca = int(sys.argv[1]), sys.argv[2]
ctx = ssl.create_default_context(cafile=ca)
ctx.check_hostname = False
with socket.create_connection(("127.0.0.1", port), timeout=5) as raw:
    with ctx.wrap_socket(raw, server_hostname="stream.d.test") as tls:
        tls.sendall(b"hello-d\n")
        out = bytearray()
        while True:
            b = tls.recv(4096)
            if not b:
                break
            out.extend(b)
print(out.decode().strip(), end="")
PY
  )"
  wait_for 5 sh -c 'for f in "'"$DIR"'"/stream_access.log*; do [ -s "$f" ] && exit 0; done; exit 1'
  expect "stream JSON access_log captures TLS + routing metadata" ok "$(
    python3 - "$DIR" <<'PY'
import glob, json, os, sys
files = sorted(glob.glob(os.path.join(sys.argv[1], "stream_access.log*")))
assert files, "no stream_access.log* file"
with open(files[-1]) as f:
    lines = [l.strip() for l in f if l.strip()]
assert lines, f"empty {files[-1]}"
doc = json.loads(lines[-1])
assert doc["stream"] == "tls_pp2", doc
assert doc["sni"] == "stream.d.test", doc
assert doc["upstream"] == "stream_pp2_up", doc
assert doc["result"] == "ok", doc
assert doc["tls_version"] and doc["tls_version"] != "-", doc
assert doc["tls_cipher"] and doc["tls_cipher"] != "-", doc
print("ok")
PY
  )"

  # 2. HTTP inbound PROXY v2 TLVs -> proxy_set_headers
  expect "HTTP PROXY v2 TLVs inject upstream headers" ok "$(
    python3 - "$http_tlv" <<'PY'
import json, socket, struct, sys

port = int(sys.argv[1])
def tlv(t, v):
    return bytes([t]) + struct.pack(">H", len(v)) + v

addrs = socket.inet_aton("203.0.113.42") + socket.inet_aton("127.0.0.1") + struct.pack(">HH", 55555, port)
tlvs = (
    tlv(0x01, b"h2")
    + tlv(0x02, b"tlv.d.test")
    + tlv(0x05, b"uid-d-99")
    + tlv(0xEA, b"\x01vpce-d-77")
    + tlv(0xE1, b"tag-e1")
)
payload = addrs + tlvs
pp2 = b"\r\n\r\n\0\r\nQUIT\n\x21\x11" + struct.pack(">H", len(payload)) + payload
req = pp2 + b"GET /check HTTP/1.1\r\nHost: tlv.d.test\r\nConnection: close\r\n\r\n"

with socket.create_connection(("127.0.0.1", port), timeout=5) as s:
    s.sendall(req)
    out = bytearray()
    while True:
        b = s.recv(4096)
        if not b:
            break
        out.extend(b)
raw_head, _, raw_body = out.partition(b"\r\n\r\n")
assert b"200 OK" in raw_head, raw_head
doc = json.loads(raw_body.decode())
assert doc.get("x-pp-alpn") == "h2", doc
assert doc.get("x-pp-authority") == "tlv.d.test", doc
assert doc.get("x-pp-uid") == "uid-d-99", doc
assert doc.get("x-pp-vpce") == "vpce-d-77", doc
assert doc.get("x-pp-custom") == "tag-e1", doc
print("ok")
PY
  )"

  # 3a. mTLS with valid cert succeeds; revoked cert rejected under CRL
  expect "mTLS valid client certificate succeeds" 200 "$(
    python3 - "$mtls_srv" "$DIR/ca/ca.crt" "$DIR/ca/valid.crt" "$DIR/ca/valid.key" <<'PY'
import socket, ssl, struct, sys

port, ca, cert, key = int(sys.argv[1]), sys.argv[2], sys.argv[3], sys.argv[4]
addrs = socket.inet_aton("203.0.113.10") + socket.inet_aton("127.0.0.1") + struct.pack(">HH", 12345, port)
pp2 = b"\r\n\r\n\0\r\nQUIT\n\x21\x11" + struct.pack(">H", len(addrs)) + addrs
ctx = ssl.create_default_context(cafile=ca)
ctx.check_hostname = False
ctx.load_cert_chain(cert, key)
with socket.create_connection(("127.0.0.1", port), timeout=5) as raw:
    raw.sendall(pp2)
    with ctx.wrap_socket(raw, server_hostname="mtls.d.test") as tls:
        tls.sendall(b"GET / HTTP/1.1\r\nHost: mtls.d.test\r\nConnection: close\r\n\r\n")
        resp = tls.recv(4096).decode(errors="replace")
print(resp.split(" ", 2)[1], end="")
PY
  )"
  expect "mTLS CRL rejects revoked client certificate" rejected "$(
    python3 - "$mtls_srv" "$DIR/ca/ca.crt" "$DIR/ca/revoked.crt" "$DIR/ca/revoked.key" <<'PY'
import socket, ssl, struct, sys

port, ca, cert, key = int(sys.argv[1]), sys.argv[2], sys.argv[3], sys.argv[4]
addrs = socket.inet_aton("203.0.113.10") + socket.inet_aton("127.0.0.1") + struct.pack(">HH", 12346, port)
pp2 = b"\r\n\r\n\0\r\nQUIT\n\x21\x11" + struct.pack(">H", len(addrs)) + addrs
ctx = ssl.create_default_context(cafile=ca)
ctx.check_hostname = False
ctx.load_cert_chain(cert, key)
try:
    with socket.create_connection(("127.0.0.1", port), timeout=5) as raw:
        raw.sendall(pp2)
        with ctx.wrap_socket(raw, server_hostname="mtls.d.test") as tls:
            tls.sendall(b"GET / HTTP/1.1\r\nHost: mtls.d.test\r\nConnection: close\r\n\r\n")
            data = tls.recv(4096)
            print("unexpected:" + data.decode(errors="replace"), end="")
except (ssl.SSLError, OSError):
    print("rejected", end="")
PY
  )"

  # 3b. Pre-TLS deny_ips closes connection before ServerHello
  expect "pre-TLS deny_ips closes connection without ServerHello" eof_no_server_hello "$(
    python3 - "$mtls_srv" <<'PY'
import socket, struct, sys

port = int(sys.argv[1])
addrs = socket.inet_aton("198.51.100.9") + socket.inet_aton("127.0.0.1") + struct.pack(">HH", 22222, port)
pp2 = b"\r\n\r\n\0\r\nQUIT\n\x21\x11" + struct.pack(">H", len(addrs)) + addrs
# Minimal TLS 1.2 ClientHello record header + body
client_hello = bytes.fromhex("160301002f0100002b0303" + "00"*32 + "000002002f01000000")
with socket.create_connection(("127.0.0.1", port), timeout=5) as s:
    s.sendall(pp2 + client_hello)
    try:
        data = s.recv(1024)
    except ConnectionResetError:
        data = b""
if not data:
    print("eof_no_server_hello", end="")
else:
    print(f"unexpected:{data[:16].hex()}", end="")
PY
  )"
}

# ---------------------------------------------------------------------------
# v017: v0.17.0 feature coverage across routing (match_methods & tie-break),
# Admin/MCP optimistic concurrency, cache bypass_range + Cache Slice, AI Gateway
# (weighted $ENV: credential_pool + token_quota + {:llm_*_tokens}), UDP stream
# + tcp/http port sharing + udp:// & "none" health checks, isolated event rings
# + static upstream refresh + OTLP hot-reload, and per-SNI mTLS 421 + CRL reload.
case_v017() {
  local http_proxy=$((PORT_BASE + 120)) https_proxy=$((PORT_BASE + 121)) admin=$((PORT_BASE + 122))
  local udp_pp2=$((PORT_BASE + 123)) dead_stream=$((PORT_BASE + 124)) origin=$((PORT_BASE + 125))
  local slow_be=$((PORT_BASE + 126)) fast_be=$((PORT_BASE + 127)) refresh_b2=$((PORT_BASE + 128))
  local udp_pure=$((PORT_BASE + 129)) udp_hc1=$((PORT_BASE + 130)) udp_hc2=$((PORT_BASE + 131))
  local dead_port=$((PORT_BASE + 132))
  local tok="v17-rw-tok" tok_sha tls_backend features v17_pid etag etag2 code

  tok_sha=$(printf '%s' "$tok" | python3 -c 'import hashlib,sys; print(hashlib.sha256(sys.stdin.buffer.read()).hexdigest())')
  if "$BIN" --version 2>&1 | grep -q 'tls=rustls'; then
    tls_backend=rustls
  else
    tls_backend=openssl
  fi

  cat >"$DIR/v17_origin.py" <<'PY'
import hashlib, os, sys, threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

PORT = int(sys.argv[1])
DIR = sys.argv[2]
SLICE_PAYLOAD = (b"0123456789" * 350)[:3500]
LOCK = threading.Lock()

def append_line(path, line):
    with LOCK:
        with open(path, "a") as f:
            f.write(line + "\n")

class Handler(BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"
    def log_message(self, *args):
        pass
    def _read_body(self):
        n = int(self.headers.get("Content-Length", "0") or "0")
        return self.rfile.read(n) if n > 0 else b""
    def _send_bytes(self, code, data, ctype="text/plain", extra=None, send_body=True):
        self.send_response(code)
        self.send_header("Content-Type", ctype)
        self.send_header("Content-Length", str(len(data)))
        if extra:
            for k, v in extra:
                self.send_header(k, v)
        self.end_headers()
        if send_body and data:
            self.wfile.write(data)
    def _serve_slice(self, head_only):
        rng = self.headers.get("Range", "")
        append_line(os.path.join(DIR, "slice_origin.log"), f"{self.command} {self.path} range={rng}")
        extra = [
            ("ETag", '"v17-slice-1"'),
            ("Cache-Control", "public, max-age=60"),
            ("Accept-Ranges", "bytes"),
        ]
        if rng.startswith("bytes="):
            part = rng[6:].split(",", 1)[0]
            s_str, e_str = part.split("-", 1)
            start = int(s_str) if s_str else 0
            end = int(e_str) if e_str else len(SLICE_PAYLOAD) - 1
            end = min(end, len(SLICE_PAYLOAD) - 1)
            if start > end or start >= len(SLICE_PAYLOAD):
                self._send_bytes(416, b"", extra=[("Content-Range", f"bytes */{len(SLICE_PAYLOAD)}")], send_body=False)
                return
            chunk = SLICE_PAYLOAD[start:end + 1]
            extra.append(("Content-Range", f"bytes {start}-{end}/{len(SLICE_PAYLOAD)}"))
            self._send_bytes(206, chunk, "application/octet-stream", extra, send_body=not head_only)
        else:
            self._send_bytes(200, SLICE_PAYLOAD, "application/octet-stream", extra, send_body=not head_only)
    def do_HEAD(self):
        if self.path.startswith("/slice/") or self.path.startswith("/bypass-range/"):
            self._serve_slice(head_only=True)
            return
        route = self.headers.get("x-route", "")
        self._send_bytes(200, b"", extra=[("X-Matched-Route", route)], send_body=False)
    def do_GET(self):
        if self.path.startswith("/slice/") or self.path.startswith("/bypass-range/"):
            self._serve_slice(head_only=False)
            return
        route = self.headers.get("x-route", "")
        body = f"{self.command}:{self.path}:{route}\n".encode()
        self._send_bytes(200, body, extra=[("X-Matched-Route", route)])
    def do_POST(self):
        body = self._read_body()
        if self.path == "/v1/traces":
            append_line(os.path.join(DIR, "otlp.log"), f"POST {self.path} len={len(body)}")
            self._send_bytes(200, b"{}", "application/json")
            return
        if self.path == "/llm":
            auth = self.headers.get("Authorization", "")
            append_line(os.path.join(DIR, "llm_origin.log"), f"auth={auth} len={len(body)}")
            if auth == "Bearer sk-bad-v17":
                self._send_bytes(429, b'{"error":"rate_limited"}', "application/json")
                return
            if auth != "Bearer sk-good-v17":
                self._send_bytes(401, b'{"error":"bad_key"}', "application/json")
                return
            chunks = [
                b'data: {"id":"v17","choices":[{"delta":{"content":"hello"}}]}\n\n',
                b'data: {"us',
                b'age":{"prompt_tokens":20,"completion_tokens":40,"total_tokens":60}}\n\n',
                b'data: [DONE]\n\n',
            ]
            self.send_response(200)
            self.send_header("Content-Type", "text/event-stream")
            self.send_header("Content-Length", str(sum(len(c) for c in chunks)))
            self.end_headers()
            for c in chunks:
                self.wfile.write(c)
                self.wfile.flush()
            return
        route = self.headers.get("x-route", "")
        self._send_bytes(200, f"POST:{self.path}:{route}\n".encode(), extra=[("X-Matched-Route", route)])

class ReuseServer(ThreadingHTTPServer):
    allow_reuse_address = True

ReuseServer(("127.0.0.1", PORT), Handler).serve_forever()
PY

  cat >"$DIR/slow_be.py" <<'PY'
import sys, time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

class Handler(BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"
    def log_message(self, *args):
        pass
    def do_GET(self):
        if self.path == "/outlier":
            time.sleep(0.25)
            body = b"slow-be"
        else:
            body = b"slow-fast"
        self.send_response(200)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

class ReuseServer(ThreadingHTTPServer):
    allow_reuse_address = True

ReuseServer(("127.0.0.1", int(sys.argv[1])), Handler).serve_forever()
PY

  cat >"$DIR/udp_srv.py" <<'PY'
import os, socket, struct, sys

port, mode, down_flag = int(sys.argv[1]), sys.argv[2], sys.argv[3]
SIG = b"\r\n\r\n\0\r\nQUIT\n"
sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
sock.bind(("127.0.0.1", port))
while True:
    data, addr = sock.recvfrom(65535)
    if data == b"PING":
        if down_flag and os.path.exists(down_flag):
            continue
        sock.sendto(b"PONG", addr)
        continue
    if mode == "pure":
        sock.sendto(b"PURE:" + data, addr)
    else:
        if len(data) >= 16 and data[:12] == SIG and data[12] == 0x21 and data[13] == 0x12:
            alen = struct.unpack(">H", data[14:16])[0]
            src_ip = socket.inet_ntop(socket.AF_INET, data[16:20])
            payload = data[16 + alen:]
            sock.sendto(f"{mode}:pp2={src_ip}:".encode() + payload, addr)
        else:
            sock.sendto(f"{mode}:raw:".encode() + data, addr)
PY

  : >"$DIR/slice_origin.log"
  : >"$DIR/llm_origin.log"
  : >"$DIR/otlp.log"
  run_bg "$DIR/origin.out" python3 "$DIR/v17_origin.py" "$origin" "$DIR"
  run_bg "$DIR/slow_be.out" python3 "$DIR/slow_be.py" "$slow_be"
  backend "$fast_be" fast_be
  backend "$refresh_b2" refresh_b2
  run_bg "$DIR/udp_pure.out" python3 "$DIR/udp_srv.py" "$udp_pure" pure ""
  run_bg "$DIR/udp_hc1.out" python3 "$DIR/udp_srv.py" "$udp_hc1" HC1 "$DIR/hc1.down"
  run_bg "$DIR/udp_hc2.out" python3 "$DIR/udp_srv.py" "$udp_hc2" HC2 ""

  wait_port "$origin" || fail "v17 origin listens on $origin"
  wait_port "$slow_be" || fail "slow backend listens on $slow_be"

  # TLS CA, pub/sec server certs, valid client cert, empty initial CRL, revoked CRL.
  mkdir -p "$DIR/ca/newcerts"
  : >"$DIR/ca/index.txt"
  printf '01\n' >"$DIR/ca/serial"
  printf '01\n' >"$DIR/ca/crlnumber"
  cat >"$DIR/ca/ca.cnf" <<EOT
[ req ]
distinguished_name = req_dn
x509_extensions = v3_ca
[ req_dn ]
[ ca ]
default_ca = CA_default
[ CA_default ]
dir = $DIR/ca
database = \$dir/index.txt
new_certs_dir = \$dir/newcerts
certificate = \$dir/ca.crt
private_key = \$dir/ca.key
serial = \$dir/serial
crlnumber = \$dir/crlnumber
default_md = sha256
default_days = 2
default_crl_days = 2
policy = policy_any
x509_extensions = usr_cert
[ policy_any ]
commonName = supplied
[ v3_ca ]
subjectKeyIdentifier = hash
basicConstraints = critical, CA:true
keyUsage = critical, digitalSignature, cRLSign, keyCertSign
[ usr_cert ]
basicConstraints = CA:FALSE
subjectKeyIdentifier = hash
authorityKeyIdentifier = keyid,issuer
keyUsage = digitalSignature, keyEncipherment
[ pub_cert ]
basicConstraints = CA:FALSE
subjectKeyIdentifier = hash
authorityKeyIdentifier = keyid,issuer
keyUsage = digitalSignature, keyEncipherment
subjectAltName = DNS:pub.v17.test
[ sec_cert ]
basicConstraints = CA:FALSE
subjectKeyIdentifier = hash
authorityKeyIdentifier = keyid,issuer
keyUsage = digitalSignature, keyEncipherment
subjectAltName = DNS:sec.v17.test
EOT

  openssl req -x509 -newkey rsa:2048 -nodes -days 2 \
    -keyout "$DIR/ca/ca.key" -out "$DIR/ca/ca.crt" \
    -subj "/CN=Pingap-V17-CA" -config "$DIR/ca/ca.cnf" -extensions v3_ca 2>/dev/null
  openssl req -newkey rsa:2048 -nodes -keyout "$DIR/ca/pub.key" \
    -out "$DIR/ca/pub.csr" -subj "/CN=pub.v17.test" 2>/dev/null
  openssl ca -batch -config "$DIR/ca/ca.cnf" -extensions pub_cert \
    -in "$DIR/ca/pub.csr" -out "$DIR/ca/pub.crt" 2>/dev/null
  openssl req -newkey rsa:2048 -nodes -keyout "$DIR/ca/sec.key" \
    -out "$DIR/ca/sec.csr" -subj "/CN=sec.v17.test" 2>/dev/null
  openssl ca -batch -config "$DIR/ca/ca.cnf" -extensions sec_cert \
    -in "$DIR/ca/sec.csr" -out "$DIR/ca/sec.crt" 2>/dev/null
  openssl req -newkey rsa:2048 -nodes -keyout "$DIR/ca/valid.key" \
    -out "$DIR/ca/valid.csr" -subj "/CN=client-v17" 2>/dev/null
  openssl ca -batch -config "$DIR/ca/ca.cnf" \
    -in "$DIR/ca/valid.csr" -out "$DIR/ca/valid.crt" 2>/dev/null
  openssl ca -batch -config "$DIR/ca/ca.cnf" -gencrl -out "$DIR/ca/crl_empty.pem" 2>/dev/null
  cp "$DIR/ca/crl_empty.pem" "$DIR/ca/ca.crl.pem"
  openssl ca -batch -config "$DIR/ca/ca.cnf" -revoke "$DIR/ca/valid.crt" 2>/dev/null
  openssl ca -batch -config "$DIR/ca/ca.cnf" -gencrl -out "$DIR/ca/crl_revoked.pem" 2>/dev/null

  export E2E_LLM_BAD="sk-bad-v17"
  export E2E_LLM_GOOD="sk-good-v17"

  basic_conf "$DIR/c"
  cat >"$DIR/c/upstreams.toml" <<EOT
[upstreams.origin_up]
addrs = ["127.0.0.1:$origin"]

[upstreams.slow_pair]
addrs = ["127.0.0.1:$slow_be 1", "127.0.0.1:$fast_be 1"]
backend_slow_threshold = "80ms"
circuit_break_max_consecutive_failures = 2
circuit_break_open_duration = "30s"

[upstreams.refresh_up]
addrs = ["127.0.0.1:$dead_port", "127.0.0.1:$fast_be"]
health_check = "http://refresh.test/health?check_frequency=200ms&unhealthy=1&healthy=1"

[upstreams.dead_tcp_up]
addrs = ["127.0.0.1:$dead_port"]

[upstreams.udp_pure_up]
addrs = ["127.0.0.1:$udp_pure"]

[upstreams.udp_hc_up]
addrs = ["127.0.0.1:$udp_hc1", "127.0.0.1:$udp_hc2"]
health_check = "udp://127.0.0.1/check?send=PING&expect=PONG&check_frequency=200ms&read_timeout=100ms&unhealthy=2&healthy=1"
EOT
  cat >"$DIR/c/plugins.toml" <<EOT
[plugins.cache_br]
category = "cache"
directory = "$DIR/cache-br"
default_ttl = "60s"
bypass_range = true

[plugins.cache_slice]
category = "cache"
directory = "$DIR/cache-slice"
default_ttl = "60s"
slice_size = "1KB"
purge_ip_list = ["127.0.0.1"]

[plugins.v17_cred_pool]
category = "credential_pool"
credentials = ["\$ENV:E2E_LLM_BAD 100", "\$ENV:E2E_LLM_GOOD 1"]
mode = "round_robin"
target = "header"
header = "Authorization"
prefix = "Bearer "
cooldown = "30s"
cooldown_status_codes = ["429", "401", "403"]

[plugins.v17_token_quota]
category = "token_quota"
tag = "header"
key = "x-tenant"
max = 50
interval = "1m"
headers = true
missing_key = "pass"
EOT
  cat >"$DIR/c/locations.toml" <<'EOT'
[locations.items_any]
upstream = "origin_up"
path = "/items"
proxy_set_headers = ["x-route:any"]

[locations.items_read]
upstream = "origin_up"
path = "/items"
match_methods = ["GET", "HEAD"]
proxy_set_headers = ["x-route:read"]

[locations.items_canary]
upstream = "origin_up"
path = "/items"
match_methods = ["GET"]
match_headers = ["x-canary:1"]
proxy_set_headers = ["x-route:canary"]

[locations.bypass_loc]
upstream = "origin_up"
path = "/bypass-range/"
plugins = ["cache_br"]

[locations.slice_loc]
upstream = "origin_up"
path = "/slice/"
plugins = ["cache_slice"]

[locations.llm_loc]
upstream = "origin_up"
path = "/llm"
plugins = ["v17_cred_pool", "v17_token_quota"]

[locations.slow_loc]
upstream = "slow_pair"
path = "/outlier"

[locations.refresh_loc]
upstream = "refresh_up"
path = "/refresh"

[locations.metrics_route]
upstream = "origin_up"
path = "/metrics"

[locations.tls_root]
upstream = "origin_up"
path = "/"
EOT
  cat >"$DIR/c/certificates.toml" <<EOT
[certificates.pub]
domains = "pub.v17.test"
tls_cert = "$DIR/ca/pub.crt"
tls_key = "$DIR/ca/pub.key"
is_default = true
EOT
  if [ "$tls_backend" = rustls ]; then
    cat >"$DIR/c/servers.toml" <<EOT
[servers.main]
addr = "127.0.0.1:$http_proxy"
locations = ["items_any", "items_read", "items_canary", "bypass_loc", "slice_loc", "llm_loc", "slow_loc", "refresh_loc", "metrics_route"]
access_log = "{\"path\":\"{path}\",\"llm_prompt\":{:llm_prompt_tokens},\"llm_completion\":{:llm_completion_tokens},\"llm_total\":{:llm_total_tokens}}"

[servers.tls_srv]
addr = "127.0.0.1:$https_proxy"
global_certificates = true
tls_client_ca = "$DIR/ca/ca.crt"
tls_client_crl = "$DIR/ca/ca.crl.pem"
tls_client_auth = "require"
locations = ["tls_root"]
EOT
  else
    cat >"$DIR/c/servers.toml" <<EOT
[servers.main]
addr = "127.0.0.1:$http_proxy"
locations = ["items_any", "items_read", "items_canary", "bypass_loc", "slice_loc", "llm_loc", "slow_loc", "refresh_loc", "metrics_route"]
access_log = "{\"path\":\"{path}\",\"llm_prompt\":{:llm_prompt_tokens},\"llm_completion\":{:llm_completion_tokens},\"llm_total\":{:llm_total_tokens}}"

[servers.tls_srv]
addr = "127.0.0.1:$https_proxy"
global_certificates = true
locations = ["tls_root"]
EOT
  fi
  cat >"$DIR/c/streams.toml" <<EOT
[streams.udp_shared]
addr = "127.0.0.1:$http_proxy"
protocol = "udp"
upstream = "udp_pure_up"
udp_responses = 1
idle_timeout = "5s"

[streams.udp_pp2]
addr = "127.0.0.1:$udp_pp2"
protocol = "udp"
upstream = "udp_hc_up"
udp_responses = 1
send_proxy_protocol = "v2"
idle_timeout = "5s"

[streams.dead_tcp]
addr = "127.0.0.1:$dead_stream"
upstream = "dead_tcp_up"
idle_timeout = "2s"
EOT

  pingap "$DIR/pingap.log" -c "$DIR/c" --autoreload \
    --admin "127.0.0.1:$admin/?token=ci:$tok_sha&enable_mcp=true"
  v17_pid=$LAST_PID
  wait_port "$http_proxy" || fail "v17 http proxy listens on $http_proxy"
  wait_port "$https_proxy" || fail "v17 https proxy listens on $https_proxy"
  wait_port "$admin" || fail "v17 admin listens on $admin"
  wait_port "$dead_stream" || fail "v17 dead stream listens on $dead_stream"

  features=$(body -H "Authorization: Bearer $tok" "http://127.0.0.1:$admin/api/basic" |
    python3 -c 'import json,sys; print(" ".join(json.load(sys.stdin)["features"]))' 2>/dev/null)

  # 1. match_methods & equal-weight predicate tie-breaking
  expect "GET /items + x-canary matches 2-predicate canary route" "canary" \
    "$(curl -s -m 8 -D "$DIR/r.h" -o /dev/null -H "x-canary: 1" "http://127.0.0.1:$http_proxy/items" && grep -i '^x-matched-route:' "$DIR/r.h" | tr -d '\r' | awk '{print $2}')"
  expect "GET /items matches 1-predicate match_methods route" "read" \
    "$(curl -s -m 8 -D "$DIR/r.h" -o /dev/null "http://127.0.0.1:$http_proxy/items" && grep -i '^x-matched-route:' "$DIR/r.h" | tr -d '\r' | awk '{print $2}')"
  expect "HEAD /items matches match_methods route" "200 read" \
    "$(curl -s -m 8 -I -D "$DIR/r.h" -o /dev/null -w '%{http_code}' "http://127.0.0.1:$http_proxy/items") $(grep -i '^x-matched-route:' "$DIR/r.h" | tr -d '\r' | awk '{print $2}')"
  expect "POST /items falls through to unconditional route" "any" \
    "$(curl -s -m 8 -D "$DIR/r.h" -o /dev/null -X POST -d 'x' "http://127.0.0.1:$http_proxy/items" && grep -i '^x-matched-route:' "$DIR/r.h" | tr -d '\r' | awk '{print $2}')"

  # 2. Admin API & MCP optimistic concurrency
  expect "Admin GET entry ETag matches /api/configs digest" ok "$(
    python3 - "$admin" "$tok" <<'PY'
import json, urllib.request, sys
port, tok = sys.argv[1], sys.argv[2]
hdrs = {"Authorization": f"Bearer {tok}"}
cfgs = json.loads(urllib.request.urlopen(urllib.request.Request(f"http://127.0.0.1:{port}/api/configs", headers=hdrs)).read())
req = urllib.request.Request(f"http://127.0.0.1:{port}/api/configs/upstream/origin_up", headers=hdrs)
with urllib.request.urlopen(req) as resp:
    etag = resp.headers.get("ETag", "").strip('"')
assert etag and etag == cfgs["digests"]["upstreams"]["origin_up"], (etag, cfgs.get("digests"))
print("ok")
PY
  )"
  expect "If-None-Match: * on existing upstream returns 409" 409 \
    "$(status -X POST -H 'Content-Type: application/json' -H "Authorization: Bearer $tok" -H 'If-None-Match: *' \
      -d "{\"addrs\":[\"127.0.0.1:$origin\"]}" "http://127.0.0.1:$admin/api/configs/upstream/origin_up")"
  code=$(curl -s -m 8 -D "$DIR/cas1.h" -o /dev/null -w '%{http_code}' -X POST \
    -H 'Content-Type: application/json' -H "Authorization: Bearer $tok" -H 'If-None-Match: *' \
    -d "{\"addrs\":[\"127.0.0.1:$fast_be\"]}" "http://127.0.0.1:$admin/api/configs/upstream/cas_up")
  etag=$(grep -i '^etag:' "$DIR/cas1.h" | tr -d '\r"' | awk '{print $2}')
  expect "If-None-Match: * creates cas_up with 204 and ETag" "204 yes" \
    "$code $([ -n "$etag" ] && echo yes || echo no)"
  code=$(curl -s -m 8 -D "$DIR/cas2.h" -o /dev/null -w '%{http_code}' -X POST \
    -H 'Content-Type: application/json' -H "Authorization: Bearer $tok" -H "If-Match: \"$etag\"" \
    -d "{\"addrs\":[\"127.0.0.1:$fast_be\"],\"remark\":\"updated\"}" "http://127.0.0.1:$admin/api/configs/upstream/cas_up")
  etag2=$(grep -i '^etag:' "$DIR/cas2.h" | tr -d '\r"' | awk '{print $2}')
  expect "If-Match matching digest updates cas_up" "204 yes" \
    "$code $([ -n "$etag2" ] && [ "$etag2" != "$etag" ] && echo yes || echo no)"
  expect "stale If-Match on ?dry_run=1 returns 409" 409 \
    "$(status -X POST -H 'Content-Type: application/json' -H "Authorization: Bearer $tok" -H "If-Match: \"$etag\"" \
      -d "{\"addrs\":[\"127.0.0.1:$fast_be\"]}" "http://127.0.0.1:$admin/api/configs/upstream/cas_up?dry_run=1")"
  expect "DELETE cas_up with stale If-Match returns 409" 409 \
    "$(status -X DELETE -H "Authorization: Bearer $tok" -H "If-Match: \"$etag\"" \
      "http://127.0.0.1:$admin/api/configs/upstream/cas_up")"
  expect "DELETE cas_up with current If-Match returns 204" 204 \
    "$(status -X DELETE -H "Authorization: Bearer $tok" -H "If-Match: \"$etag2\"" \
      "http://127.0.0.1:$admin/api/configs/upstream/cas_up")"
  expect "MCP include_digests & stale expected_digest conflict" ok "$(
    python3 - "$admin" "$tok" "$origin" <<'PY'
import json, urllib.request, sys
port, tok, origin = sys.argv[1], sys.argv[2], sys.argv[3]
def mcp(name, args):
    req = urllib.request.Request(
        f"http://127.0.0.1:{port}/api/mcp",
        data=json.dumps({"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":name,"arguments":args}}).encode(),
        headers={"Content-Type":"application/json","Authorization":f"Bearer {tok}"},
    )
    return json.loads(urllib.request.urlopen(req, timeout=8).read())
got = json.loads(mcp("get_config", {"category":"upstream","name":"origin_up","include_digests":True})["result"]["content"][0]["text"])
assert got["exists"] and len(got["digest"]) == 64, got
conflict = mcp("upsert_config", {"category":"upstream","name":"origin_up","config":{"addrs":[f"127.0.0.1:{origin}"]},"expected_digest":"0"*64})
assert conflict["result"]["isError"] is True and '"code": "conflict"' in conflict["result"]["content"][0]["text"], conflict
print("ok")
PY
  )"

  # 3. bypass_range + Cache Slice + cold HEAD -> plain GET
  expect "bypass_range: full GET caches (miss -> hit)" "miss hit" "$(
    s1=$(curl -s -m 8 -D "$DIR/h1" -o /dev/null "http://127.0.0.1:$http_proxy/bypass-range/a" && grep -i '^x-cache-status:' "$DIR/h1" | tr -d '\r' | awk '{print $2}')
    s2=$(curl -s -m 8 -D "$DIR/h2" -o /dev/null "http://127.0.0.1:$http_proxy/bypass-range/a" && grep -i '^x-cache-status:' "$DIR/h2" | tr -d '\r' | awk '{print $2}')
    echo "$s1 $s2"
  )"
  expect "bypass_range: Range request returns 206 uncached" 206 \
    "$(status -H "Range: bytes=0-15" "http://127.0.0.1:$http_proxy/bypass-range/a")"
  expect "cache slice: unaligned Range stitches 2001 bytes from 1KB aligned slices" ok "$(
    python3 - "$http_proxy" "$DIR/slice_origin.log" <<'PY'
import urllib.request, sys
proxy, log_path = sys.argv[1], sys.argv[2]
expected = (b"0123456789" * 350)[500:2501]
req = urllib.request.Request(f"http://127.0.0.1:{proxy}/slice/big.bin", headers={"Range": "bytes=500-2500"})
with urllib.request.urlopen(req, timeout=8) as resp:
    body = resp.read()
    assert resp.status == 206 and resp.headers.get("Content-Range") == "bytes 500-2500/3500", (resp.status, dict(resp.headers))
    assert body == expected, (len(body), len(expected))
lines_after_first = open(log_path).read().splitlines()
assert [l.split("range=", 1)[1] for l in lines_after_first[-3:]] == ["bytes=0-999", "bytes=1000-1999", "bytes=2000-2999"], lines_after_first
# Warm repeat makes 0 origin requests
req2 = urllib.request.Request(f"http://127.0.0.1:{proxy}/slice/big.bin", headers={"Range": "bytes=500-2500"})
with urllib.request.urlopen(req2, timeout=8) as resp2:
    assert resp2.read() == expected
assert len(open(log_path).read().splitlines()) == len(lines_after_first), "expected warm cache hit"
# Cold HEAD followed immediately by plain GET returns full 3500-byte body
req_h = urllib.request.Request(f"http://127.0.0.1:{proxy}/slice/head-get.bin", method="HEAD")
with urllib.request.urlopen(req_h, timeout=8) as rh:
    assert rh.status == 200 and rh.headers.get("Content-Length") == "3500"
with urllib.request.urlopen(f"http://127.0.0.1:{proxy}/slice/head-get.bin", timeout=8) as rg:
    full = rg.read()
    assert rg.status == 200 and len(full) == 3500 and full == (b"0123456789" * 350), len(full)
print("ok")
PY
  )"
  expect "cache slice: PURGE evicts /slice/big.bin slices" "204 yes" "$(
    pcode=$(status -X PURGE "http://127.0.0.1:$http_proxy/slice/big.bin")
    before=$(wc -l <"$DIR/slice_origin.log" | tr -d ' ')
    curl -s -m 8 -o /dev/null -H "Range: bytes=0-100" "http://127.0.0.1:$http_proxy/slice/big.bin"
    after=$(wc -l <"$DIR/slice_origin.log" | tr -d ' ')
    echo "$pcode $([ "$after" -gt "$before" ] && echo yes || echo no)"
  )"

  # 4. AI Gateway weighted $ENV: credential_pool + token_quota + {:llm_*_tokens} access log
  expect "credential_pool replays POST after 429 onto sk-good and cools sk-bad" ok "$(
    python3 - "$http_proxy" "$DIR/llm_origin.log" <<'PY'
import urllib.request, sys
proxy, log_path = sys.argv[1], sys.argv[2]
req = urllib.request.Request(
    f"http://127.0.0.1:{proxy}/llm",
    data=b'{"prompt":"hi"}',
    headers={"x-tenant": "t-a", "Content-Type": "application/json"},
)
with urllib.request.urlopen(req, timeout=8) as resp:
    body = resp.read()
    assert resp.status == 200 and b"data: [DONE]" in body, (resp.status, body)
# 2nd request from tenant t-b must go straight to sk-good (only len=16, no sk-bad hit)
before = len(open(log_path).read().splitlines())
req2 = urllib.request.Request(
    f"http://127.0.0.1:{proxy}/llm",
    data=b'{"prompt":"hi2"}',
    headers={"x-tenant": "t-b", "Content-Type": "application/json"},
)
with urllib.request.urlopen(req2, timeout=8) as resp2:
    assert resp2.status == 200
added = open(log_path).read().splitlines()[before:]
assert len(added) == 1 and "sk-good-v17" in added[0] and "len=16" in added[0], added
print("ok")
PY
  )"
  wait_for 5 grep -q '"llm_total":60' "$DIR/pingap.log"
  expect_match "access log captures {:llm_*_tokens}" '"llm_prompt":20,"llm_completion":40,"llm_total":60' \
    "$(plain <"$DIR/pingap.log" | grep '"llm_total":60' | head -1)"
  code=$(curl -s -m 8 -D "$DIR/tq.h" -o /dev/null -w '%{http_code}' -X POST \
    -H "x-tenant: t-a" -H "Content-Type: application/json" -d '{"prompt":"over"}' \
    "http://127.0.0.1:$http_proxy/llm")
  expect "token_quota rejects over-budget tenant t-a with 429 and X-RateLimit-Remaining: 0" "429 0" \
    "$code $(grep -i '^x-ratelimit-remaining:' "$DIR/tq.h" | tr -d '\r' | awk '{print $2}')"

  # 5. UDP stream proxy + TCP/HTTP port sharing + PROXY v2 DGRAM + active udp:// failover
  expect "UDP stream shares HTTP port and talks to pure-UDP backend (auto health_check=none)" "PURE:hi-udp" "$(
    python3 - "$http_proxy" <<'PY'
import socket, sys
s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
s.settimeout(3)
s.sendto(b"hi-udp", ("127.0.0.1", int(sys.argv[1])))
print(s.recvfrom(4096)[0].decode(), end="")
PY
  )"
  expect "UDP stream sends PROXY protocol v2 DGRAM to udp_hc1" "HC1:pp2=127.0.0.1:hello-pp2" "$(
    python3 - "$udp_pp2" <<'PY'
import socket, sys
s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
s.settimeout(3)
s.sendto(b"hello-pp2", ("127.0.0.1", int(sys.argv[1])))
print(s.recvfrom(4096)[0].decode(), end="")
PY
  )"
  : >"$DIR/hc1.down"
  expect "udp:// health check fails over udp_pp2 stream to HC2" "ok" "$(
    python3 - "$udp_pp2" <<'PY'
import socket, sys, time
port = int(sys.argv[1])
s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
s.settimeout(1)
deadline = time.time() + 6.0
seen = ""
while time.time() < deadline:
    s.sendto(b"after-failover", ("127.0.0.1", port))
    try:
        seen = s.recvfrom(4096)[0].decode()
        if seen.startswith("HC2:"):
            print("ok", end="")
            sys.exit(0)
    except OSError:
        pass
    time.sleep(0.15)
print(f"got:{seen}", end="")
PY
  )"
  expect "GET /api/traffic reports UDP stream counters" ok "$(
    body -H "Authorization: Bearer $tok" "http://127.0.0.1:$admin/api/traffic" |
      python3 -c 'import json,sys; d=json.load(sys.stdin)["streams"]; assert d["udp_shared"]["connections_total"] >= 1 and d["udp_shared"]["tx_bytes"] > 0 and d["udp_shared"]["rx_bytes"] > 0 and d["udp_pp2"]["connections_total"] >= 2 and d["udp_pp2"]["tx_bytes"] > 0 and d["udp_pp2"]["rx_bytes"] > 0, d; print("ok")'
  )"

  # 6. Isolated event rings (slow, stream_error), static upstream refresh, and OTLP hot-reload
  for _ in 1 2 3 4; do
    curl -s -m 8 "http://127.0.0.1:$http_proxy/outlier" >/dev/null
  done
  expect "slow outlier trips to fast_be and emits slow event ring" ok "$(
    python3 - "$admin" "$tok" "$http_proxy" <<'PY'
import json, urllib.request, sys
admin_p, tok, proxy_p = sys.argv[1], sys.argv[2], sys.argv[3]
resp = urllib.request.urlopen(f"http://127.0.0.1:{proxy_p}/outlier", timeout=5).read().decode()
assert "conn=" in resp and "slow-be" not in resp, resp
ev = json.loads(urllib.request.urlopen(urllib.request.Request(
    f"http://127.0.0.1:{admin_p}/api/debug/events?kind=slow",
    headers={"Authorization": f"Bearer {tok}"},
), timeout=5).read())
assert ev.get("events"), ev
print("ok")
PY
  )"
  python3 - "$dead_stream" <<'PY'
import socket, sys
try:
    with socket.create_connection(("127.0.0.1", int(sys.argv[1])), timeout=3) as s:
        s.sendall(b"x")
        s.recv(64)
except OSError:
    pass
PY
  wait_for 5 sh -c "curl -s -m 5 -H 'Authorization: Bearer $tok' 'http://127.0.0.1:$admin/api/debug/events?kind=stream_error' | grep -q 'dead_tcp'"
  expect "stream_error ring records dead_tcp failure" ok "$(
    body -H "Authorization: Bearer $tok" "http://127.0.0.1:$admin/api/debug/events?kind=stream_error" |
      python3 -c 'import json,sys; ev=json.load(sys.stdin).get("events", []); assert any("dead_tcp" in e.get("message", "") for e in ev), ev; print("ok")'
  )"

  # Static upstream in-place add (refresh_b2) while dead_port stays excluded
  sed "s#\"127.0.0.1:$fast_be\"#\"127.0.0.1:$fast_be\", \"127.0.0.1:$refresh_b2\"#" "$DIR/c/upstreams.toml" >"$DIR/up.next"
  mv -f "$DIR/up.next" "$DIR/c/upstreams.toml"
  expect "static upstream in-place refresh adds refresh_b2 while dead_port stays skipped" ok "$(
    python3 - "$http_proxy" "$DIR/refresh_b2.log" <<'PY'
import os, time, urllib.request, sys
proxy, b2_log = sys.argv[1], sys.argv[2]
deadline = time.time() + 12.0
while time.time() < deadline:
    with urllib.request.urlopen(f"http://127.0.0.1:{proxy}/refresh", timeout=5) as r:
        assert r.status == 200
    if os.path.exists(b2_log) and os.path.getsize(b2_log) > 0:
        print("ok", end="")
        sys.exit(0)
    time.sleep(0.2)
print("missing_b2_traffic", end="")
PY
  )"

  if printf ' %s ' "$features" | grep -q ' tracing '; then
    awk -v url="http://127.0.0.1:$origin?protocol=http&sampler=always_on&scheduled_delay=100ms" '
      /^\[servers\.main\]/{print; print "otlp_exporter = \"" url "\""; next}1' "$DIR/c/servers.toml" >"$DIR/srv.next"
    mv -f "$DIR/srv.next" "$DIR/c/servers.toml"
    wait_for 10 grep -q 'opentelemetry init success\|opentelemetry reload success' "$DIR/pingap.log"
    wait_for 10 grep -q 'reload server runtime success' "$DIR/pingap.log"
    curl -s -m 8 "http://127.0.0.1:$http_proxy/items" >/dev/null
    wait_for 6 test -s "$DIR/otlp.log"
    expect_match "hot-reloaded otlp_exporter exports /v1/traces spans" '^POST /v1/traces len=[1-9]' \
      "$(head -1 "$DIR/otlp.log" 2>/dev/null)"
    expect "otlp_exporter hot-reload triggers no restart warning" 0 \
      "$(plain <"$DIR/pingap.log" | grep -c 'takes a restart to apply')"

    # Live pull-mode server.prometheus_metrics hot-reload: enable -> retarget -> disable.
    v17_runtime_reloads() {
      plain <"$DIR/pingap.log" | grep -c 'reload server runtime success'
    }
    v17_reloads_exceeded() {
      [ "$(v17_runtime_reloads)" -gt "$1" ]
    }
    v17_set_prom() {
      python3 - "$DIR/c/servers.toml" "$DIR/srv.next" "$1" <<'PY'
import sys

src_path, dst_path, val = sys.argv[1], sys.argv[2], sys.argv[3]
lines = open(src_path).read().splitlines()
out = []
in_main = False
inserted = False
for line in lines:
    if line.strip().startswith("["):
        if in_main and val and not inserted:
            out.append(f'prometheus_metrics = "{val}"')
            inserted = True
        in_main = line.strip() == "[servers.main]"
    if in_main and line.strip().startswith("prometheus_metrics"):
        continue
    out.append(line)
    if in_main and line.strip() == "[servers.main]" and val and not inserted:
        out.append(f'prometheus_metrics = "{val}"')
        inserted = True
with open(dst_path, "w") as f:
    f.write("\n".join(out) + "\n")
PY
      mv -f "$DIR/srv.next" "$DIR/c/servers.toml"
    }

    local v17_prev_reloads metrics_body
    v17_prev_reloads=$(v17_runtime_reloads)
    v17_set_prom "/metrics"
    wait_for 10 v17_reloads_exceeded "$v17_prev_reloads"
    status "http://127.0.0.1:$http_proxy/items" >/dev/null
    metrics_body=$(body "http://127.0.0.1:$http_proxy/metrics")
    expect "pull prometheus_metrics /metrics returns 200" 200 \
      "$(status "http://127.0.0.1:$http_proxy/metrics")"
    expect_match "pull prometheus_metrics /metrics serves pingap_http_requests_total" \
      'pingap_http_requests_total' "$metrics_body"

    v17_prev_reloads=$(v17_runtime_reloads)
    v17_set_prom "/_prom"
    wait_for 10 v17_reloads_exceeded "$v17_prev_reloads"
    expect "retargeted prometheus_metrics /_prom returns 200" 200 \
      "$(status "http://127.0.0.1:$http_proxy/_prom")"
    expect_match "retargeted prometheus_metrics /_prom serves pingap_http_requests_total" \
      'pingap_http_requests_total' "$(body "http://127.0.0.1:$http_proxy/_prom")"
    expect "old /metrics path routes normally after retarget to /_prom" \
      "200 GET:/metrics:" \
      "$(status "http://127.0.0.1:$http_proxy/metrics") $(body "http://127.0.0.1:$http_proxy/metrics")"

    v17_prev_reloads=$(v17_runtime_reloads)
    v17_set_prom ""
    wait_for 10 v17_reloads_exceeded "$v17_prev_reloads"
    expect "disabled prometheus_metrics stops serving /_prom" 404 \
      "$(status "http://127.0.0.1:$http_proxy/_prom")"
    expect "prometheus_metrics hot-reload triggers no restart warning" 0 \
      "$(plain <"$DIR/pingap.log" | grep -c 'takes a restart to apply')"
  else
    mkdir -p "$DIR/otel_warn" && cp "$DIR"/c/*.toml "$DIR/otel_warn/"
    printf 'otlp_exporter = "http://127.0.0.1:%s?protocol=http"\n' "$origin" >>"$DIR/otel_warn/servers.toml"
    expect_match "without tracing feature otlp_exporter emits build warning on -t" \
      '"otlp_exporter" needs a build with the tracing feature' "$("$BIN" -t -c "$DIR/otel_warn" 2>&1 | plain)"
  fi

  # 7. Per-SNI mTLS hot-reload + HTTP 421 coalescing guard + on-disk CRL reload
  if [ "$tls_backend" = openssl ]; then
    cat >"$DIR/c/certificates.toml" <<EOT
[certificates.pub]
domains = "pub.v17.test"
tls_cert = "$DIR/ca/pub.crt"
tls_key = "$DIR/ca/pub.key"
is_default = true

[certificates.sec]
domains = "sec.v17.test"
tls_cert = "$DIR/ca/sec.crt"
tls_key = "$DIR/ca/sec.key"
tls_client_ca = "$DIR/ca/ca.crt"
tls_client_crl = "$DIR/ca/ca.crl.pem"
tls_client_auth = "require"
EOT
    wait_for 10 grep -q 'reload certificate success' "$DIR/pingap.log"
    expect "per-SNI mTLS pub/sec/421 coalescing guard enforced after hot-reload" ok "$(
      python3 - "$https_proxy" "$DIR/ca/ca.crt" "$DIR/ca/valid.crt" "$DIR/ca/valid.key" <<'PY'
import socket, ssl, sys, time
port, ca, vcert, vkey = int(sys.argv[1]), sys.argv[2], sys.argv[3], sys.argv[4]

def req(sni, host, cert=None, key=None):
    ctx = ssl.create_default_context(cafile=ca)
    ctx.check_hostname = False
    if cert:
        ctx.load_cert_chain(cert, key)
    with socket.create_connection(("127.0.0.1", port), timeout=5) as raw:
        with ctx.wrap_socket(raw, server_hostname=sni) as tls:
            tls.sendall(f"GET / HTTP/1.1\r\nHost: {host}\r\nConnection: close\r\n\r\n".encode())
            return tls.recv(4096).decode(errors="replace").split(" ", 2)[1]

deadline = time.time() + 8.0
while time.time() < deadline:
    try:
        if req("sec.v17.test", "sec.v17.test", vcert, vkey) == "200":
            break
    except Exception:
        pass
    time.sleep(0.2)

assert req("pub.v17.test", "pub.v17.test") == "200"
assert req("sec.v17.test", "sec.v17.test", vcert, vkey) == "200"
assert req("pub.v17.test", "sec.v17.test") == "421", "expected 421 coalescing guard"
try:
    got = req("sec.v17.test", "sec.v17.test")
    raise AssertionError(f"expected handshake rejection without client cert, got {got}")
except (ssl.SSLError, OSError):
    pass
print("ok")
PY
    )"
  else
    mkdir -p "$DIR/bad_rustls" && cp "$DIR"/c/*.toml "$DIR/bad_rustls/"
    printf '\n[certificates.bad]\ndomains = "bad.v17.test"\ntls_cert = "%s/ca/sec.crt"\ntls_key = "%s/ca/sec.key"\ntls_client_ca = "%s/ca/ca.crt"\n' \
      "$DIR" "$DIR" "$DIR" >>"$DIR/bad_rustls/certificates.toml"
    expect_match "rustls rejects per-certificate tls_client_ca on -t" \
      'tls_client_ca|rustls' "$("$BIN" -t -c "$DIR/bad_rustls" 2>&1 | plain)"
    expect "rustls listener mTLS accepts valid.crt and rejects missing client cert" ok "$(
      python3 - "$https_proxy" "$DIR/ca/ca.crt" "$DIR/ca/valid.crt" "$DIR/ca/valid.key" <<'PY'
import socket, ssl, sys
port, ca, vcert, vkey = int(sys.argv[1]), sys.argv[2], sys.argv[3], sys.argv[4]
def req(cert=None, key=None):
    ctx = ssl.create_default_context(cafile=ca)
    ctx.check_hostname = False
    if cert:
        ctx.load_cert_chain(cert, key)
    with socket.create_connection(("127.0.0.1", port), timeout=5) as raw:
        with ctx.wrap_socket(raw, server_hostname="pub.v17.test") as tls:
            tls.sendall(b"GET / HTTP/1.1\r\nHost: pub.v17.test\r\nConnection: close\r\n\r\n")
            return tls.recv(4096).decode(errors="replace").split(" ", 2)[1]
assert req(vcert, vkey) == "200"
try:
    got = req()
    raise AssertionError(f"expected rejection without cert, got {got}")
except (ssl.SSLError, OSError):
    pass
print("ok")
PY
    )"
  fi

  # Rotate CRL on disk without touching TOML and verify valid.crt is rejected on a fresh connection.
  cp "$DIR/ca/crl_revoked.pem" "$DIR/ca/crl.tmp" && mv -f "$DIR/ca/crl.tmp" "$DIR/ca/ca.crl.pem"
  expect "on-disk CRL overwrite revokes valid.crt on fresh handshake ($tls_backend)" ok "$(
    python3 - "$https_proxy" "$DIR/ca/ca.crt" "$DIR/ca/valid.crt" "$DIR/ca/valid.key" "$tls_backend" <<'PY'
import socket, ssl, sys, time
port, ca, vcert, vkey, backend = int(sys.argv[1]), sys.argv[2], sys.argv[3], sys.argv[4], sys.argv[5]
sni = "sec.v17.test" if backend == "openssl" else "pub.v17.test"
deadline = time.time() + 10.0
while time.time() < deadline:
    try:
        ctx = ssl.create_default_context(cafile=ca)
        ctx.check_hostname = False
        ctx.load_cert_chain(vcert, vkey)
        with socket.create_connection(("127.0.0.1", port), timeout=5) as raw:
            with ctx.wrap_socket(raw, server_hostname=sni) as tls:
                tls.sendall(f"GET / HTTP/1.1\r\nHost: {sni}\r\nConnection: close\r\n\r\n".encode())
                data = tls.recv(4096)
                if not data:
                    print("ok", end="")
                    sys.exit(0)
    except (ssl.SSLError, OSError):
        print("ok", end="")
        sys.exit(0)
    time.sleep(0.25)
print("not_revoked", end="")
PY
  )"
  expect "v17 pingap process stayed alive across hot reloads" yes "$(alive "$v17_pid" && echo yes || echo no)"
  unset E2E_LLM_BAD E2E_LLM_GOOD
}

# ---------------------------------------------------------------------------
# v019: post-0.18.0 feature coverage across file+etcd snapshot persistence,
# /api/cache/purge (exact/slice/prefix/tag/ns & memory:// 400), /api/upstreams/status,
# uri_block headers+form+chunked+max_body_bytes+dry_run, http/consul/k8s discovery,
# upstream mTLS CA+client_cert disk hot-reload, upstream host + retry_non_idempotent
# + fallback_on_status, AI Gateway (llm_router + scoped pools + weighted quota +
# ensure_stream_usage + fallback_chars_per_token + Gemini + $llm_model + /api/traffic),
# L4 TCP+UDP fallback_upstream, error_page file:// mtime reload, push metrics, and webp_quality.
case_v019() {
  if ! command -v python3 >/dev/null || ! command -v openssl >/dev/null; then
    skip "python3 and openssl are required for case_v019"
    return
  fi

  local http_proxy=$((PORT_BASE + 400)) admin=$((PORT_BASE + 401))
  local up_a=$((PORT_BASE + 402)) up_b=$((PORT_BASE + 403)) tls_be=$((PORT_BASE + 404))
  local tcp_dead=$((PORT_BASE + 405)) tcp_fb=$((PORT_BASE + 406)) tcp_proxy=$((PORT_BASE + 407))
  local udp_dead=$((PORT_BASE + 408)) udp_fb=$((PORT_BASE + 409)) udp_proxy=$((PORT_BASE + 410))
  local dead_up=$((PORT_BASE + 411))
  local etcd_proxy=$((PORT_BASE + 412)) etcd_admin=$((PORT_BASE + 413))
  local mem_proxy=$((PORT_BASE + 414)) mem_admin=$((PORT_BASE + 415))
  local rw_tok="v19-rw-tok" ro_tok="v19-ro-tok" rw_sha ro_sha
  local v19_pid mock_pid features etcd_pid mem_pid etcd_prefix

  rw_sha=$(printf '%s' "$rw_tok" | python3 -c 'import hashlib,sys; print(hashlib.sha256(sys.stdin.buffer.read()).hexdigest())')
  ro_sha=$(printf '%s' "$ro_tok" | python3 -c 'import hashlib,sys; print(hashlib.sha256(sys.stdin.buffer.read()).hexdigest())')

  v19_url_status_eq() {
    local want=$1
    shift
    [ "$(status "$@")" = "$want" ]
  }
  v19_url_body_eq() {
    local want=$1
    shift
    [ "$(body "$@")" = "$want" ]
  }
  v19_url_body_match() {
    local pat=$1
    shift
    body "$@" | grep -Eq "$pat"
  }

  mkdir -p "$DIR/ca1" "$DIR/ca2" "$DIR/tls" "$DIR/tls_server" "$DIR/fcache" "$DIR/state"

  v19_gen_mtls_bundle() {
    local ca_dir=$1 tag=$2
    cat >"$ca_dir/ca.cnf" <<EOT
[ca]
default_ca = CA_default
[CA_default]
dir = $ca_dir
database = $ca_dir/index.txt
new_certs_dir = $ca_dir
certificate = $ca_dir/ca.crt
serial = $ca_dir/serial
private_key = $ca_dir/ca.key
default_days = 2
default_md = sha256
policy = policy_any
x509_extensions = v3_usr
copy_extensions = copy
[policy_any]
commonName = supplied
[req]
distinguished_name = dn
[dn]
[v3_ca]
basicConstraints = critical, CA:TRUE
subjectKeyIdentifier = hash
authorityKeyIdentifier = keyid:always
keyUsage = critical, keyCertSign, cRLSign
[v3_usr]
basicConstraints = CA:FALSE
keyUsage = digitalSignature, keyEncipherment
extendedKeyUsage = clientAuth
[srv_cert]
basicConstraints = CA:FALSE
keyUsage = digitalSignature, keyEncipherment
extendedKeyUsage = serverAuth
subjectAltName = DNS:mtls-be.v19.test
EOT
    : >"$ca_dir/index.txt"
    echo "1000" >"$ca_dir/serial"
    openssl req -x509 -newkey rsa:2048 -nodes -days 2 \
      -keyout "$ca_dir/ca.key" -out "$ca_dir/ca.crt" \
      -subj "/CN=Pingap-V19-CA-$tag" -config "$ca_dir/ca.cnf" -extensions v3_ca 2>/dev/null
    openssl req -newkey rsa:2048 -nodes -keyout "$ca_dir/server.key" \
      -out "$ca_dir/server.csr" -subj "/CN=mtls-be.v19.test" 2>/dev/null
    openssl ca -batch -config "$ca_dir/ca.cnf" -extensions srv_cert \
      -in "$ca_dir/server.csr" -out "$ca_dir/server.crt" 2>/dev/null
    openssl req -newkey rsa:2048 -nodes -keyout "$ca_dir/client.key" \
      -out "$ca_dir/client.csr" -subj "/CN=client-$tag" 2>/dev/null
    openssl ca -batch -config "$ca_dir/ca.cnf" \
      -in "$ca_dir/client.csr" -out "$ca_dir/client.crt" 2>/dev/null
  }

  v19_gen_mtls_bundle "$DIR/ca1" "v1"
  v19_gen_mtls_bundle "$DIR/ca2" "v2"
  cp "$DIR/ca1/ca.crt" "$DIR/tls_server/ca.pem"
  cp "$DIR/ca1/server.crt" "$DIR/tls_server/server.crt"
  cp "$DIR/ca1/server.key" "$DIR/tls_server/server.key"
  cp "$DIR/ca1/ca.crt" "$DIR/tls/ca.pem"
  cp "$DIR/ca1/client.crt" "$DIR/tls/client.crt"
  cp "$DIR/ca1/client.key" "$DIR/tls/client.key"

  cat >"$DIR/v19_servers.py" <<'PY'
import json, os, socket, ssl, struct, sys, threading, zlib
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

DIR = sys.argv[1]
UP_A = int(sys.argv[2])
UP_B = int(sys.argv[3])
TLS_BE = int(sys.argv[4])
TCP_FB = int(sys.argv[5])
UDP_DEAD = int(sys.argv[6])
UDP_FB = int(sys.argv[7])

LOCK = threading.Lock()
COUNTERS = {}

def inc_counter(name):
    with LOCK:
        COUNTERS[name] = COUNTERS.get(name, 0) + 1
        with open(os.path.join(DIR, "state", "counters.json"), "w") as f:
            json.dump(COUNTERS, f)

def append_line(name, line):
    with LOCK:
        with open(os.path.join(DIR, "state", name), "a") as f:
            f.write(line + "\n")

def make_gradient_png(w=160, h=120):
    raw = bytearray()
    for y in range(h):
        raw.append(0)
        for x in range(w):
            r = (x * 255) // w
            g = (y * 255) // h
            b = ((x + y) * 255) // (w + h)
            raw.extend((r & 0xFF, g & 0xFF, b & 0xFF))
    def chunk(ctype, data):
        c = ctype + data
        return struct.pack(">I", len(data)) + c + struct.pack(">I", zlib.crc32(c) & 0xFFFFFFFF)
    ihdr = struct.pack(">IIBBBBB", w, h, 8, 2, 0, 0, 0)
    return b"\x89PNG\r\n\x1a\n" + chunk(b"IHDR", ihdr) + chunk(b"IDAT", zlib.compress(bytes(raw), 6)) + chunk(b"IEND", b"")

PNG_BYTES = make_gradient_png()
SLICE_DATA = (b"ABCDEFGHIJ" * 150)[:1500]

class HandlerA(BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"
    def log_message(self, *args):
        pass
    def _read_body(self):
        if self.headers.get("Transfer-Encoding", "").lower() == "chunked":
            out = bytearray()
            while True:
                line = self.rfile.readline()
                if not line:
                    break
                size = int(line.strip().split(b";", 1)[0], 16)
                if size == 0:
                    while True:
                        tail = self.rfile.readline()
                        if not tail or tail in (b"\r\n", b"\n"):
                            break
                    break
                out.extend(self.rfile.read(size))
                self.rfile.read(2)
            return bytes(out)
        n = int(self.headers.get("Content-Length", "0") or "0")
        return self.rfile.read(n) if n > 0 else b""
    def _send(self, code, data, ctype="application/json", extra=None):
        self.send_response(code)
        self.send_header("Content-Type", ctype)
        self.send_header("Content-Length", str(len(data)))
        if extra:
            for k, v in extra:
                self.send_header(k, v)
        self.end_headers()
        if data:
            self.wfile.write(data)
    def do_GET(self):
        self._handle()
    def do_POST(self):
        self._handle()
    def _handle(self):
        body = self._read_body()
        path_only = self.path.split("?", 1)[0]
        if path_only == "/discovery/http":
            self._send(200, json.dumps({"backends": [{"addr": f"127.0.0.1:{UP_B}", "weight": 1}]}).encode())
            return
        if path_only == "/v1/health/service/svc-v19":
            self._send(200, json.dumps([{"Service": {"Address": "127.0.0.1", "Port": UP_B}, "Checks": [{"Status": "passing"}]}]).encode())
            return
        if path_only == "/apis/discovery.k8s.io/v1/namespaces/default/endpointslices":
            self._send(200, json.dumps({
                "apiVersion": "discovery.k8s.io/v1",
                "kind": "EndpointSliceList",
                "items": [{
                    "endpoints": [{"addresses": ["127.0.0.1"], "conditions": {"ready": True}}],
                    "ports": [{"name": "http", "port": UP_B}],
                }],
            }).encode())
            return
        if path_only.startswith("/cache-item/a"):
            inc_counter("cache_a")
            self._send(200, f"a-{COUNTERS.get('cache_a', 0)}".encode(), "text/plain",
                       [("Cache-Control", "public, max-age=60"), ("Cache-Tag", "t-alpha, shared")])
            return
        if path_only.startswith("/cache-item/b"):
            inc_counter("cache_b")
            self._send(200, f"b-{COUNTERS.get('cache_b', 0)}".encode(), "text/plain",
                       [("Cache-Control", "public, max-age=60"), ("Cache-Tag", "t-beta, shared")])
            return
        if path_only.startswith("/cache-ns/"):
            inc_counter("cache_ns")
            self._send(200, f"ns-{COUNTERS.get('cache_ns', 0)}".encode(), "text/plain",
                       [("Cache-Control", "public, max-age=60")])
            return
        if path_only.startswith("/mem/"):
            inc_counter("cache_mem")
            self._send(200, f"mem-{COUNTERS.get('cache_mem', 0)}".encode(), "text/plain",
                       [("Cache-Control", "public, max-age=60")])
            return
        if path_only == "/slice-item/bin":
            inc_counter("slice")
            rng = self.headers.get("Range", "")
            extra = [("ETag", '"v19-slice"'), ("Cache-Control", "public, max-age=60"), ("Accept-Ranges", "bytes")]
            if rng.startswith("bytes="):
                s_s, e_s = rng[6:].split("-", 1)
                start = int(s_s) if s_s else 0
                end = min(int(e_s) if e_s else len(SLICE_DATA) - 1, len(SLICE_DATA) - 1)
                chunk = SLICE_DATA[start:end + 1]
                extra.append(("Content-Range", f"bytes {start}-{end}/{len(SLICE_DATA)}"))
                self._send(206, chunk, "application/octet-stream", extra)
            else:
                self._send(200, SLICE_DATA, "application/octet-stream", extra)
            return
        if path_only.endswith("/img.png"):
            self._send(200, PNG_BYTES, "image/png", [("Cache-Control", "no-store")])
            return
        if path_only == "/err503":
            self._send(503, b"upstream-503", "text/plain")
            return
        if path_only.startswith("/metrics/job/"):
            append_line("push_paths.log", path_only)
            self._send(200, b"", "text/plain")
            return
        if path_only.startswith("/v1/chat"):
            key = self.headers.get("X-Up-Key", "")
            ae = self.headers.get("Accept-Encoding")
            doc = json.loads(body.decode()) if body else {}
            append_line("ai_up_a.log", json.dumps({
                "key": key,
                "ae": ae,
                "body": doc,
            }))
            if self.headers.get("X-Force-Status") == "503":
                self._send(503, b'{"err":"force-503"}')
                return
            if key == "sk-pri-bad":
                self._send(429, b'{"err":"rate-limit-key"}')
                return
            if self.headers.get("X-No-Usage") == "1":
                sse = b"data: 12345678\n\ndata: [DONE]\n\n"
            else:
                sse = b'data: {"usage":{"prompt_tokens":2,"completion_tokens":3,"total_tokens":5}}\n\ndata: [DONE]\n\n'
            self._send(200, sse, "text/event-stream", [("Cache-Control", "no-cache")])
            return
        if path_only.startswith("/v1beta/models/"):
            self._send(200, json.dumps({
                "server": "up_a",
                "path": self.path,
                "usageMetadata": {"promptTokenCount": 1, "candidatesTokenCount": 1, "totalTokenCount": 2},
            }).encode())
            return
        if "fail503" in self.path:
            self._send(503, b"primary-503", "text/plain")
            return
        self._send(200, json.dumps({
            "server": "up_a",
            "host": self.headers.get("Host", ""),
            "method": self.command,
            "path": self.path,
            "body": body.decode("utf-8", "replace"),
        }).encode())

class HandlerB(BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"
    def log_message(self, *args):
        pass
    def do_GET(self):
        self._handle()
    def do_POST(self):
        self._handle()
    def _handle(self):
        n = int(self.headers.get("Content-Length", "0") or "0")
        body = self.rfile.read(n) if n > 0 else b""
        payload = json.dumps({
            "server": "up_b",
            "host": self.headers.get("Host", ""),
            "auth": self.headers.get("Authorization", ""),
            "path": self.path,
            "method": self.command,
            "body": body.decode("utf-8", "replace"),
        }).encode()
        self.send_response(200)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(payload)))
        self.end_headers()
        self.wfile.write(payload)

def serve_tls():
    srv = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    srv.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    srv.bind(("127.0.0.1", TLS_BE))
    srv.listen(32)
    def handle_conn(raw_conn):
        try:
            ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
            ctx.load_cert_chain(
                os.path.join(DIR, "tls_server", "server.crt"),
                os.path.join(DIR, "tls_server", "server.key"),
            )
            ctx.load_verify_locations(os.path.join(DIR, "tls_server", "ca.pem"))
            ctx.verify_mode = ssl.CERT_REQUIRED
            with ctx.wrap_socket(raw_conn, server_side=True) as tls:
                peer = tls.getpeercert() or {}
                cn = ""
                for rdn in peer.get("subject", ()):
                    for k, v in rdn:
                        if k == "commonName":
                            cn = v
                buf = b""
                while b"\r\n\r\n" not in buf:
                    ch = tls.recv(1024)
                    if not ch:
                        break
                    buf += ch
                resp_body = cn.encode()
                tls.sendall(
                    f"HTTP/1.1 200 OK\r\nContent-Length: {len(resp_body)}\r\nConnection: close\r\n\r\n".encode()
                    + resp_body
                )
        except Exception:
            try:
                raw_conn.close()
            except Exception:
                pass
    while True:
        conn, _ = srv.accept()
        threading.Thread(target=handle_conn, args=(conn,), daemon=True).start()

def serve_tcp_fb():
    srv = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    srv.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    srv.bind(("127.0.0.1", TCP_FB))
    srv.listen(32)
    while True:
        conn, _ = srv.accept()
        def handle(c):
            with c:
                data = c.recv(4096)
                if data:
                    c.sendall(b"FB-TCP:" + data)
        threading.Thread(target=handle, args=(conn,), daemon=True).start()

def serve_udp():
    dead = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    dead.bind(("127.0.0.1", UDP_DEAD))
    fb = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    fb.bind(("127.0.0.1", UDP_FB))
    def drain_dead():
        while True:
            dead.recvfrom(4096)
    def echo_fb():
        while True:
            data, peer = fb.recvfrom(4096)
            fb.sendto(b"FB-UDP:" + data, peer)
    threading.Thread(target=drain_dead, daemon=True).start()
    threading.Thread(target=echo_fb, daemon=True).start()

for target in (
    lambda: ThreadingHTTPServer(("127.0.0.1", UP_A), HandlerA).serve_forever(),
    lambda: ThreadingHTTPServer(("127.0.0.1", UP_B), HandlerB).serve_forever(),
    serve_tls,
    serve_tcp_fb,
    serve_udp,
):
    threading.Thread(target=target, daemon=True).start()

import time
while True:
    time.sleep(3600)
PY

  run_bg "$DIR/mock.out" python3 "$DIR/v19_servers.py" "$DIR" "$up_a" "$up_b" "$tls_be" "$tcp_fb" "$udp_dead" "$udp_fb"
  mock_pid=${PIDS[${#PIDS[@]} - 1]}
  wait_port "$up_a" || fail "v19 mock up_a listens on $up_a"
  wait_port "$up_b" || fail "v19 mock up_b listens on $up_b"
  wait_port "$tls_be" || fail "v19 mock tls_be listens on $tls_be"
  wait_port "$tcp_fb" || fail "v19 mock tcp_fb listens on $tcp_fb"

  printf '<h1>V1-ERR-{{status}}</h1>' >"$DIR/err503.html"

  basic_conf "$DIR/c"
  cat >>"$DIR/c/basic.toml" <<'CONF'
webhook_secret = "v19-webhook-secret"
CONF

  cat >"$DIR/c/upstreams.toml" <<EOT
[upstreams.up_a]
addrs = ["127.0.0.1:$up_a"]
host = "override-primary.v19.internal"

[upstreams.up_b]
addrs = ["127.0.0.1:$up_b"]
host = "override-backup.v19.internal"

[upstreams.dead_up]
addrs = ["127.0.0.1:$dead_up"]

[upstreams.disc_http]
discovery = "http"
addrs = ["http://127.0.0.1:$up_a/discovery/http"]
update_frequency = "1s"

[upstreams.disc_consul]
discovery = "consul"
addrs = ["http://127.0.0.1:$up_a/v1/health/service/svc-v19?passing=true"]
update_frequency = "1s"

[upstreams.disc_k8s]
discovery = "kubernetes"
addrs = ["http://127.0.0.1:$up_a/apis/discovery.k8s.io/v1/namespaces/default/endpointslices?labelSelector=kubernetes.io%2Fservice-name%3Dsvc-v19"]
update_frequency = "1s"

[upstreams.mtls_up]
addrs = ["127.0.0.1:$tls_be"]
sni = "mtls-be.v19.test"
ca = "$DIR/tls/ca.pem"
client_cert = "$DIR/tls/client.crt"
client_key = "$DIR/tls/client.key"

[upstreams.tcp_dead_up]
addrs = ["127.0.0.1:$tcp_dead"]

[upstreams.tcp_fb_up]
addrs = ["127.0.0.1:$tcp_fb"]

[upstreams.udp_dead_up]
addrs = ["127.0.0.1:$udp_dead"]
health_check = "udp://udp_dead_up?send=PING&expect=PONG&read_timeout=40ms&check_frequency=100ms&failure=1"

[upstreams.udp_fb_up]
addrs = ["127.0.0.1:$udp_fb"]
EOT

  cat >"$DIR/c/plugins.toml" <<EOT
[plugins.cache_plain]
category = "cache"
directory = "$DIR/fcache"
max_age = "60s"

[plugins.cache_ns]
category = "cache"
directory = "$DIR/fcache"
namespace = "ns1"
max_age = "60s"

[plugins.cache_slice]
category = "cache"
directory = "$DIR/fcache"
namespace = "nss"
slice_size = "512B"
max_age = "60s"

[plugins.v19_block]
category = "uri_block"
presets = ["sqli_xss"]
headers = ["x-user-note"]
max_body_bytes = 256

[plugins.v19_block_dry]
category = "uri_block"
presets = ["sqli_xss"]
dry_run = true

[plugins.ai_router]
category = "llm_router"
rules = ["smart-alias -> up_a = real-a-model"]
fallback_models = ["up_b = real-b-model"]

[plugins.pool_pri]
category = "credential_pool"
upstreams = ["up_a"]
header = "X-Up-Key"
prefix = ""
credentials = ["sk-pri-bad", "sk-pri-good"]

[plugins.pool_fb]
category = "credential_pool"
upstreams = ["up_b"]
header = "Authorization"
prefix = "Bearer "
credentials = ["sk-fb-1"]

[plugins.ai_quota]
category = "token_quota"
tag = "header"
key = "x-tenant"
max = 10
headers = true
prompt_weight = 1.0
completion_weight = 2.0
ensure_stream_usage = true
fallback_chars_per_token = 4

[plugins.gem_router]
category = "llm_router"
rules = ["gem-alias -> up_a = gemini-real"]

[plugins.gem_pool]
category = "credential_pool"
upstreams = ["up_a"]
target = "query"
query_param = "key"
credentials = ["gem-k1"]

[plugins.llm_hdr]
category = "response_headers"
step = "response"
set_headers = ["X-LLM-Model:\$llm_model"]

[plugins.v19_err]
category = "error_page"
pages = ["503:file://$DIR/err503.html"]
intercept = true
EOT

  cat >"$DIR/c/locations.toml" <<'EOT'
[locations.cache_item]
upstream = "up_a"
path = "/cache-item/"
plugins = ["cache_plain"]
priority = 10

[locations.cache_ns]
upstream = "up_a"
path = "/cache-ns/"
plugins = ["cache_ns"]
priority = 10

[locations.cache_slice]
upstream = "up_a"
path = "/slice-item/"
plugins = ["cache_slice"]
priority = 10

[locations.block]
upstream = "up_a"
path = "/block/"
plugins = ["v19_block"]
priority = 10

[locations.block_dry]
upstream = "up_a"
path = "/block-dry/"
plugins = ["v19_block_dry"]
priority = 10

[locations.disc_http]
upstream = "disc_http"
path = "/disc-http/"
priority = 10

[locations.disc_consul]
upstream = "disc_consul"
path = "/disc-consul/"
priority = 10

[locations.disc_k8s]
upstream = "disc_k8s"
path = "/disc-k8s/"
priority = 10

[locations.mtls_check]
upstream = "mtls_up"
path = "/mtls-check"
priority = 10

[locations.host_retry]
upstream = "up_a"
fallback_upstream = "up_b"
path = "/host-retry/"
max_retries = 0
retry_status_codes = "503"
retry_non_idempotent = true
fallback_on_status = true
priority = 10

[locations.host_default]
upstream = "up_a"
fallback_upstream = "up_b"
path = "/host-default/"
retry_status_codes = "503"
priority = 10

[locations.dead_connect]
upstream = "dead_up"
fallback_upstream = "up_b"
path = "/dead-connect/"
priority = 10

[locations.ai_chat]
upstream = "up_a"
fallback_upstream = "up_b"
path = "/v1/chat"
retry_status_codes = "503"
retry_non_idempotent = true
fallback_on_status = true
plugins = ["ai_router", "pool_pri", "pool_fb", "ai_quota", "llm_hdr"]
priority = 10

[locations.gem_chat]
upstream = "up_a"
path = "/v1beta/models/"
plugins = ["gem_router", "gem_pool", "llm_hdr"]
priority = 10

[locations.err_page]
upstream = "up_a"
path = "/err503"
plugins = ["v19_err"]
priority = 10

[locations.fallback]
upstream = "up_a"
path = "/"
priority = 1
EOT

  cat >"$DIR/c/streams.toml" <<EOT
[streams.tcp_fb]
addr = "127.0.0.1:$tcp_proxy"
upstream = "tcp_dead_up"
fallback_upstream = "tcp_fb_up"

[streams.udp_fb]
addr = "127.0.0.1:$udp_proxy"
protocol = "udp"
upstream = "udp_dead_up"
fallback_upstream = "udp_fb_up"
udp_responses = 1
EOT

  cat >"$DIR/c/servers.toml" <<EOT
[servers.main]
addr = "127.0.0.1:$http_proxy"
access_log = "$DIR/access.log?rolling=never&flush_timeout=100ms {method} model={:llm_model} status={status}"
locations = [
  "cache_item", "cache_ns", "cache_slice",
  "block", "block_dry",
  "disc_http", "disc_consul", "disc_k8s",
  "mtls_check",
  "host_retry", "host_default", "dead_connect",
  "ai_chat", "gem_chat", "err_page",
  "fallback",
]
EOT

  pingap "$DIR/pingap.log" -c "$DIR/c" --autoreload \
    --admin "admin:adminpass@127.0.0.1:$admin/?token=rw:$rw_sha&readonly_token=ro:$ro_sha&enable_mcp=true"
  wait_port "$http_proxy" || fail "v19 proxy listens on $http_proxy"
  wait_port "$admin" || fail "v19 admin listens on $admin"
  wait_port "$tcp_proxy" || fail "v19 tcp stream listens on $tcp_proxy"
  v19_pid=${PIDS[${#PIDS[@]} - 1]}

  features=$(body -H "Authorization: Bearer $rw_tok" "http://127.0.0.1:$admin/api/basic" |
    python3 -c 'import json,sys; print(" ".join(json.load(sys.stdin).get("features", [])))')

  # Optional tracing / imageoptim setup without triggering restart keys later:
  # Check /api/basic features; if tracing enabled, turn on pull /metrics first.
  if printf ' %s ' "$features" | grep -q ' tracing '; then
    printf 'prometheus_metrics = "/metrics"\n' >>"$DIR/c/servers.toml"
    wait_for 10 v19_url_status_eq 200 "http://127.0.0.1:$http_proxy/metrics"
  fi

  # 1. File config snapshot persists across restart + RO masks secret
  expect "file snapshot created via POST /api/configs/snapshots" 200 \
    "$(status -X POST -H "Authorization: Bearer $rw_tok" -H 'Content-Type: application/json' \
      -d '{"remark":"file-persist-v19"}' "http://127.0.0.1:$admin/api/configs/snapshots")"
  stop "$v19_pid"
  pingap "$DIR/pingap_r2.log" -c "$DIR/c" --autoreload \
    --admin "admin:adminpass@127.0.0.1:$admin/?token=rw:$rw_sha&readonly_token=ro:$ro_sha&enable_mcp=true"
  wait_port "$http_proxy" || fail "v19 proxy restarts cleanly"
  wait_port "$admin" || fail "v19 admin restarts cleanly"
  wait_port "$tcp_proxy" || fail "v19 tcp stream restarts cleanly"
  v19_pid=${PIDS[${#PIDS[@]} - 1]}
  expect "file snapshot survives restart and RO masks webhook_secret" ok "$(
    body -H "Authorization: Bearer $ro_tok" "http://127.0.0.1:$admin/api/configs/snapshots" |
      python3 -c '
import json, sys
snaps = json.load(sys.stdin)["snapshots"]
assert any(s.get("remark") == "file-persist-v19" for s in snaps), snaps
raw = snaps[0]["toml"]
assert "v19-webhook-secret" not in raw and "crc32:" in raw, raw
print("ok")
'
  )"

  # 1b. Etcd snapshot persistence across restart (with prefix cleanup)
  etcd_prefix="/pingap-e2e-v19-$$-cfg"
  v19_etcd_cleanup() {
    python3 - "$etcd_prefix" <<'PY' >/dev/null 2>&1 || true
import base64, json, sys, urllib.request
p = sys.argv[1]
base = p.rsplit("-cfg", 1)[0]
payload = json.dumps({
    "key": base64.b64encode(base.encode()).decode(),
    "range_end": base64.b64encode((base + "~").encode()).decode(),
}).encode()
req = urllib.request.Request("http://127.0.0.1:2379/v3/kv/deleterange", data=payload, method="POST")
urllib.request.urlopen(req, timeout=3).read()
PY
  }
  if curl -sf http://127.0.0.1:2379/version >/dev/null 2>&1; then
    v19_etcd_cleanup
    basic_conf "$DIR/etcd_seed"
    printf '[upstreams.eu]\naddrs = ["127.0.0.1:%s"]\n' "$up_a" >"$DIR/etcd_seed/upstreams.toml"
    printf '[locations.el]\nupstream = "eu"\npath = "/"\n' >"$DIR/etcd_seed/locations.toml"
    printf '[servers.es]\naddr = "127.0.0.1:%s"\nlocations = ["el"]\n' "$etcd_proxy" >"$DIR/etcd_seed/servers.toml"
    if "$BIN" -c "$DIR/etcd_seed" --sync "etcd://127.0.0.1:2379${etcd_prefix}?timeout=5s" >/dev/null 2>&1; then
      pingap "$DIR/etcd_1.log" -c "etcd://127.0.0.1:2379${etcd_prefix}?timeout=5s" \
        --admin "admin:adminpass@127.0.0.1:$etcd_admin/?token=rw:$rw_sha&readonly_token=ro:$ro_sha"
      wait_port "$etcd_admin" || fail "v19 etcd admin listens on $etcd_admin"
      etcd_pid=${PIDS[${#PIDS[@]} - 1]}
      expect "etcd snapshot created" 200 \
        "$(status -X POST -H "Authorization: Bearer $rw_tok" -H 'Content-Type: application/json' \
          -d '{"remark":"etcd-persist-v19"}' "http://127.0.0.1:$etcd_admin/api/configs/snapshots")"
      stop "$etcd_pid"
      pingap "$DIR/etcd_2.log" -c "etcd://127.0.0.1:2379${etcd_prefix}?timeout=5s" \
        --admin "admin:adminpass@127.0.0.1:$etcd_admin/?token=rw:$rw_sha&readonly_token=ro:$ro_sha"
      wait_port "$etcd_admin" || fail "v19 etcd admin restarts on $etcd_admin"
      etcd_pid=${PIDS[${#PIDS[@]} - 1]}
      expect "etcd snapshot survives restart" ok "$(
        body -H "Authorization: Bearer $ro_tok" "http://127.0.0.1:$etcd_admin/api/configs/snapshots" |
          python3 -c 'import json,sys; s=json.load(sys.stdin)["snapshots"]; assert any(x.get("remark")=="etcd-persist-v19" for x in s), s; print("ok")'
      )"
      stop "$etcd_pid"
      v19_etcd_cleanup
    else
      v19_etcd_cleanup
      fail "sync config to etcd failed"
    fi
  else
    skip "etcd not running on 127.0.0.1:2379"
  fi

  # 2. /api/upstreams/status + MCP/REST /api/cache/purge (exact/slice/prefix/tag/ns & memory:// 400)
  expect "REST and MCP get_upstreams_status list configured upstreams" ok "$(
    python3 - "$admin" "$ro_tok" <<'PY'
import json, sys, urllib.request
port, ro_tok = sys.argv[1], sys.argv[2]
req = urllib.request.Request(f"http://127.0.0.1:{port}/api/upstreams/status", headers={"Authorization": f"Bearer {ro_tok}"})
data = json.loads(urllib.request.urlopen(req, timeout=5).read().decode())
names = {u["name"]: u for u in data["upstreams"]}
assert "up_a" in names and names["up_a"]["total"] >= 1, names
assert "udp_dead_up" in names, names
mcp_req = urllib.request.Request(
    f"http://127.0.0.1:{port}/api/mcp",
    data=json.dumps({"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"get_upstreams_status","arguments":{}}}).encode(),
    method="POST",
    headers={"Content-Type":"application/json","Authorization":f"Bearer {ro_tok}"},
)
mcp_doc = json.loads(urllib.request.urlopen(mcp_req, timeout=5).read().decode())
mcp_up = json.loads(mcp_doc["result"]["content"][0]["text"])
assert any(u["name"] == "up_a" for u in mcp_up["upstreams"]), mcp_up
print("ok")
PY
  )"

  expect "file cache purge exact slice, tag, prefix /*, and namespace" ok "$(
    python3 - "$http_proxy" "$admin" "$rw_tok" "$DIR/fcache" "$DIR/state/counters.json" <<'PY'
import json, sys, urllib.request
proxy, admin, rw_tok, fdir, cnt_path = sys.argv[1], sys.argv[2], sys.argv[3], sys.argv[4], sys.argv[5]
def hit(path, rng=None):
    hdrs = {"Host": "v19.cache.test"}
    if rng:
        hdrs["Range"] = rng
    r = urllib.request.Request(f"http://127.0.0.1:{proxy}{path}", headers=hdrs)
    with urllib.request.urlopen(r, timeout=5) as resp:
        return resp.status, resp.read()
def counters():
    with open(cnt_path) as f:
        return json.load(f)
def mcp_purge(args):
    req = urllib.request.Request(
        f"http://127.0.0.1:{admin}/api/mcp",
        data=json.dumps({"jsonrpc":"2.0","id":2,"method":"tools/call","params":{"name":"purge_cache","arguments":args}}).encode(),
        method="POST",
        headers={"Content-Type":"application/json","Authorization":f"Bearer {rw_tok}"},
    )
    doc = json.loads(urllib.request.urlopen(req, timeout=5).read().decode())
    return json.loads(doc["result"]["content"][0]["text"])
def rest_purge(payload):
    req = urllib.request.Request(
        f"http://127.0.0.1:{admin}/api/cache/purge",
        data=json.dumps(payload).encode(),
        method="POST",
        headers={"Content-Type":"application/json","Authorization":f"Bearer {rw_tok}"},
    )
    with urllib.request.urlopen(req, timeout=5) as resp:
        return resp.status, json.loads(resp.read().decode())

# Warm & verify hit on sliced item
st1, b1 = hit("/slice-item/bin", "bytes=0-511")
st2, b2 = hit("/slice-item/bin", "bytes=512-1023")
assert st1 == 206 and len(b1) == 512 and st2 == 206 and len(b2) == 512
before_slice = counters().get("slice", 0)
hit("/slice-item/bin", "bytes=0-511")
assert counters()["slice"] == before_slice, "expected slice cache hit"
sp_st, sp_res = rest_purge({"directory": fdir, "namespace": "nss", "url": "http://v19.cache.test/slice-item/bin"})
assert sp_st == 200 and sp_res["removed"] >= 1, sp_res
hit("/slice-item/bin", "bytes=0-511")
assert counters()["slice"] > before_slice, "expected origin refetch after exact slice purge"

# Warm /cache-item/a, /cache-item/b, /cache-ns/i
hit("/cache-item/a?v=1")
hit("/cache-item/b")
hit("/cache-ns/i")
c0 = counters()
hit("/cache-item/a?v=1"); hit("/cache-item/b"); hit("/cache-ns/i")
assert counters() == c0, (c0, counters())

# Tag purge via MCP removes a only
tag_res = mcp_purge({"directory": fdir, "tag": "t-alpha"})
assert tag_res["removed"] >= 1, tag_res
hit("/cache-item/a?v=1")
c1 = counters()
assert c1["cache_a"] == c0["cache_a"] + 1 and c1["cache_b"] == c0["cache_b"], (c0, c1)

# Prefix /* purge via REST removes b (while sparing cache-ns under ns1)
pref_st, pref_res = rest_purge({"directory": fdir, "url": "http://v19.cache.test/cache-item/*"})
assert pref_st == 200 and pref_res["removed"] >= 1, pref_res
hit("/cache-item/b")
c2 = counters()
assert c2["cache_b"] == c1["cache_b"] + 1 and c2["cache_ns"] == c1["cache_ns"], (c1, c2)

# Namespace purge via MCP removes cache-ns
ns_res = mcp_purge({"directory": fdir, "namespace": "ns1"})
assert ns_res["removed"] >= 1, ns_res
hit("/cache-ns/i")
c3 = counters()
assert c3["cache_ns"] == c2["cache_ns"] + 1, (c2, c3)
print("ok")
PY
  )"

  # Memory cache exact purge 200 vs namespace 400 in isolated pingap instance
  basic_conf "$DIR/mem_c"
  printf '[upstreams.mu]\naddrs = ["127.0.0.1:%s"]\n' "$up_a" >"$DIR/mem_c/upstreams.toml"
  cat >"$DIR/mem_c/plugins.toml" <<'CONF'
[plugins.mcache]
category = "cache"
directory = "memory://8m"
max_age = "60s"
CONF
  printf '[locations.ml]\nupstream = "mu"\npath = "/mem/"\nplugins = ["mcache"]\n' >"$DIR/mem_c/locations.toml"
  printf '[servers.ms]\naddr = "127.0.0.1:%s"\nlocations = ["ml"]\n' "$mem_proxy" >"$DIR/mem_c/servers.toml"
  pingap "$DIR/mem.log" -c "$DIR/mem_c" --admin "admin:adminpass@127.0.0.1:$mem_admin/?token=rw:$rw_sha"
  wait_port "$mem_proxy" || fail "v19 memory cache proxy listens on $mem_proxy"
  wait_port "$mem_admin" || fail "v19 memory cache admin listens on $mem_admin"
  mem_pid=${PIDS[${#PIDS[@]} - 1]}
  expect "memory:// exact URL purge returns 200 and namespace purge returns 400" ok "$(
    python3 - "$mem_proxy" "$mem_admin" "$rw_tok" "$DIR/state/counters.json" <<'PY'
import json, sys, urllib.error, urllib.request
proxy, admin, rw_tok, cnt_path = sys.argv[1], sys.argv[2], sys.argv[3], sys.argv[4]
def hit():
    req = urllib.request.Request(f"http://127.0.0.1:{proxy}/mem/p1", headers={"Host": "v19.mem.test"})
    with urllib.request.urlopen(req, timeout=5) as r:
        return r.read()
def cnt():
    with open(cnt_path) as f:
        return json.load(f).get("cache_mem", 0)
hit()
c0 = cnt()
hit()
assert cnt() == c0, "expected memory cache hit"
p_ok = urllib.request.Request(
    f"http://127.0.0.1:{admin}/api/cache/purge",
    data=json.dumps({"directory": "memory://8m", "url": "http://v19.mem.test/mem/p1"}).encode(),
    method="POST",
    headers={"Content-Type":"application/json","Authorization":f"Bearer {rw_tok}"},
)
with urllib.request.urlopen(p_ok, timeout=5) as r:
    assert r.status == 200 and json.loads(r.read())["removed"] >= 1
hit()
assert cnt() == c0 + 1, "expected refetch after memory:// purge"
p_bad = urllib.request.Request(
    f"http://127.0.0.1:{admin}/api/cache/purge",
    data=json.dumps({"directory": "memory://8m", "namespace": "ns1"}).encode(),
    method="POST",
    headers={"Content-Type":"application/json","Authorization":f"Bearer {rw_tok}"},
)
try:
    urllib.request.urlopen(p_bad, timeout=5)
    raise AssertionError("expected 400")
except urllib.error.HTTPError as e:
    assert e.code == 400, e.code
print("ok")
PY
  )"
  stop "$mem_pid"

  # 3. uri_block: clean JSON + form +, header block, chunked body block, max_body_bytes, dry_run
  expect "uri_block clean, header, form +, chunked XSS, max_body_bytes cap, and dry_run" ok "$(
    python3 - "$http_proxy" <<'PY'
import http.client, json, sys
port = int(sys.argv[1])
def req(method, path, body=None, headers=None, chunked=False):
    c = http.client.HTTPConnection("127.0.0.1", port, timeout=5)
    hdrs = dict(headers or {})
    if not chunked:
        c.request(method, path, body=body, headers=hdrs)
    else:
        hdrs["Transfer-Encoding"] = "chunked"
        c.putrequest(method, path)
        for k, v in hdrs.items():
            c.putheader(k, v)
        c.endheaders()
        for part in body:
            c.send(f"{len(part):x}\r\n".encode() + part + b"\r\n")
        c.send(b"0\r\n\r\n")
    resp = c.getresponse()
    data = resp.read()
    c.close()
    return resp.status, data

assert req("POST", "/block/items", body=json.dumps({"q": "1\x27+or+\x271\x27=\x271"}).encode(), headers={"Content-Type": "application/json"})[0] == 200
assert req("POST", "/block/form", body=b"q=hello+world", headers={"Content-Type": "application/x-www-form-urlencoded"})[0] == 200
assert req("POST", "/block/form-sqli", body=b"q=1\x27+or+\x271\x27=\x271", headers={"Content-Type": "application/x-www-form-urlencoded"})[0] == 403
assert req("GET", "/block/ok", headers={"X-User-Note": "<script>alert(1)</script>"})[0] == 403
assert req("POST", "/block/chunk", body=[b"msg=", b"<script>alert(", b"1)</script>"], headers={"Content-Type": "text/plain"}, chunked=True)[0] == 403
# Exceeds max_body_bytes=256 cleanly (XSS payload past 256B cutoff)
assert req("POST", "/block/big", body=[b"a" * 270, b"<script>alert(1)</script>"], headers={"Content-Type": "text/plain"}, chunked=True)[0] == 200
# dry_run allows through without blocking
assert req("GET", "/block-dry/?q=%3Cscript%3Ealert(1)%3C%2Fscript%3E")[0] == 200
print("ok")
PY
  )"

  # 4. Native HTTP, Consul, and Kubernetes EndpointSlice discovery
  expect "http, consul, and kubernetes discovery route requests to up_b" ok "$(
    python3 - "$http_proxy" <<'PY'
import json, sys, urllib.request
proxy = sys.argv[1]
for path in ("/disc-http/x", "/disc-consul/x", "/disc-k8s/x"):
    doc = json.loads(urllib.request.urlopen(f"http://127.0.0.1:{proxy}{path}", timeout=5).read().decode())
    assert doc["server"] == "up_b", (path, doc)
print("ok")
PY
  )"

  # 5. On-disk upstream mTLS hot-reload (ca + client_cert + client_key v1 -> v2)
  expect "initial upstream mTLS handshake presents client-v1" "client-v1" \
    "$(body "http://127.0.0.1:$http_proxy/mtls-check")"
  cp "$DIR/ca2/ca.crt" "$DIR/tls_server/ca.pem.tmp" && mv -f "$DIR/tls_server/ca.pem.tmp" "$DIR/tls_server/ca.pem"
  cp "$DIR/ca2/server.crt" "$DIR/tls_server/server.crt.tmp" && mv -f "$DIR/tls_server/server.crt.tmp" "$DIR/tls_server/server.crt"
  cp "$DIR/ca2/server.key" "$DIR/tls_server/server.key.tmp" && mv -f "$DIR/tls_server/server.key.tmp" "$DIR/tls_server/server.key"
  cp "$DIR/ca2/ca.crt" "$DIR/tls/ca.pem.tmp" && cp "$DIR/ca2/client.crt" "$DIR/tls/client.crt.tmp" && cp "$DIR/ca2/client.key" "$DIR/tls/client.key.tmp"
  mv -f "$DIR/tls/ca.pem.tmp" "$DIR/tls/ca.pem"
  mv -f "$DIR/tls/client.crt.tmp" "$DIR/tls/client.crt"
  mv -f "$DIR/tls/client.key.tmp" "$DIR/tls/client.key"
  wait_for 15 v19_url_body_eq "client-v2" "http://127.0.0.1:$http_proxy/mtls-check"
  expect "on-disk upstream mTLS hot-reloads CA and client_cert to client-v2" "client-v2" \
    "$(body "http://127.0.0.1:$http_proxy/mtls-check")"

  # 6. Per-upstream host override, opt-in retry_non_idempotent, and fallback_on_status
  expect "upstream host override, opt-in POST retry/fallback, and pre-connect fallback" ok "$(
    python3 - "$http_proxy" <<'PY'
import json, sys, urllib.error, urllib.request
proxy = sys.argv[1]
r_get = json.loads(urllib.request.urlopen(f"http://127.0.0.1:{proxy}/host-default/ok", timeout=5).read().decode())
assert r_get["host"] == "override-primary.v19.internal", r_get

req_post = urllib.request.Request(f"http://127.0.0.1:{proxy}/host-retry/fail503", data=b"post-body", method="POST")
r_fb = json.loads(urllib.request.urlopen(req_post, timeout=5).read().decode())
assert r_fb["server"] == "up_b" and r_fb["host"] == "override-backup.v19.internal" and r_fb["body"] == "post-body", r_fb

try:
    urllib.request.urlopen(urllib.request.Request(f"http://127.0.0.1:{proxy}/host-default/fail503", data=b"x", method="POST"), timeout=5)
    raise AssertionError("expected 503 when retry_non_idempotent is unset")
except urllib.error.HTTPError as e:
    assert e.code == 503, e.code

r_dead = json.loads(urllib.request.urlopen(urllib.request.Request(f"http://127.0.0.1:{proxy}/dead-connect/x", data=b"d", method="POST"), timeout=5).read().decode())
assert r_dead["server"] == "up_b", r_dead
print("ok")
PY
  )"

  # 7. AI Gateway end-to-end (llm_router + scoped pools + weighted token_quota + llm_model + Gemini + traffic)
  expect 'AI Gateway routes, retries keys, fails over models, enforces weights/fallback estimation, and exposes $llm_model' ok "$(
    python3 - "$http_proxy" "$admin" "$rw_tok" "$DIR/state/ai_up_a.log" <<'PY'
import json, sys, urllib.error, urllib.request
proxy, admin, rw_tok, ai_log = sys.argv[1], sys.argv[2], sys.argv[3], sys.argv[4]
def post(path, payload, extra_hdrs=None):
    hdrs = {"Content-Type": "application/json"}
    if extra_hdrs:
        hdrs.update(extra_hdrs)
    req = urllib.request.Request(f"http://127.0.0.1:{proxy}{path}", data=json.dumps(payload).encode(), method="POST", headers=hdrs)
    with urllib.request.urlopen(req, timeout=8) as r:
        return r.status, {k.lower(): v for k, v in r.headers.items()}, r.read().decode()

# 7a. sk-pri-bad -> 429 cooldown -> retries sk-pri-good -> 200 (2*1 + 3*2 = 8 weighted, rem=2)
st, hdrs, body_txt = post("/v1/chat", {"model": "smart-alias", "stream": True, "messages": []},
                          {"X-Tenant": "t-ai", "Accept-Encoding": "gzip"})
assert st == 200 and '"prompt_tokens":2' in body_txt, (st, body_txt)
assert hdrs.get("x-llm-model") == "smart-alias", hdrs
assert hdrs.get("x-ratelimit-remaining") == "10", hdrs
with open(ai_log) as f:
    entries = [json.loads(line) for line in f if line.strip()]
assert len(entries) >= 2 and entries[-1]["key"] == "sk-pri-good", entries
assert entries[-1]["ae"] is None and entries[-1]["body"]["stream_options"]["include_usage"] is True, entries[-1]
assert entries[-1]["body"]["model"] == "real-a-model", entries[-1]

# 7b. Primary 503 fails over to up_b with pool_fb (Bearer sk-fb-1) and fallback_models (real-b-model)
st_fb, hdrs_fb, body_fb = post("/v1/chat", {"model": "smart-alias", "stream": False, "messages": []},
                               {"X-Tenant": "t-fb", "X-Force-Status": "503"})
doc_fb = json.loads(body_fb)
assert st_fb == 200 and doc_fb["server"] == "up_b" and doc_fb["auth"] == "Bearer sk-fb-1", doc_fb
assert json.loads(doc_fb["body"])["model"] == "real-b-model", doc_fb
assert hdrs_fb.get("x-llm-model") == "smart-alias", hdrs_fb

# 7c. Stream without usage estimates 8 chars / 4 = 2 * completion_weight(2.0) = 4 -> trips 429 on next req
st_no, hdrs_no, _ = post("/v1/chat", {"model": "smart-alias", "stream": True, "messages": []},
                   {"X-Tenant": "t-ai", "X-No-Usage": "1"})
assert st_no == 200 and hdrs_no.get("x-ratelimit-remaining") == "2", hdrs_no
try:
    post("/v1/chat", {"model": "smart-alias", "stream": True, "messages": []}, {"X-Tenant": "t-ai"})
    raise AssertionError("expected 429 over weighted token_quota")
except urllib.error.HTTPError as e:
    assert e.code == 429, e.code

# 7d. Gemini target=query rewrites model path segment while keeping ?alt=sse and appending &key=gem-k1
st_g, hdrs_g, body_g = post("/v1beta/models/gem-alias:streamGenerateContent?alt=sse", {"contents": []}, {})
doc_g = json.loads(body_g)
assert st_g == 200 and doc_g["path"] == "/v1beta/models/gemini-real:streamGenerateContent?alt=sse&key=gem-k1", doc_g
assert hdrs_g.get("x-llm-model") == "gem-alias", hdrs_g

# 7e. /api/traffic exposes non-zero LLM token totals
traf = json.loads(urllib.request.urlopen(
    urllib.request.Request(f"http://127.0.0.1:{admin}/api/traffic", headers={"Authorization": f"Bearer {rw_tok}"}),
    timeout=5,
).read().decode())
assert sum(traf["llm_prompt_tokens"]) >= 2 and sum(traf["llm_completion_tokens"]) >= 3, traf
print("ok")
PY
  )"
  wait_for 5 grep -q 'model=gem-alias' "$DIR/access.log"
  expect_match "access log formats {:llm_model}" 'model=smart-alias' "$(cat "$DIR/access.log")"
  expect_match "access log records Gemini {:llm_model}" 'model=gem-alias' "$(cat "$DIR/access.log")"

  # 8. L4 TCP & UDP fallback_upstream
  expect "TCP stream fails over to fallback_upstream" "FB-TCP:HELLO-L4-TCP" "$(
    python3 - "$tcp_proxy" <<'PY'
import socket, sys
with socket.create_connection(("127.0.0.1", int(sys.argv[1])), timeout=5) as s:
    s.sendall(b"HELLO-L4-TCP")
    s.shutdown(socket.SHUT_WR)
    print(s.recv(1024).decode(), end="")
PY
  )"
  expect "UDP stream fails over to fallback_upstream" "FB-UDP:HELLO-L4-UDP" "$(
    python3 - "$udp_proxy" <<'PY'
import socket, sys
with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as s:
    s.settimeout(5)
    s.sendto(b"HELLO-L4-UDP", ("127.0.0.1", int(sys.argv[1])))
    data, _ = s.recvfrom(1024)
    print(data.decode(), end="")
PY
  )"

  # 9. error_page lazy file:// mtime reload
  expect_match "error_page file:// serves v1 template" 'V1-ERR-503' \
    "$(body "http://127.0.0.1:$http_proxy/err503")"
  printf '<h1>V2-ERR-{{status}}</h1>' >"$DIR/err503.html"
  python3 - "$DIR/err503.html" <<'PY'
import os, sys, time
p = sys.argv[1]
t = time.time() + 5
os.utime(p, (t, t))
PY
  wait_for 8 v19_url_body_match 'V2-ERR-503' "http://127.0.0.1:$http_proxy/err503"
  expect_match "error_page lazy mtime reload serves v2 template without config reload" 'V2-ERR-503' \
    "$(body "http://127.0.0.1:$http_proxy/err503")"

  # 9b. Prometheus scrape + push metrics hot-reload (when built with tracing)
  if printf ' %s ' "$features" | grep -q ' tracing '; then
    local prom_text
    prom_text=$(body "http://127.0.0.1:$http_proxy/metrics")
    expect_match "prometheus exports pingap_llm_tokens_total" 'pingap_llm_tokens_total\{' "$prom_text"
    expect_match "prometheus exports pingap_credential_pool_keys" 'pingap_credential_pool_keys\{' "$prom_text"

    v19_set_prom() {
      python3 - "$DIR/c/servers.toml" "$1" <<'PY'
import sys
path, val = sys.argv[1], sys.argv[2]
lines = [l for l in open(path) if not l.strip().startswith("prometheus_metrics")]
out = []
for l in lines:
    out.append(l)
    if l.strip() == "[servers.main]" and val:
        out.append(f'prometheus_metrics = "{val}"\n')
with open(path, "w") as f:
    f.writelines(out)
PY
    }
    v19_set_prom "http://127.0.0.1:$up_a/metrics/job/v19_a?interval=1s"
    wait_for 12 grep -q '/metrics/job/v19_a' "$DIR/state/push_paths.log"
    expect_match "push prometheus_metrics pushes to v19_a" '/metrics/job/v19_a' "$(cat "$DIR/state/push_paths.log")"
    v19_set_prom "http://127.0.0.1:$up_a/metrics/job/v19_b?interval=1s"
    wait_for 12 grep -q '/metrics/job/v19_b' "$DIR/state/push_paths.log"
    expect_match "hot-reloaded push prometheus_metrics retargets to v19_b" '/metrics/job/v19_b' "$(cat "$DIR/state/push_paths.log")"
    v19_set_prom ""
  else
    skip "prometheus metrics checks need tracing feature"
  fi

  # 9c. image_optim webp_quality 75 vs 100 (when built with imageoptim)
  if printf ' %s ' "$features" | grep -Eq ' (full|imageoptim) '; then
    cat >>"$DIR/c/plugins.toml" <<'CONF'

[plugins.img_q75]
category = "image_optim"
output_types = "webp"
webp_quality = 75

[plugins.img_q100]
category = "image_optim"
output_types = "webp"
webp_quality = 100
CONF
    cat >"$DIR/c/locations_next.toml" <<'CONF'
[locations.img_75]
upstream = "up_a"
path = "/img-q75/"
plugins = ["img_q75"]
priority = 10

[locations.img_100]
upstream = "up_a"
path = "/img-q100/"
plugins = ["img_q100"]
priority = 10
CONF
    cat "$DIR/c/locations_next.toml" >>"$DIR/c/locations.toml"
    rm -f "$DIR/c/locations_next.toml"
    python3 - "$DIR/c/servers.toml" <<'PY'
import sys
p = sys.argv[1]
txt = open(p).read().replace('"fallback",', '"img_75", "img_100", "fallback",')
with open(p, "w") as f:
    f.write(txt)
PY
    v19_is_webp() {
      curl -sS -o /dev/null -D - -H 'Accept: image/webp' "$1" 2>/dev/null | grep -qi 'content-type: image/webp'
    }
    wait_for 12 v19_is_webp "http://127.0.0.1:$http_proxy/img-q75/img.png"
    wait_for 12 v19_is_webp "http://127.0.0.1:$http_proxy/img-q100/img.png"
    expect "image_optim webp_quality=75 compresses smaller than 100" ok "$(
      python3 - "$http_proxy" <<'PY'
import sys, urllib.request
proxy = sys.argv[1]
def fetch(path):
    req = urllib.request.Request(f"http://127.0.0.1:{proxy}{path}", headers={"Accept": "image/webp"})
    with urllib.request.urlopen(req, timeout=8) as r:
        return r.headers.get("Content-Type", ""), r.read()
ct75, b75 = fetch("/img-q75/img.png")
ct100, b100 = fetch("/img-q100/img.png")
assert "image/webp" in ct75 and b75[:4] == b"RIFF" and b75[8:12] == b"WEBP", (ct75, b75[:16])
assert "image/webp" in ct100 and b100[:4] == b"RIFF" and b100[8:12] == b"WEBP", (ct100, b100[:16])
assert len(b75) < len(b100), (len(b75), len(b100))
print("ok")
PY
    )"
  else
    skip "image_optim webp_quality check needs imageoptim feature"
  fi

  expect "v19 pingap process stayed alive across hot reloads" yes "$(alive "$v19_pid" && echo yes || echo no)"
  stop "$mock_pid"
}

# ---------------------------------------------------------------------------
# v020: Local CA (.home.arpa + SNI-less IP + /certificates/local-ca), auto_ban
# (trusted_proxies anti-spoof + webhook + DELETE /bans), live tail + SSE (no
# compression, RO secret masking/sample_rate guard, disconnect cleanup), admin
# TOTP (replay protection, interactive header, subpath cookie, /logout), full
# encrypted backup/restore (dry_run items_removed, broken-ref refusal, $ENV: &
# Local CA restoration, before_restore snapshot), status_page & webhook test.
case_v020() {
  if ! command -v python3 >/dev/null; then
    skip "python3 is required for case_v020"
    return 0
  fi

  local https_proxy=$((PORT_BASE + 500)) http_proxy=$((PORT_BASE + 501))
  local up=$((PORT_BASE + 502)) wh_mock=$((PORT_BASE + 503))
  local dst_http=$((PORT_BASE + 504))
  local rw_tok="v20-rw-tok" ro_tok="v20-ro-tok" rw_sha ro_sha
  local totp_secret="JBSWY3DPEHPK3PXP"
  local admin_b64 ro_b64
  rw_sha=$(printf '%s' "$rw_tok" | python3 -c 'import hashlib,sys; print(hashlib.sha256(sys.stdin.buffer.read()).hexdigest())')
  ro_sha=$(printf '%s' "$ro_tok" | python3 -c 'import hashlib,sys; print(hashlib.sha256(sys.stdin.buffer.read()).hexdigest())')
  admin_b64=$(printf 'v20rw:rwpass123' | python3 -c 'import base64,sys; print(base64.b64encode(sys.stdin.buffer.read()).decode())')
  ro_b64=$(printf 'v20ro:ropass123' | python3 -c 'import base64,sys; print(base64.b64encode(sys.stdin.buffer.read()).decode())')

  mkdir -p "$DIR/home" "$DIR/local-ca" "$DIR/acme" "$DIR/state" "$DIR/c" "$DIR/auto-backups"
  mkdir -p "$DIR/dst_home" "$DIR/dst-local-ca" "$DIR/dst-acme" "$DIR/dst_c"
  printf 'X-Test-Ref: v20-file-header\n' >"$DIR/wh_header.txt"

  backend "$up" b_v20
  cat >"$DIR/wh_mock.py" <<'PY'
import json, sys
from http.server import BaseHTTPRequestHandler, HTTPServer

log_path = sys.argv[2]

class H(BaseHTTPRequestHandler):
    def do_POST(self):
        n = int(self.headers.get("Content-Length", "0") or "0")
        body = self.rfile.read(n).decode("utf-8", errors="replace")
        rec = {
            "path": self.path,
            "headers": {k.lower(): v for k, v in self.headers.items()},
            "body": body,
        }
        with open(log_path, "a") as f:
            f.write(json.dumps(rec) + "\n")
        self.send_response(200)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", "11")
        self.end_headers()
        self.wfile.write(b'{"ok":true}')

    def log_message(self, *args):
        pass

HTTPServer(("127.0.0.1", int(sys.argv[1])), H).serve_forever()
PY
  run_bg "$DIR/wh_mock.out" python3 -u "$DIR/wh_mock.py" "$wh_mock" "$DIR/state/webhooks.jsonl"
  wait_port "$wh_mock" || fail "v020 webhook mock listens on $wh_mock"

  cat >"$DIR/c/basic.toml" <<CONF
[basic]
log_level = "info"
auto_restart_check_interval = "1s"
pid_file = "$DIR/pingap.pid"
upgrade_sock = "$DIR/pingap_upgrade.sock"
webhook = "\$ENV:V020_WH_URL"
webhook_type = "normal"
webhook_notifications = ["auto_ban"]
webhook_batch_window = "0s"
webhook_secret = "stored-secret-should-clear"
webhook_headers = ["\$FILE:$DIR/wh_header.txt"]
auto_backup_dir = "$DIR/auto-backups"
auto_backup_max_count = 2
auto_backup_passphrase = "v20-auto-pass"
CONF

  cat >"$DIR/c/upstreams.toml" <<CONF
[upstreams.app_up]
addrs = ["127.0.0.1:$up"]
CONF

  cat >"$DIR/c/certificates.toml" <<'CONF'
[certificates.local_dev]
domains = "app.home.arpa, 127.0.0.1"
local_ca = true
CONF

  cat >"$DIR/c/plugins.toml" <<CONF
[plugins.v20_comp]
category = "compression"
step = "request"
gzip_level = 6
br_level = 6

[plugins.v20_admin]
category = "admin"
path = "/admin"
totp_secret = "$totp_secret"
authorizations = ["$admin_b64"]
readonly_authorizations = ["$ro_b64"]
tokens = ["rw:$rw_sha"]
readonly_tokens = ["ro:$ro_sha"]

[plugins.v20_ban]
category = "auto_ban"
step = "early_request"
ban_duration = "5m"
window = "1m"
max_errors = 5
block_path_threshold = 1
block_paths = ["/.env"]

[plugins.v20_status]
category = "status_page"
path = "/status"
title = "V020 Gateway Status"
refresh_interval = "15s"
CONF

  cat >"$DIR/c/locations.toml" <<'CONF'
[locations.admin_loc]
path = "/admin"
plugins = ["v20_comp", "v20_admin"]
weight = 100

[locations.status_loc]
path = "/status"
plugins = ["v20_status"]
weight = 90

[locations.ban_app]
path = "/app"
upstream = "app_up"
plugins = ["v20_ban"]
portal_show = true
portal_name = "Public App"
portal_description = "Edge App"
portal_url = "https://app.home.arpa/app"
weight = 50

[locations.root_app]
path = "/"
upstream = "app_up"
plugins = ["v20_ban"]
weight = 10
CONF

  cat >"$DIR/c/servers.toml" <<CONF
[servers.https_srv]
addr = "127.0.0.1:$https_proxy"
global_certificates = true
locations = ["admin_loc", "status_loc", "ban_app", "root_app"]

[servers.http_srv]
addr = "127.0.0.1:$http_proxy"
locations = ["admin_loc", "status_loc", "ban_app", "root_app"]
CONF

  run_bg "$DIR/pingap.log" env \
    HOME="$DIR/home" \
    PINGAP_HOME="$DIR/home" \
    PINGAP_LOCAL_CA_DIR="$DIR/local-ca" \
    PINGAP_ACME_DIR="$DIR/acme" \
    DOCKER_HOST="unix://$DIR/mock_docker.sock" \
    V020_WH_URL="http://127.0.0.1:$wh_mock/hook" \
    "$BIN" --autoreload -c "$DIR/c"
  local v20_pid=$LAST_PID
  wait_port "$https_proxy" || fail "v020 https proxy listens on $https_proxy"
  wait_port "$http_proxy" || fail "v020 http proxy listens on $http_proxy"

  expect "Local CA HTTPS, GET /certificates/local-ca, auto_ban, live SSE, TOTP, status_page, webhook test, preflight, docker, quick-site, batch, and auto-backups" ok "$(
    python3 - "$https_proxy" "$http_proxy" "$wh_mock" "$rw_tok" "$ro_tok" "$totp_secret" "$DIR" "$DIR/state/webhooks.jsonl" "$up" <<'PY'
import base64, hashlib, hmac, json, os, socket, ssl, struct, sys, threading, time, urllib.error, urllib.request

https_p, http_p, wh_p, rw_tok, ro_tok, totp_b32, workdir, wh_log, up_p = sys.argv[1:10]
base_http = f"http://127.0.0.1:{http_p}"

def req_json(url, method="GET", headers=None, data=None):
    hdrs = dict(headers or {})
    body_bytes = json.dumps(data).encode() if isinstance(data, (dict, list)) else data
    if isinstance(data, (dict, list)):
        hdrs.setdefault("Content-Type", "application/json")
    r = urllib.request.Request(url, data=body_bytes, method=method, headers=hdrs)
    try:
        with urllib.request.urlopen(r, timeout=8) as resp:
            raw = resp.read().decode()
            ct = resp.headers.get("Content-Type", "").lower()
            parsed = (
                json.loads(raw)
                if (raw and "application/json" in ct)
                else (raw if raw else None)
            )
            return resp.status, dict(resp.headers), parsed
    except urllib.error.HTTPError as e:
        raw = e.read().decode()
        return e.code, dict(e.headers), raw

def totp_code(secret_b32, step_offset=0):
    key = base64.b32decode(secret_b32, casefold=True)
    counter = (int(time.time()) // 30) + step_offset
    msg = struct.pack(">Q", counter)
    digest = hmac.new(key, msg, hashlib.sha1).digest()
    off = digest[-1] & 0x0F
    code = (struct.unpack(">I", digest[off:off + 4])[0] & 0x7FFFFFFF) % 1000000
    return f"{code:06d}"

def account_auth(user, pw):
    ts = str(int(time.time()))
    dig = hashlib.sha256(f"{user}:{pw}:{ts}".encode()).hexdigest()
    return f"{dig}:{ts}"

# 1. GET /admin/api/certificates/local-ca (RO allowed, PEM only) + Local CA HTTPS (.home.arpa & SNI-less 127.0.0.1)
st, _, ca_doc = req_json(f"{base_http}/admin/api/certificates/local-ca", headers={"Authorization": f"Bearer {ro_tok}"})
assert st == 200 and "BEGIN CERTIFICATE" in ca_doc["pem"] and "PRIVATE KEY" not in ca_doc["pem"], (st, ca_doc)
ca_pem_file = os.path.join(workdir, "fetched_root_ca.pem")
with open(ca_pem_file, "w") as f:
    f.write(ca_doc["pem"])

# Verify SNI app.home.arpa trusts exported Root CA
ctx_sni = ssl.create_default_context(cafile=ca_pem_file)
with socket.create_connection(("127.0.0.1", int(https_p)), timeout=5) as raw:
    with ctx_sni.wrap_socket(raw, server_hostname="app.home.arpa") as ssock:
        cert = ssock.getpeercert()
        sans = cert.get("subjectAltName", ())
        assert ("DNS", "app.home.arpa") in sans, sans
        ssock.sendall(b"GET /app HTTP/1.1\r\nHost: app.home.arpa\r\nConnection: close\r\n\r\n")
        resp = ssock.recv(4096).decode(errors="replace")
        assert "200 OK" in resp, resp

# Verify SNI-less direct IP TLS handshake returns valid cert for 127.0.0.1 trusted by Root CA
ctx_ip = ssl.create_default_context(cafile=ca_pem_file)
ctx_ip.check_hostname = False
with socket.create_connection(("127.0.0.1", int(https_p)), timeout=5) as raw:
    with ctx_ip.wrap_socket(raw, server_hostname=None) as ssock:
        cert = ssock.getpeercert()
        sans = cert.get("subjectAltName", ())
        assert ("IP Address", "127.0.0.1") in sans, sans
        ssock.sendall(b"GET /app HTTP/1.1\r\nHost: 127.0.0.1\r\nConnection: close\r\n\r\n")
        resp = ssock.recv(4096).decode(errors="replace")
        assert "200 OK" in resp, resp

# 2. TOTP contract: replay protection, Interactive header, subpath Path=/admin cookie, and /admin/api/logout
if int(time.time()) % 30 >= 27:
    time.sleep(3.5)
auth_hdr = account_auth("v20rw", "rwpass123")
st, hdrs, _ = req_json(f"{base_http}/admin/api/basic", headers={"Authorization": auth_hdr})
assert st == 401 and any(k.lower() == "x-pingap-totp-required" and v == "true" for k, v in hdrs.items()), (st, hdrs)

code = totp_code(totp_b32)
st, hdrs, basic_doc = req_json(
    f"{base_http}/admin/api/basic",
    headers={"Authorization": auth_hdr, "X-Pingap-Totp": code},
)
assert st == 200 and basic_doc["totp_enabled"] is True, (st, basic_doc)
set_cookie = next((v for k, v in hdrs.items() if k.lower() == "set-cookie"), "")
assert "Path=/admin" in set_cookie and "HttpOnly" in set_cookie, set_cookie
sess_tok = next((v for k, v in hdrs.items() if k.lower() == "x-pingap-totp-session"), "")
assert sess_tok, hdrs

# Replay of same 6-digit code fails
st_replay, _, _ = req_json(
    f"{base_http}/admin/api/basic",
    headers={"Authorization": auth_hdr, "X-Pingap-Totp": code},
)
assert st_replay == 401, st_replay

# Session token succeeds normally, but X-Pingap-Totp-Interactive: true refuses session/cookie reuse
st_sess, _, _ = req_json(
    f"{base_http}/admin/api/basic",
    headers={"Authorization": auth_hdr, "X-Pingap-Totp-Session": sess_tok},
)
assert st_sess == 200, st_sess
st_inter, _, _ = req_json(
    f"{base_http}/admin/api/basic",
    headers={
        "Authorization": auth_hdr,
        "Cookie": f"pingap_totp={sess_tok}",
        "X-Pingap-Totp-Interactive": "true",
    },
)
assert st_inter == 401, st_inter

# POST /admin/api/logout clears cookie with Max-Age=0
st_out, hdrs_out, _ = req_json(f"{base_http}/admin/api/logout", method="POST")
assert st_out == 204, st_out
out_cookie = " ".join(v for k, v in hdrs_out.items() if k.lower() == "set-cookie")
assert "Max-Age=0" in out_cookie and "Path=/admin" in out_cookie, hdrs_out

# 3. Live tail + SSE: disable compression, mask secrets for RO, block RO sample_rate, immediate disconnect cleanup
st, _, _ = req_json(
    f"{base_http}/admin/api/debug/requests?limit=10&sample_rate=5&lease_secs=20",
    headers={"Authorization": f"Bearer {ro_tok}"},
)
assert st == 200
st, _, snap_after_ro = req_json(
    f"{base_http}/admin/api/debug/requests?limit=10",
    headers={"Authorization": f"Bearer {rw_tok}"},
)
assert st == 200 and snap_after_ro["sample_rate"] == 100, snap_after_ro

sse_sock = socket.create_connection(("127.0.0.1", int(http_p)), timeout=5)
sse_req = (
    f"GET /admin/api/debug/requests/stream?host=live.home.arpa HTTP/1.1\r\n"
    f"Host: 127.0.0.1:{http_p}\r\n"
    f"Authorization: Bearer {ro_tok}\r\n"
    f"Accept-Encoding: gzip, br\r\n\r\n"
)
sse_sock.sendall(sse_req.encode())
sse_buf = b""
while b": connected\n\n" not in sse_buf:
    sse_buf += sse_sock.recv(4096)
head_text = sse_buf.split(b"\r\n\r\n", 1)[0].decode().lower()
assert "text/event-stream" in head_text and "content-encoding:" not in head_text, head_text

# Hit proxied endpoint with secret query param while SSE stream is active
req_json(f"{base_http}/app?token=v20secret99&ok=1", headers={"Host": "live.home.arpa"})
sse_deadline = time.time() + 3
while b'"/app' not in sse_buf and time.time() < sse_deadline:
    sse_buf += sse_sock.recv(4096)
sse_text = sse_buf.decode(errors="replace")
assert '"/app' in sse_text and "ok=1" in sse_text and "v20secret99" not in sse_text, sse_text

# Close SSE socket without sending more events and verify subscriber count drops to 0 immediately
sse_sock.close()
subs_dropped = False
for _ in range(20):
    _, _, live_doc = req_json(
        f"{base_http}/admin/api/debug/requests?limit=5",
        headers={"Authorization": f"Bearer {rw_tok}"},
    )
    if live_doc["subscribers"] == 0:
        subs_dropped = True
        break
    time.sleep(0.1)
assert subs_dropped, "SSE subscriber count stayed > 0 after client closed socket"

# 4. auto_ban: spoofed X-Forwarded-For ignored without trusted_proxies; block path bans real peer & emits webhook
st, _, _ = req_json(
    f"{base_http}/app/.env",
    headers={"X-Forwarded-For": "198.51.100.222"},
)
assert st in (403, 200), st  # dry_run is false -> 403 block response
st_subsequent, _, _ = req_json(f"{base_http}/app", headers={"X-Forwarded-For": "198.51.100.223"})
assert st_subsequent == 403, f"expected real peer 127.0.0.1 banned regardless of spoofed XFF, got {st_subsequent}"

st_bans, _, bans_doc = req_json(f"{base_http}/admin/api/bans", headers={"Authorization": f"Bearer {ro_tok}"})
assert st_bans == 200
banned_ips = [b["ip"] for b in bans_doc["bans"]]
assert "127.0.0.1" in banned_ips and "198.51.100.222" not in banned_ips, bans_doc

wh_found = False
for _ in range(40):
    if os.path.exists(wh_log):
        lines = [json.loads(l) for l in open(wh_log) if l.strip()]
        if any('"auto_ban"' in l["body"] and "127.0.0.1" in l["body"] for l in lines):
            wh_found = True
            break
    time.sleep(0.15)
assert wh_found, "expected auto_ban webhook notification for 127.0.0.1"

st_unban, _, unban_doc = req_json(
    f"{base_http}/admin/api/bans/127.0.0.1",
    method="DELETE",
    headers={"Authorization": f"Bearer {rw_tok}"},
)
assert st_unban == 200 and unban_doc["removed"] is True, unban_doc
st_after_unban, _, _ = req_json(f"{base_http}/app")
assert st_after_unban == 200, st_after_unban

# 5. status_page: HTML, JSON with Cache-Control: no-store, and rejecting protocol-relative portal_url
st_html, _, html_body = req_json(f"{base_http}/status")
assert st_html == 200 and "V020 Gateway Status" in html_body and "Public App" in html_body, (st_html, html_body[:300])
st_js, js_hdrs, js_doc = req_json(f"{base_http}/status?format=json")
assert st_js == 200, st_js
cc = next((v for k, v in js_hdrs.items() if k.lower() == "cache-control"), "")
assert "no-store" in cc.lower(), js_hdrs
pub_site = next((s for s in js_doc["sites"] if s["name"] == "Public App"), None)
assert pub_site is not None and pub_site.get("url") == "https://app.home.arpa/app", pub_site
st_bad_portal, _, _ = req_json(
    f"{base_http}/admin/api/configs/location/evil_portal",
    method="POST",
    headers={"Authorization": f"Bearer {rw_tok}"},
    data={
        "path": "/evil",
        "upstream": "app_up",
        "portal_show": True,
        "portal_name": "Evil",
        "portal_url": "//evil.example/phish",
    },
)
assert st_bad_portal == 400, st_bad_portal

# 6. /admin/api/notifications/test: $FILE: resolved, empty webhook_secret clears stored value
st_wh, _, wh_doc = req_json(
    f"{base_http}/admin/api/notifications/test",
    method="POST",
    headers={"Authorization": f"Bearer {rw_tok}"},
    data={
        "webhook": f"http://127.0.0.1:{wh_p}/manual-test",
        "webhook_type": "normal",
        "webhook_secret": "",
    },
)
assert st_wh == 200 and wh_doc["ok"] is True, (st_wh, wh_doc)
wh_lines = [json.loads(l) for l in open(wh_log) if l.strip()]
manual_wh = next((l for l in wh_lines if l["path"] == "/manual-test"), None)
assert manual_wh is not None and manual_wh["headers"].get("x-test-ref") == "v20-file-header", manual_wh

# 6a. POST /admin/api/certificates/preflight
st_pf1, _, pf1_doc = req_json(
    f"{base_http}/admin/api/certificates/preflight",
    method="POST",
    headers={"Authorization": f"Bearer {ro_tok}"},
    data={"domains": ["dev.localhost", "127.0.0.1"], "challenge": "http-01"},
)
assert st_pf1 == 200 and pf1_doc["recommend_local_ca"] is True and len(pf1_doc["checks"]) >= 1, (st_pf1, pf1_doc)

st_pf2, _, pf2_doc = req_json(
    f"{base_http}/admin/api/certificates/preflight",
    method="POST",
    headers={"Authorization": f"Bearer {ro_tok}"},
    data={"domains": ["*.example.com"], "challenge": "http-01"},
)
assert st_pf2 == 200 and pf2_doc["ok"] is False, (st_pf2, pf2_doc)

# 6b. GET /admin/api/docker/containers (unavailable then mocked AF_UNIX daemon)
st_dk0, _, dk0_doc = req_json(
    f"{base_http}/admin/api/docker/containers",
    headers={"Authorization": f"Bearer {rw_tok}"},
)
assert st_dk0 == 200 and dk0_doc["available"] is False and dk0_doc["containers"] == [], (st_dk0, dk0_doc)

docker_sock_path = os.path.join(workdir, "mock_docker.sock")
if os.path.exists(docker_sock_path):
    os.unlink(docker_sock_path)
docker_stop = threading.Event()
docker_srv = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
docker_srv.bind(docker_sock_path)
docker_srv.listen(8)
docker_srv.settimeout(0.2)
docker_payload = json.dumps([
    {
        "Id": "c1234567890abcdef",
        "Names": ["/v20-web"],
        "Image": "nginx:alpine",
        "State": "running",
        "Status": "Up 2 minutes",
        "Ports": [{"IP": "0.0.0.0", "PrivatePort": 8080, "PublicPort": int(up_p), "Type": "tcp"}],
        "Labels": {"app": "v20-demo", "SECRET_API_KEY": "must-not-expose"},
        "NetworkSettings": {"Networks": {"bridge": {"IPAddress": "172.18.0.5"}}},
    }
]).encode()

def serve_mock_docker():
    while not docker_stop.is_set():
        try:
            conn, _ = docker_srv.accept()
        except TimeoutError:
            continue
        except OSError:
            break
        with conn:
            conn.settimeout(2.0)
            req_buf = b""
            while b"\r\n\r\n" not in req_buf:
                chunk = conn.recv(4096)
                if not chunk:
                    break
                req_buf += chunk
            resp = (
                b"HTTP/1.1 200 OK\r\n"
                b"Content-Type: application/json\r\n"
                + f"Content-Length: {len(docker_payload)}\r\n".encode()
                + b"Connection: close\r\n\r\n"
                + docker_payload
            )
            conn.sendall(resp)

docker_thread = threading.Thread(target=serve_mock_docker, daemon=True)
docker_thread.start()
try:
    st_dk_rw, _, dk_rw = req_json(
        f"{base_http}/admin/api/docker/containers",
        headers={"Authorization": f"Bearer {rw_tok}"},
    )
    assert st_dk_rw == 200 and dk_rw["available"] is True and len(dk_rw["containers"]) == 1, (st_dk_rw, dk_rw)
    c0 = dk_rw["containers"][0]
    assert "app_up" in c0["matched_upstreams"], c0
    assert c0["labels"]["app"] == "v20-demo" and "SECRET_API_KEY" not in c0["labels"], c0

    st_dk_ro, _, dk_ro = req_json(
        f"{base_http}/admin/api/docker/containers",
        headers={"Authorization": f"Bearer {ro_tok}"},
    )
    assert st_dk_ro == 200 and dk_ro["available"] is True and dk_ro["containers"][0].get("labels") is None, (st_dk_ro, dk_ro)
finally:
    docker_stop.set()
    docker_srv.close()
    docker_thread.join(timeout=2.0)
    if os.path.exists(docker_sock_path):
        os.unlink(docker_sock_path)

# 6c. POST /admin/api/configs/quick-site (tls_mode = "local_ca")
st_qs_ro, _, _ = req_json(
    f"{base_http}/admin/api/configs/quick-site",
    method="POST",
    headers={"Authorization": f"Bearer {ro_tok}"},
    data={},
)
assert st_qs_ro == 403, st_qs_ro

st_qs, _, qs_doc = req_json(
    f"{base_http}/admin/api/configs/quick-site",
    method="POST",
    headers={"Authorization": f"Bearer {rw_tok}"},
    data={
        "name": "qs_dev",
        "domains": ["qs.localhost"],
        "upstreams": [f"127.0.0.1:{up_p}"],
        "existing_server": "https_srv",
        "tls_mode": "local_ca",
        "enable_compression": True,
        "enable_security_headers": True,
    },
)
assert st_qs == 201 and qs_doc["server"] == "https_srv" and qs_doc["server_created"] is False and qs_doc.get("certificate"), (st_qs, qs_doc)

qs_ok = False
qs_deadline = time.time() + 6.0
while time.time() < qs_deadline:
    try:
        with socket.create_connection(("127.0.0.1", int(https_p)), timeout=2) as raw:
            with ctx_sni.wrap_socket(raw, server_hostname="qs.localhost") as ssock:
                cert = ssock.getpeercert()
                sans = cert.get("subjectAltName", ())
                if ("DNS", "qs.localhost") in sans:
                    ssock.sendall(b"GET / HTTP/1.1\r\nHost: qs.localhost\r\nConnection: close\r\n\r\n")
                    resp = ssock.recv(8192).decode(errors="replace")
                    if "200 OK" in resp and "x-content-type-options: nosniff" in resp.lower():
                        qs_ok = True
                        break
    except (OSError, ssl.SSLError):
        pass
    time.sleep(0.2)
assert qs_ok, "expected qs.localhost Local CA HTTPS route with security headers to go live"

# Clean up quick-site entities atomically before batch/backup checks
st_hs, _, hs_doc = req_json(
    f"{base_http}/admin/api/configs/server/https_srv",
    headers={"Authorization": f"Bearer {rw_tok}"},
)
assert st_hs == 200, st_hs
hs_doc["locations"] = [loc for loc in hs_doc.get("locations", []) if loc != "qs_dev"]
st_qs_clean, _, _ = req_json(
    f"{base_http}/admin/api/configs/batch",
    method="POST",
    headers={"Authorization": f"Bearer {rw_tok}"},
    data={
        "upserts": [{"category": "server", "name": "https_srv", "config": hs_doc}],
        "deletes": [
            {"category": "location", "name": "qs_dev"},
            {"category": "upstream", "name": "qs_dev"},
            {"category": "certificate", "name": "qs_dev"},
            {"category": "plugin", "name": "qs_dev-compression"},
            {"category": "plugin", "name": "qs_dev-security-headers"},
        ],
    },
)
assert st_qs_clean == 200, st_qs_clean

# 6d. POST /admin/api/configs/batch (?dry_run=1, CAS 409 rollback, atomic upsert & delete)
st_bdry, _, _ = req_json(
    f"{base_http}/admin/api/configs/batch?dry_run=1",
    method="POST",
    headers={"Authorization": f"Bearer {rw_tok}"},
    data={
        "upserts": [
            {"category": "upstream", "name": "batch_up", "config": {"addrs": [f"127.0.0.1:{up_p}"]}},
            {"category": "location", "name": "batch_loc", "config": {"path": "/batch", "upstream": "batch_up"}},
        ],
    },
)
assert st_bdry == 200, st_bdry
st_bmiss, _, _ = req_json(
    f"{base_http}/admin/api/configs/upstream/batch_up",
    headers={"Authorization": f"Bearer {rw_tok}"},
)
assert st_bmiss == 404, st_bmiss

st_bcas, _, _ = req_json(
    f"{base_http}/admin/api/configs/batch",
    method="POST",
    headers={"Authorization": f"Bearer {rw_tok}"},
    data={
        "upserts": [
            {"category": "upstream", "name": "batch_up", "config": {"addrs": [f"127.0.0.1:{up_p}"]}},
            {
                "category": "location",
                "name": "ban_app",
                "expected_digest": "00000000",
                "config": {"path": "/app", "upstream": "app_up"},
            },
        ],
    },
)
assert st_bcas == 409, st_bcas
st_brollback, _, _ = req_json(
    f"{base_http}/admin/api/configs/upstream/batch_up",
    headers={"Authorization": f"Bearer {rw_tok}"},
)
assert st_brollback == 404, st_brollback

st_bok, _, _ = req_json(
    f"{base_http}/admin/api/configs/batch",
    method="POST",
    headers={"Authorization": f"Bearer {rw_tok}"},
    data={
        "upserts": [
            {"category": "upstream", "name": "batch_up", "config": {"addrs": [f"127.0.0.1:{up_p}"]}},
            {"category": "location", "name": "batch_loc", "config": {"path": "/batch", "upstream": "batch_up"}},
        ],
    },
)
assert st_bok == 200, st_bok
st_bget, bget_hdrs, _ = req_json(
    f"{base_http}/admin/api/configs/upstream/batch_up",
    headers={"Authorization": f"Bearer {rw_tok}"},
)
batch_etag = next((v for k, v in bget_hdrs.items() if k.lower() == "etag"), "").strip().strip('"')
assert st_bget == 200 and batch_etag, (st_bget, bget_hdrs)

st_bdel, _, _ = req_json(
    f"{base_http}/admin/api/configs/batch",
    method="POST",
    headers={"Authorization": f"Bearer {rw_tok}"},
    data={
        "deletes": [
            {"category": "location", "name": "batch_loc"},
            {"category": "upstream", "name": "batch_up", "expected_digest": batch_etag},
        ],
    },
)
assert st_bdel == 200, st_bdel
st_bgone, _, _ = req_json(
    f"{base_http}/admin/api/configs/upstream/batch_up",
    headers={"Authorization": f"Bearer {rw_tok}"},
)
assert st_bgone == 404, st_bgone

# 6e. /admin/api/backup/auto* (status, run x3 retention pruning, download, restore dry_run & live)
st_ab, _, ab_doc = req_json(
    f"{base_http}/admin/api/backup/auto",
    headers={"Authorization": f"Bearer {ro_tok}"},
)
assert st_ab == 200 and ab_doc["encrypted"] is True and ab_doc["max_count"] == 2 and "v20-auto-pass" not in json.dumps(ab_doc), (st_ab, ab_doc)

st_ab_ro, _, _ = req_json(
    f"{base_http}/admin/api/backup/auto/run",
    method="POST",
    headers={"Authorization": f"Bearer {ro_tok}"},
)
assert st_ab_ro == 403, st_ab_ro

run_doc = None
for _ in range(3):
    st_ab_run, _, run_doc = req_json(
        f"{base_http}/admin/api/backup/auto/run",
        method="POST",
        headers={"Authorization": f"Bearer {rw_tok}"},
    )
    assert st_ab_run == 200, (st_ab_run, run_doc)
latest_file = run_doc.get("last_backup_file")
assert len(run_doc["files"]) == 2 and latest_file, run_doc

st_dl_ro, _, _ = req_json(
    f"{base_http}/admin/api/backup/auto/download?file={latest_file}",
    headers={"Authorization": f"Bearer {ro_tok}"},
)
assert st_dl_ro == 403, st_dl_ro
st_dl_trav, _, _ = req_json(
    f"{base_http}/admin/api/backup/auto/download?file=../basic.toml",
    headers={"Authorization": f"Bearer {rw_tok}"},
)
assert st_dl_trav == 400, st_dl_trav
st_dl_ok, _, dl_doc = req_json(
    f"{base_http}/admin/api/backup/auto/download?file={latest_file}",
    headers={"Authorization": f"Bearer {rw_tok}"},
)
assert st_dl_ok == 200 and dl_doc.get("encrypted") is True, (st_dl_ok, dl_doc)

st_ab_badpw, _, _ = req_json(
    f"{base_http}/admin/api/backup/auto/restore?dry_run=1",
    method="POST",
    headers={"Authorization": f"Bearer {rw_tok}"},
    data={"file": latest_file, "passphrase": "wrong"},
)
assert st_ab_badpw == 400, st_ab_badpw
st_ab_dry, _, ab_dry = req_json(
    f"{base_http}/admin/api/backup/auto/restore?dry_run=1",
    method="POST",
    headers={"Authorization": f"Bearer {rw_tok}"},
    data={"file": latest_file, "passphrase": "v20-auto-pass"},
)
assert st_ab_dry == 200 and ab_dry["dry_run"] is True, (st_ab_dry, ab_dry)

st_drift, _, _ = req_json(
    f"{base_http}/admin/api/configs/upstream/auto_bk_drift",
    method="POST",
    headers={"Authorization": f"Bearer {rw_tok}"},
    data={"addrs": [f"127.0.0.1:{up_p}"]},
)
assert st_drift == 204, st_drift

st_ab_res, _, ab_res = req_json(
    f"{base_http}/admin/api/backup/auto/restore",
    method="POST",
    headers={"Authorization": f"Bearer {rw_tok}"},
    data={"file": latest_file, "passphrase": "v20-auto-pass"},
)
assert st_ab_res == 200 and ab_res["applied"] is True and ab_res["items_removed"] >= 1, (st_ab_res, ab_res)
st_drift_gone, _, _ = req_json(
    f"{base_http}/admin/api/configs/upstream/auto_bk_drift",
    headers={"Authorization": f"Bearer {rw_tok}"},
)
assert st_drift_gone == 404, st_drift_gone

# 7. Export passphrase-encrypted backup bundle for clean restore test
st_bk, _, bk_bundle = req_json(
    f"{base_http}/admin/api/backup",
    method="POST",
    headers={"Authorization": f"Bearer {rw_tok}"},
    data={"passphrase": "v20-backup-pass"},
)
assert st_bk == 200 and bk_bundle.get("encrypted") is True, (st_bk, bk_bundle)
with open(os.path.join(workdir, "backup_encrypted.json"), "w") as f:
    json.dump(bk_bundle, f)

print("ok")
PY
  )"

  # Reload status_page title via config update and confirm /status reflects live config
  python3 - "$DIR/c/plugins.toml" <<'PY'
import sys
p = sys.argv[1]
txt = open(p).read()
with open(p, "w") as f:
    f.write(txt.replace("V020 Gateway Status", "V020 Live Reloaded Status"))
PY
  local v20_status_reloaded
  v20_status_reloaded() {
    body "http://127.0.0.1:$http_proxy/status" 2>/dev/null | grep -q "V020 Live Reloaded Status"
  }
  wait_for 10 v20_status_reloaded
  expect_match "status_page reflects live reloaded title" 'V020 Live Reloaded Status' \
    "$(body "http://127.0.0.1:$http_proxy/status")"

  # Stop source instance so dst can cleanly apply & hot-reload restored config (same listener ports)
  stop "$v20_pid"

  # 8. Destination instance: dry_run restore (items_removed + local_ca_files_count), broken-ref rejection, live restore
  cat >"$DIR/dst_c/basic.toml" <<CONF
[basic]
log_level = "info"
auto_restart_check_interval = "1s"
pid_file = "$DIR/dst_pingap.pid"
upgrade_sock = "$DIR/dst_pingap_upgrade.sock"
CONF
  cat >"$DIR/dst_c/upstreams.toml" <<CONF
[upstreams.legacy_rm]
addrs = ["127.0.0.1:$up"]
CONF
  cat >"$DIR/dst_c/plugins.toml" <<CONF
[plugins.dst_admin]
category = "admin"
path = "/admin"
tokens = ["rw:$rw_sha"]
CONF
  cat >"$DIR/dst_c/locations.toml" <<'CONF'
[locations.dst_admin_loc]
path = "/admin"
plugins = ["dst_admin"]
CONF
  cat >"$DIR/dst_c/servers.toml" <<CONF
[servers.dst_srv]
addr = "127.0.0.1:$dst_http"
locations = ["dst_admin_loc"]
CONF

  run_bg "$DIR/dst_pingap.log" env \
    HOME="$DIR/dst_home" \
    PINGAP_HOME="$DIR/dst_home" \
    PINGAP_LOCAL_CA_DIR="$DIR/dst-local-ca" \
    PINGAP_ACME_DIR="$DIR/dst-acme" \
    V020_WH_URL="http://127.0.0.1:$wh_mock/hook" \
    "$BIN" --autoreload -c "$DIR/dst_c"
  local dst_pid=$LAST_PID
  wait_port "$dst_http" || fail "v020 dst admin listens on $dst_http"

  expect 'restore dry_run, broken plugin refusal, live restore ($ENV:, Local CA 0600, before_restore snapshot)' ok "$(
    python3 - "$dst_http" "$rw_tok" "$DIR" "$DIR/dst_c" "$DIR/dst-local-ca" <<'PY'
import base64, json, os, stat, sys, urllib.error, urllib.request

dst_p, rw_tok, workdir, dst_c, dst_ca = sys.argv[1:6]
base = f"http://127.0.0.1:{dst_p}"
bk = json.load(open(os.path.join(workdir, "backup_encrypted.json")))

def post_json(path, payload):
    r = urllib.request.Request(
        base + path,
        data=json.dumps(payload).encode(),
        method="POST",
        headers={"Content-Type": "application/json", "Authorization": f"Bearer {rw_tok}"},
    )
    try:
        with urllib.request.urlopen(r, timeout=10) as resp:
            return resp.status, json.loads(resp.read().decode())
    except urllib.error.HTTPError as e:
        return e.code, e.read().decode()

# Dry run reports items_removed >= 1 (legacy_rm + dst entities) and local_ca_files_count == 2
st_dry, dry_doc = post_json("/admin/api/restore?dry_run=1", {"backup": bk, "passphrase": "v20-backup-pass"})
assert st_dry == 200 and dry_doc["dry_run"] is True, (st_dry, dry_doc)
assert dry_doc["items_removed"] >= 1 and dry_doc["local_ca_files_count"] == 2, dry_doc
assert not os.path.exists(os.path.join(dst_ca, "rootCA-key.pem"))

# Broken plugin reference rejected 400 before writing Local CA files
broken_bundle = {
    "bundle": {
        "format": "pingap-backup-v1",
        "version": "0.18.0",
        "created_at": 1700000000,
        "config": '[basic]\nname = "bad"\n[upstreams.u1]\naddrs = ["127.0.0.1:4000"]\n[locations.l1]\npath = "/"\nupstream = "u1"\nplugins = ["no_such_plugin"]\n',
        "local_ca_files": {"rootCA.pem": base64.b64encode(b"should-not-exist").decode()},
    }
}
st_bad, bad_msg = post_json("/admin/api/restore", broken_bundle)
assert st_bad == 400 and "no_such_plugin" in str(bad_msg), (st_bad, bad_msg)
assert not os.path.exists(os.path.join(dst_ca, "rootCA.pem"))

# Apply restore
st_ok, ok_doc = post_json("/admin/api/restore", {"backup": bk, "passphrase": "v20-backup-pass"})
assert st_ok == 200 and ok_doc["applied"] is True and ok_doc["items_removed"] >= 1, (st_ok, ok_doc)

# Check raw $ENV:V020_WH_URL preserved on disk, Local CA file permissions (0644/0600), and before_restore snapshot
basic_raw = open(os.path.join(dst_c, "basic.toml")).read()
assert "$ENV:V020_WH_URL" in basic_raw, basic_raw
cert_p = os.path.join(dst_ca, "rootCA.pem")
key_p = os.path.join(dst_ca, "rootCA-key.pem")
assert os.path.isfile(cert_p) and os.path.isfile(key_p)
assert (stat.S_IMODE(os.stat(cert_p).st_mode) & 0o777) == 0o644
assert (stat.S_IMODE(os.stat(key_p).st_mode) & 0o777) == 0o600
print("ok")
PY
  )"
  expect "v20 restored dst pingap stays alive" yes "$(alive "$dst_pid" && echo yes || echo no)"
  stop "$dst_pid"

  # Restart pingap on restored dst_c to confirm before_restore snapshot, $ENV:, and restored Local CA boot cleanly
  run_bg "$DIR/dst_restarted.log" env \
    HOME="$DIR/dst_home" \
    PINGAP_HOME="$DIR/dst_home" \
    PINGAP_LOCAL_CA_DIR="$DIR/dst-local-ca" \
    PINGAP_ACME_DIR="$DIR/dst-acme" \
    V020_WH_URL="http://127.0.0.1:$wh_mock/hook" \
    "$BIN" -c "$DIR/dst_c"
  local dst2_pid=$LAST_PID
  wait_port "$http_proxy" || fail "v20 restored pingap listens on $http_proxy"
  wait_port "$https_proxy" || fail "v20 restored pingap listens on $https_proxy"
  expect "v20 restarted dst exposes before_restore snapshot and serves restored Local CA HTTPS" ok "$(
    python3 - "$http_proxy" "$https_proxy" "$rw_tok" "$DIR/dst-local-ca/rootCA.pem" <<'PY'
import json, socket, ssl, sys, urllib.request

http_p, https_p, rw_tok, ca_pem = sys.argv[1:5]
req = urllib.request.Request(
    f"http://127.0.0.1:{http_p}/admin/api/configs/snapshots",
    headers={"Authorization": f"Bearer {rw_tok}"},
)
with urllib.request.urlopen(req, timeout=5) as sr:
    snaps = json.loads(sr.read().decode())["snapshots"]
assert any(s["source"] == "before_restore" for s in snaps), snaps

ctx = ssl.create_default_context(cafile=ca_pem)
with socket.create_connection(("127.0.0.1", int(https_p)), timeout=5) as raw:
    with ctx.wrap_socket(raw, server_hostname="app.home.arpa") as ssock:
        ssock.sendall(b"GET /app HTTP/1.1\r\nHost: app.home.arpa\r\nConnection: close\r\n\r\n")
        resp = ssock.recv(4096).decode(errors="replace")
        assert "200 OK" in resp, resp
print("ok")
PY
  )"
  stop "$dst2_pid"
}

# ---------------------------------------------------------------------------
main() {
  local name before
  for name in $CASES; do
    if [ -n "${E2E_ONLY:-}" ] && ! printf ' %s ' "$E2E_ONLY" | grep -q " $name "; then
      continue
    fi
    CASE=$name
    DIR=$WORK/$name
    mkdir -p "$DIR"
    PIDS=()
    LOGS=()
    before=$FAILED
    CASE_FAILED_BEFORE=$FAILED
    if ! declare -F "case_$name" >/dev/null; then
      continue
    fi
    "case_$name"
    if [ "$FAILED" -gt "$before" ]; then
      for log in "${LOGS[@]:-}"; do
        [ -s "$log" ] || continue
        echo "---- the end of $log"
        plain <"$log" | tail -40
      done
    fi
    for pid in "${PIDS[@]:-}"; do stop "$pid"; done
    [ -f "$DIR/pingap.pid" ] && kill -9 "$(cat "$DIR/pingap.pid")" 2>/dev/null
  done
  echo
  echo "$PASSED passed, $FAILED failed, $SKIPPED skipped"
  exit "$FAILED"
}

main
