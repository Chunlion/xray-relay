#!/usr/bin/env bash
# 所有下载和服务控制均替换为本地夹具。
set -euo pipefail
cd "$(dirname "$0")"
source ./xray_deploy.sh
dir=$(mktemp -d)
trap 'rm -rf -- "$dir"' EXIT
CORE_DIR="$dir/cores" SERVICE_FILE="$dir/unit" CONFIG_FILE="$dir/config" XRAY_VERSION=latest
old="$dir/shared-xray" calls="$dir/calls" fixture_tag=v1.2.3
make_zip() {
    python3 - "$dir/archive" "$1" <<'PY'
import sys, zipfile
with zipfile.ZipFile(sys.argv[1], "w") as z:
    z.writestr("xray", '#!/bin/sh\ncase "$1" in\nversion) echo "Xray '+sys.argv[2][1:]+' (test)";;\nrun) test "${REJECT:-0}" = 0;;\nesac\n')
PY
    fixture_digest="sha256:$(sha256sum "$dir/archive" | cut -d' ' -f1)"
}
curl() {
    local url
    for url; do case "$url" in
        https://api.github.com/repos/XTLS/Xray-core/releases/*)
            echo "$url" >> "$calls"; [[ ${OFFLINE:-0} == 0 ]] || return 7
            printf '{"tag_name":"%s","draft":false,"prerelease":%s,"assets":[{"name":"Xray-linux-64.zip","digest":"%s"}]}' "$fixture_tag" "${PRERELEASE:-false}" "$fixture_digest"
            return ;;
        https://github.com/XTLS/Xray-core/releases/download/*)
            echo "$url" >> "$calls"
            [[ "$url" == "https://github.com/XTLS/Xray-core/releases/download/$fixture_tag/Xray-linux-64.zip" ]] || return 1
            cp "$dir/archive" "${@: -1}"; return ;;
    esac; done
    return 1
}
uname() { echo x86_64; }
systemctl() { [[ "$*" == daemon-reload ]]; }
service_control() {
    echo "$*" >> "$dir/service.calls"
    case "$1" in
        is-active) [[ ${ACTIVE:-1} == 1 ]];;
        restart) [[ ${FAIL_NEW:-0} == 0 ]] || ! grep -Fq "$CORE_DIR/$fixture_tag/xray" "$SERVICE_FILE";;
        *) return 1;;
    esac
}
sleep() { :; }
preflight_check() { :; }
make_zip "$fixture_tag"
printf '#!/bin/sh\necho "Xray 1.0.0 (shared)"\n' > "$old"; chmod +x "$old"
old_content=$(cat "$old")
printf '[Service]\nUser=nobody\nExecStart="%s" run -config "%s"\n' "$old" "$CONFIG_FILE" > "$SERVICE_FILE"
printf '{"inbounds":[{"protocol":"socks"}]}\n' > "$CONFIG_FILE"
(
    OFFLINE=1 XRAY_VERSION=v2.0.0
    manage_menu() { [[ "$XRAY_BIN" == "$old" ]]; }
    main
    install_xray
    SERVICE_MANAGER=openrc SERVICE_FILE="$dir/openrc" XRAY_BIN=""
    printf 'command="%s"\n' "$old" > "$SERVICE_FILE"
    main
    XRAY_BIN=""
    printf 'command="/missing/xray"\n' > "$SERVICE_FILE"
    if main 2>/dev/null; then exit 1; fi
    [[ ! -s "$calls" && ! -s "$dir/service.calls" ]]
)
main --update-core > /dev/null
[[ "$XRAY_BIN" == "$CORE_DIR/v1.2.3/xray" && $(<"$old") == "$old_content" ]]
grep -Fxq "ExecStart=\"$XRAY_BIN\" run -config \"$CONFIG_FILE\"" "$SERVICE_FILE"
grep -Fxq User=nobody "$SERVICE_FILE"; grep -Fxq restart "$dir/service.calls"
first_calls=$(wc -l < "$calls")
XRAY_BIN=""; OFFLINE=1 install_xray
[[ $(wc -l < "$calls") == "$first_calls" ]]
old_unit=$(cat "$SERVICE_FILE"); old_core="$XRAY_BIN"
# 同版显式检查只取发行元数据。
main --update-core > /dev/null
[[ $(wc -l < "$calls") == $((first_calls+1)) ]]
fixture_tag=v2.0.0; make_zip "$fixture_tag"
if OFFLINE=1 main --update-core >/dev/null 2>&1; then exit 1; fi
if PRERELEASE=true main --update-core >/dev/null 2>&1; then exit 1; fi
if fixture_digest="sha256:$(printf '0%.0s' {1..64})" main --update-core >/dev/null 2>&1; then exit 1; fi
[[ ! -e "$CORE_DIR/$fixture_tag/xray" ]]
make_zip v2.1.0
if main --update-core >/dev/null 2>&1; then exit 1; fi
make_zip "$fixture_tag"
if REJECT=1 main --update-core >/dev/null 2>&1; then exit 1; fi
[[ $(cat "$SERVICE_FILE") == "$old_unit" && "$XRAY_BIN" == "$old_core" ]]
if FAIL_NEW=1 main --update-core >/dev/null 2>&1; then exit 1; fi
[[ $(cat "$SERVICE_FILE") == "$old_unit" && -x "$old_core" ]]
main --update-core >/dev/null
[[ "$XRAY_BIN" == "$CORE_DIR/v2.0.0/xray" ]]
XRAY_VERSION=v1.2.3 OFFLINE=1 main --update-core >/dev/null
[[ "$XRAY_BIN" == "$old_core" ]]
if XRAY_VERSION=../bad main --update-core >/dev/null 2>&1; then exit 1; fi
# OpenRC 已停止服务：更新路径但不启动，保持原来文件权限和启动选项。
SERVICE_MANAGER=openrc
printf '#!/sbin/openrc-run\ncommand="%s"\ncommand_args="run"\n' "$old" > "$SERVICE_FILE"; chmod 755 "$SERVICE_FILE"
: > "$dir/service.calls"
ACTIVE=0 main --update-core >/dev/null
grep -Fxq "command=\"$CORE_DIR/$fixture_tag/xray\"" "$SERVICE_FILE"
[[ -x "$SERVICE_FILE" && $(cat "$dir/service.calls") == is-active ]]
# 无人值守首次安装（没有服务定义）：固定的版本可在下一进程离线复用。
SERVICE_FILE="$dir/no-unit" XRAY_BIN=""
XRAY_VERSION=v1.2.3 main --update-core >/dev/null
XRAY_BIN=""; OFFLINE=1 install_xray
[[ "$XRAY_BIN" == "$old_core" ]]
# 首次启动失败会留下停用的旧服务文件、删除配置；离线重开须保留刚选的版本。
(
    CONFIG_FILE="$dir/missing-config" SERVICE_FILE="$dir/stale-unit" SERVICE_MANAGER=systemd
    printf 'ExecStart="%s" run -config "%s"\n' "$old_core" "$CONFIG_FILE" > "$SERVICE_FILE"
    : > "$dir/service.calls"
    XRAY_VERSION="$fixture_tag" OFFLINE=1 main --update-core >/dev/null
    XRAY_BIN=""; OFFLINE=1 install_xray
    [[ "$XRAY_BIN" == "$CORE_DIR/$fixture_tag/xray" && ! -s "$dir/service.calls" ]]
)
# 已安装旧版用户：多用户不截断、不改配置；服务启动失败还原原始配置和 unit。
if [[ -n "${XRAY_TEST_BIN:-}" ]]; then
    fixture_tag=$(core_version "$XRAY_TEST_BIN")
    mkdir -p "$CORE_DIR/$fixture_tag"; ln -s "$XRAY_TEST_BIN" "$CORE_DIR/$fixture_tag/xray"
    SERVICE_MANAGER=systemd
    echo "$old_unit" > "$SERVICE_FILE"
    cat > "$CONFIG_FILE" <<'JSON'
{"inbounds":[],"outbounds":[{"protocol":"socks","tag":"primary","settings":{"servers":[{"address":"127.0.0.1","port":1080,"users":[{"user":"a","pass":"b"}]}]}}]}
JSON
    # 旧测试内核原生接受嵌套格式，无需运行仅适用于移除该格式版本的迁移断言。
    if "$XRAY_TEST_BIN" run -test -config stdin: -format json < "$CONFIG_FILE" >/dev/null 2>&1; then
        echo 'PASS: 正式版/固定版本、专用核心、离线复用与服务回滚（此核心无需格式迁移）'
        exit 0
    fi
    cp "$CONFIG_FILE" "$dir/original"
    if FAIL_NEW=1 XRAY_VERSION="$fixture_tag" main --update-core >/dev/null 2>&1; then exit 1; fi
    cmp "$CONFIG_FILE" "$dir/original"; [[ $(cat "$SERVICE_FILE") == "$old_unit" ]]
    XRAY_VERSION="$fixture_tag" main --update-core >/dev/null
    python3 - "$CONFIG_FILE" <<'PY'
import json, sys
assert json.load(open(sys.argv[1]))["outbounds"][0]["settings"] == {"address":"127.0.0.1","port":1080,"user":"a","pass":"b"}
PY
    echo "$old_unit" > "$SERVICE_FILE"
    sed 's/{"user":"a","pass":"b"}/{"user":"a","pass":"b"},{"user":"c","pass":"d"}/' "$dir/original" > "$CONFIG_FILE"
    cp "$CONFIG_FILE" "$dir/multiple"
    if XRAY_VERSION="$fixture_tag" main --update-core >/dev/null 2>&1; then exit 1; fi
    cmp "$CONFIG_FILE" "$dir/multiple"; [[ $(cat "$SERVICE_FILE") == "$old_unit" ]]
fi
echo 'PASS: 正式版/固定版本、专用核心、离线复用、完整性校验、配置拒绝、两种服务管理器与回滚'
