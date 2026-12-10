#!/usr/bin/env bash
# main（脆弱性のある構成）を起動する「前」に、教材の安全のための分離が設定どおりかを確かめる。
# コンテナは起動しない。1つでも満たさなければ終了コード 1 で止まる（そのときは起動しないこと）。
#   ./scripts/preflight.sh && docker compose up -d --build
# 起動したあとの実際のコンテナ（マウント・ネットワークなど）は、reproduce.sh の [P] がもう一度確かめる。
set -euo pipefail

on_exit() {
  local rc=$?
  if [ "$rc" -ne 0 ]; then
    [ "$rc" -eq 1 ] || echo "ERROR: 予期しない失敗で停止しました（終了コード ${rc}）" >&2
    exit 1
  fi
}
trap on_exit EXIT

fail() { echo "PREFLIGHT FAILED: $*" >&2; echo "起動しないでください（docker compose up は実行しないこと）" >&2; exit 1; }

cd "$(dirname "${BASH_SOURCE[0]}")/.."
[ -f docker-compose.yml ] || fail "docker-compose.yml が見つかりません（$(pwd)）"

for c in python3 docker; do
  command -v "$c" >/dev/null 2>&1 || fail "${c} が見つかりません"
done
docker compose version >/dev/null 2>&1 || fail "docker compose（v2）が使えません"

API_PORT="${LAB_API_PORT:-18100}"
COLLECTOR_PORT="${LAB_COLLECTOR_PORT:-18101}"
for p in "$API_PORT" "$COLLECTOR_PORT"; do
  case "$p" in
    ''|*[!0-9]*) fail "ポート番号は数字で指定してください（LAB_API_PORT / LAB_COLLECTOR_PORT）: ${p}" ;;
  esac
  if [ "$p" -lt 1 ] || [ "$p" -gt 65535 ]; then
    fail "ポート番号は 1〜65535 で指定してください: ${p}"
  fi
done

echo "=== [preflight] 起動前の確認（Docker Engine の版・Compose の展開設定・同名プロジェクト） ==="
ENGINE="$(docker version -f '{{.Server.Version}}' 2>/dev/null)" || fail "Docker Engine に接続できません"
ENGINE_MAJOR="${ENGINE%%.*}"
case "$ENGINE_MAJOR" in
  ''|*[!0-9]*) fail "Docker Engine の版を読み取れません（${ENGINE}）" ;;
esac
[ "$ENGINE_MAJOR" -ge 28 ] || fail "Docker Engine ${ENGINE} では起動できません（28.0.0 以降が必要です。README を確かめてください）"
echo "DOCKER_ENGINE:${ENGINE}"

# Compose ファイルを展開した結果（環境変数・上書きファイルを反映したもの）を検査する
CONFIG_JSON="$(mktemp)"
LS_JSON="$(mktemp)"
trap 'rm -f "$CONFIG_JSON" "$LS_JSON"; on_exit' EXIT
docker compose config --format json >"$CONFIG_JSON" 2>/dev/null || fail "docker compose config を実行できません（Compose ファイルの書き方を確かめてください）"
docker compose ls -a --format json >"$LS_JSON" 2>/dev/null || echo "[]" >"$LS_JSON"

python3 - "$CONFIG_JSON" "$LS_JSON" "$(pwd -P)" "$API_PORT" "$COLLECTOR_PORT" <<'PY' || fail "上の項目を直してから起動してください"
import json, os, sys

cfg = json.load(open(sys.argv[1], encoding="utf-8"))
try:
    projects = json.load(open(sys.argv[2], encoding="utf-8")) or []
except Exception:
    projects = []
here, api_port, collector_port = sys.argv[3], sys.argv[4], sys.argv[5]
EXPECTED_NAME = "jusnity-cmdi-lab-media-main"
problems = []

name = cfg.get("name")
print(f"PROJECT:{name}")
if name != EXPECTED_NAME:
    problems.append(f"Compose のプロジェクト名が {EXPECTED_NAME} ではありません（{name}）。COMPOSE_PROJECT_NAME などで変えずに使ってください")

services = cfg.get("services") or {}
for need in ("gateway", "api", "db", "collector"):
    if need not in services:
        problems.append(f"サービス {need} がありません")

# 公開ポートは 127.0.0.1 だけ。既定の番号は LAB_API_PORT / LAB_COLLECTOR_PORT に合っていること
expected_pub = {("gateway", 80): api_port, ("collector", 9000): collector_port}
for sname, svc in services.items():
    for p in svc.get("ports") or []:
        host_ip = p.get("host_ip") or ""
        pub = str(p.get("published") or "")
        print(f"PORT:{sname} {host_ip or '(全アドレス)'}:{pub or '(自動)'} -> {p.get('target')}")
        if host_ip != "127.0.0.1":
            problems.append(f"サービス {sname} が 127.0.0.1 以外（{host_ip or '全アドレス'}）にポートを公開する設定です")
        want = expected_pub.get((sname, p.get("target")))
        if want is not None and pub != want:
            problems.append(f"サービス {sname} の公開ポート（{pub}）が指定（{want}）と違います")
    for key in ("privileged", "pid", "ipc", "uts", "userns_mode", "cgroup"):
        if svc.get(key) in (True, "host"):
            problems.append(f"サービス {sname} に {key} の指定があります（ホストとの分離が弱くなります）")
    if svc.get("network_mode"):
        problems.append(f"サービス {sname} に network_mode の指定があります（{svc.get('network_mode')}）")
    if svc.get("cap_add"):
        problems.append(f"サービス {sname} に cap_add の指定があります（{svc.get('cap_add')}）")
    # ホストの資源をコンテナに渡す指定（デバイス・ほかのコンテナのボリューム・ファイルの受け渡し）は使わない
    for key in ("devices", "device_cgroup_rules", "volumes_from", "configs", "secrets"):
        if svc.get(key):
            problems.append(f"サービス {sname} に {key} の指定があります（ホストやほかのコンテナの資源が渡ります）")
    for opt in svc.get("security_opt") or []:
        o = str(opt).replace("=", ":").lower()
        if "unconfined" in o or o == "label:disable":
            problems.append(f"サービス {sname} の security_opt に {opt} があります（ホストとの分離が弱くなります）")
    # マウントは、このフォルダの中のファイルを読み取り専用で渡す bind だけ（ホストのフォルダ・Docker のソケット・
    # 名前付きボリュームを、任意のコマンドを実行できるコンテナから読み書きさせない）。tmpfs はホストと共有しないので可
    for v in svc.get("volumes") or []:
        vtype, src, dst = v.get("type"), str(v.get("source") or ""), v.get("target")
        print(f"MOUNT:{sname} {vtype} {src or '(なし)'} -> {dst} read_only={v.get('read_only') is True}")
        if vtype != "bind":
            problems.append(f"サービス {sname} に {vtype} のマウント（{src or '名前なし'} -> {dst}）があります。"
                            "この教材で使うのは、このフォルダの中のファイルの読み取り専用 bind だけです")
            continue
        real = os.path.realpath(src)
        if not real.startswith(os.path.realpath(here) + os.sep):
            problems.append(f"サービス {sname} がこのフォルダの外（{src}）をマウントする設定です")
        if v.get("read_only") is not True:
            problems.append(f"サービス {sname} のマウント {src} -> {dst} が読み取り専用（:ro）ではありません")

# api（任意のコマンドを実行できる変換サーバー）は、internal かつ gateway_mode isolated のネットワークにだけ参加する
nets = cfg.get("networks") or {}
api = services.get("api") or {}
api_nets = list((api.get("networks") or {}).keys()) or ["default"]
for n in api_nets:
    spec = nets.get(n) or {}
    opts = spec.get("driver_opts") or {}
    internal = spec.get("internal") is True
    iso4 = opts.get("com.docker.network.bridge.gateway_mode_ipv4") == "isolated"
    iso6 = opts.get("com.docker.network.bridge.gateway_mode_ipv6") == "isolated"
    print(f"API_NETWORK:{n} internal={internal} gateway_mode_ipv4_isolated={iso4} gateway_mode_ipv6_isolated={iso6}")
    if not internal:
        problems.append(f"api が internal ではないネットワーク {n} に参加する設定です（外向きの経路ができます）")
    if not (iso4 and iso6):
        problems.append(f"ネットワーク {n} に gateway_mode の isolated（IPv4/IPv6）がありません（ホスト側にアドレスができます）")
if "NET_RAW" not in [str(c).upper() for c in (api.get("cap_drop") or [])] and "ALL" not in [str(c).upper() for c in (api.get("cap_drop") or [])]:
    problems.append("api の cap_drop に NET_RAW がありません")

# 同じプロジェクト名の環境が、別のフォルダから起動されていないこと（取り違えと、片方の down で両方消える事故を防ぐ）
for pj in projects if isinstance(projects, list) else []:
    if pj.get("Name") != EXPECTED_NAME:
        continue
    files = [f for f in str(pj.get("ConfigFiles") or "").split(",") if f]
    dirs = {os.path.realpath(os.path.dirname(f)) for f in files}
    print(f"EXISTING_PROJECT:{pj.get('Name')} status={pj.get('Status')} config={','.join(files)}")
    if dirs and dirs != {os.path.realpath(here)}:
        problems.append(f"同じプロジェクト名 {EXPECTED_NAME} の環境が別のフォルダ（{', '.join(sorted(dirs))}）にあります。"
                        f"そのフォルダで docker compose down -v を実行してから起動してください")

for p in problems:
    print("NG " + p, file=sys.stderr)
sys.exit(1 if problems else 0)
PY

echo "PREFLIGHT PASSED（このあと docker compose up -d --build で起動できます）"
