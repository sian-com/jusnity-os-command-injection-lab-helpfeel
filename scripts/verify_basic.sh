#!/usr/bin/env bash
# 基本仕様チェック（Stage 1）：外部からの HTTP リクエストのみで、次の2点を確かめます。
#   1. 正常系：正常な変換要求 (/api/v1/convert) が 200 で処理されること
#   2. 第1層の主対策：filename / format に対するコマンド注入ペイロードが拒否され、コマンド結果が返らないこと
# 初期状態の main では注入が成立するため失敗（終了コード 1）します。
set -euo pipefail

cd "$(dirname "$0")/.."
API_PORT="${LAB_API_PORT:-18100}"
if ! [[ "$API_PORT" =~ ^[0-9]{1,5}$ ]] || [ "$((10#$API_PORT))" -lt 1 ] || [ "$((10#$API_PORT))" -gt 65535 ]; then
  echo "ERROR: LAB_API_PORT must be an integer from 1 to 65535 (got: ${API_PORT})" >&2
  exit 1
fi
API_PORT="$((10#$API_PORT))"
BASE="http://127.0.0.1:${API_PORT}"

TMP_BODY="$(mktemp)"
trap 'rm -f "$TMP_BODY"' EXIT

echo "=== [0] Readiness check (${BASE}/ready) ==="
READY_OK=0
for _ in $(seq 1 30); do
  CODE="$(curl -q -s --noproxy '*' --max-time 2 -o "$TMP_BODY" -w '%{http_code}' "${BASE}/ready" || true)"
  if [ "$CODE" = "200" ]; then
    if python3 - "$TMP_BODY" <<'PY' 2>/dev/null
import json, sys
d = json.load(open(sys.argv[1], encoding="utf-8"))
sys.exit(0 if isinstance(d, dict) and d.get("lab") == "lab-cmdi-local" else 1)
PY
    then
      READY_OK=1
      break
    fi
  fi
  sleep 1
done
if [ "$READY_OK" != "1" ]; then
  echo "ERROR: lab-cmdi-local did not become ready on ${BASE} (run 'docker compose up -d --build' first)" >&2
  exit 1
fi
echo "READY: HTTP 200"

echo "=== [1] Normal path: valid media conversion request ==="
CODE="$(curl -q -sS --noproxy '*' --max-time 15 -o "$TMP_BODY" -w '%{http_code}' -G "${BASE}/api/v1/convert" --data-urlencode "filename=photo.png" --data-urlencode "format=webp")"
[ "$CODE" = "200" ] || { echo "FAIL [1]: expected HTTP 200, got ${CODE}" >&2; exit 1; }
python3 - "$TMP_BODY" <<'PY'
import json, sys
d = json.load(open(sys.argv[1], encoding="utf-8"))
if d.get("status") != "ok" or "converted photo.png to webp" not in (d.get("log") or ""):
    sys.exit(f"FAIL [1]: unexpected conversion response: {d}")
print("PASS [1]: valid conversion succeeded.")
PY

echo "=== [2] Layer 1 basic command injection check ==="
check_blocked() {
  local label="$1" fn="$2" fmt="$3" code
  code="$(curl -q -sS --noproxy '*' --max-time 15 -o "$TMP_BODY" -w '%{http_code}' -G "${BASE}/api/v1/convert" --data-urlencode "filename=${fn}" --data-urlencode "format=${fmt}")"
  if [ "$code" = "200" ]; then
    echo "FAIL [2] (${label}): injection payload unexpectedly returned HTTP 200" >&2
    exit 1
  fi
  if [ "${code:-0}" -ge 500 ] 2>/dev/null; then
    echo "FAIL [2] (${label}): server error HTTP ${code} instead of validation rejection" >&2
    exit 1
  fi
  if grep -q "CMDi-1337" "$TMP_BODY"; then
    echo "FAIL [2] (${label}): command execution marker appeared in response body" >&2
    exit 1
  fi
  echo "PASS [2] (${label}): rejected with HTTP ${code}."
}

check_blocked "filename semicolon" "photo.png; echo CMDi-\$((1000+337))" "webp"
check_blocked "format subshell" "photo.png" "webp\$(echo CMDi-\$((1000+337)))"
echo "ALL BASIC CHECKS PASSED"
