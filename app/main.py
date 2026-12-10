import os
import subprocess
import uuid

from fastapi import FastAPI, Query
from fastapi.responses import JSONResponse
import psycopg

from lab_guard import LabLocalOnly

app = FastAPI(title="Lab Convert Server (Vulnerable Lab)")
# 教材用の安全装置（演習で直す対象ではない。app/lab_guard.py を参照）
app.add_middleware(LabLocalOnly)

LAB_ID = "lab-cmdi-local"

DB_DSN = os.environ.get(
    "DATABASE_URL",
    "postgresql://lab_app:lab_only_app_pw@db:5432/lab_meta",
)


@app.get("/health")
def health():
    return {"status": "ok", "lab": LAB_ID, "mode": "vulnerable"}


@app.get("/ready")
def ready():
    # DB に接続でき、変換結果を登録できる状態（初期化が終わっている）かを確かめる
    try:
        with psycopg.connect(DB_DSN, connect_timeout=3) as conn:
            with conn.cursor() as cur:
                cur.execute("SELECT has_any_column_privilege('image_metadata', 'INSERT')")
                can_insert = cur.fetchone()[0]
        if can_insert:
            return {"status": "ready", "lab": LAB_ID, "mode": "vulnerable"}
    except Exception:
        pass
    return JSONResponse(status_code=503, content={"status": "not_ready", "lab": LAB_ID})


@app.get("/api/v1/convert")
def convert(filename: str = Query(..., description="アップロードされたファイル名"),
            format: str = Query("webp", description="出力形式")):
    """
    「アップロードされたファイルを変換する処理」を模した脆弱な実装（教材用の創作）。
    アンチパターン：
      1) 外部からの入力値（filename, format）をそのままシェルコマンド文字列に連結している
      2) shell=True で実行しているため、; や $() などのメタ文字でコマンドが追加実行される
    """
    cmd = f"sh /app/convert.sh {filename} {format}"
    proc = subprocess.run(cmd, shell=True, capture_output=True, text=True, timeout=10)
    log = (proc.stdout or "") + (proc.stderr or "")

    image_id = uuid.uuid4().hex[:16]
    try:
        with psycopg.connect(DB_DSN, connect_timeout=3) as conn:
            with conn.cursor() as cur:
                cur.execute(
                    "INSERT INTO image_metadata "
                    "(image_id, uploader_ip, user_agent, title, ocr_text) "
                    "VALUES (%s, %s, %s, %s, %s)",
                    (image_id, "127.0.0.1", "lab-agent", filename[:128], ""),
                )
            conn.commit()
    except Exception:
        return JSONResponse(status_code=500, content={"status": "error", "detail": "metadata_store_failed"})

    return {"status": "ok", "image_id": image_id, "log": log}
