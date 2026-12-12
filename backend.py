import hashlib
import os
import secrets
import string
from datetime import datetime
from typing import Dict, List, Optional

from fastapi import FastAPI, File, Form, HTTPException, UploadFile
from fastapi.middleware.cors import CORSMiddleware
from supabase import Client, create_client

app = FastAPI(title="抒發畫布雲端後端伺服器")

# 設定 CORS，讓未來的 HTML5 前端網頁可跨網域呼叫 API
raw_origins = os.getenv("ALLOWED_ORIGINS", "*").strip()
if raw_origins == "*" or not raw_origins:
    allow_origins = ["*"]
else:
    allow_origins = [o.strip() for o in raw_origins.split(",") if o.strip()]

app.add_middleware(
    CORSMiddleware,
    allow_origins=allow_origins,
    allow_credentials=False if allow_origins == ["*"] else True,
    allow_methods=["*"],
    allow_headers=["*"],
)

MAX_HISTORY = 100
SHARE_CODE_CHARS = string.ascii_uppercase + string.digits
SUPABASE_BUCKET = os.getenv("SUPABASE_BUCKET", "Tony7787's moodcanva")

_supabase_client: Optional[Client] = None


def get_supabase() -> Client:
    """延遲初始化 Supabase Client，確保 Render 環境變數已載入"""
    global _supabase_client
    if _supabase_client is None:
        url = os.getenv("SUPABASE_URL", "").strip()
        key = os.getenv("SUPABASE_KEY", "").strip()
        if not url or not key:
            raise HTTPException(
                status_code=500,
                detail="伺服器尚未設定 SUPABASE_URL 或 SUPABASE_KEY 環境變數",
            )
        _supabase_client = create_client(url, key)
    return _supabase_client


def hash_password(password: str, salt: Optional[str] = None) -> dict:
    """使用加鹽 PBKDF2 雜湊密碼"""
    if salt is None:
        salt = secrets.token_hex(8)
    digest = hashlib.pbkdf2_hmac(
        "sha256",
        password.encode("utf-8"),
        salt.encode("utf-8"),
        100_000,
    ).hex()
    return {"salt": salt, "hash": digest}


def verify_password(password: str, salt: str, expected_hash: str) -> bool:
    """驗證輸入密碼是否與資料庫儲存的雜湊相符"""
    if not salt or not expected_hash:
        return False
    computed = hash_password(password, salt)
    return computed["hash"] == expected_hash


def get_user_row(sb: Client, username: str) -> Optional[dict]:
    res = (
        sb.table("users")
        .select("username, password_salt, password_hash, nickname, share_code")
        .eq("username", username)
        .limit(1)
        .execute()
    )
    rows = res.data or []
    return rows[0] if rows else None


def share_code_exists(sb: Client, code: str) -> bool:
    res = (
        sb.table("users")
        .select("username")
        .eq("share_code", code)
        .limit(1)
        .execute()
    )
    return bool(res.data)


def generate_unique_share_code(sb: Client) -> str:
    """產生全系統唯一且終身綁定的 6 位數英數混雜分享碼"""
    while True:
        code = "".join(secrets.choice(SHARE_CODE_CHARS) for _ in range(6))
        if not share_code_exists(sb, code):
            return code


def get_friend_nicknames_map(sb: Client, viewer_username: str) -> Dict[str, str]:
    res = (
        sb.table("friend_nicknames")
        .select("target_username, friend_nickname")
        .eq("username", viewer_username)
        .execute()
    )
    mapping: Dict[str, str] = {}
    for r in res.data or []:
        t_user = r.get("target_username")
        f_nick = (r.get("friend_nickname") or "").strip()
        if t_user and f_nick:
            mapping[t_user] = f_nick
    return mapping


def resolve_display_name(
    viewer_username: str,
    target_username: str,
    target_row: dict,
    custom_map: Dict[str, str],
) -> str:
    """顯示名稱優先順序：自訂朋友暱稱 > 對方自己的暱稱 > 對方帳號名"""
    if target_username in custom_map and custom_map[target_username].strip():
        return custom_map[target_username].strip()
    own_nick = (target_row.get("nickname") or "").strip()
    return own_nick or target_username


def get_paired_list_cloud(sb: Client, username: str, current_partner: Optional[str]) -> List[dict]:
    """取得曾配對過的對象清單（套用自訂朋友暱稱）"""
    hist_res = (
        sb.table("paired_history")
        .select("target_username, id")
        .eq("username", username)
        .order("id", desc=False)
        .execute()
    )
    raw_targets = [r["target_username"] for r in (hist_res.data or []) if r.get("target_username")]

    ordered_targets: List[str] = []
    if current_partner and current_partner != username:
        ordered_targets.append(current_partner)
    for t in raw_targets:
        if t != username and t not in ordered_targets:
            ordered_targets.append(t)

    if not ordered_targets:
        return []

    users_res = (
        sb.table("users")
        .select("username, nickname, share_code")
        .in_("username", ordered_targets)
        .execute()
    )
    users_map = {u["username"]: u for u in (users_res.data or [])}
    custom_map = get_friend_nicknames_map(sb, username)

    result = []
    for t in ordered_targets:
        t_row = users_map.get(t)
        if not t_row:
            continue
        result.append({
            "username": t,
            "nickname": resolve_display_name(username, t, t_row, custom_map),
            "share_code": t_row.get("share_code") or "",
        })
    return result


def build_session_payload(sb: Client, username: str) -> dict:
    user_row = get_user_row(sb, username)
    if not user_row:
        raise HTTPException(status_code=404, detail="帳號不存在")

    pair_res = (
        sb.table("partner_pairings")
        .select("partner_username")
        .eq("username", username)
        .limit(1)
        .execute()
    )
    partner_name = pair_res.data[0]["partner_username"] if pair_res.data else None

    partner_nickname = None
    partner_share_code = None
    if partner_name:
        p_row = get_user_row(sb, partner_name)
        if p_row:
            custom_map = get_friend_nicknames_map(sb, username)
            partner_nickname = resolve_display_name(username, partner_name, p_row, custom_map)
            partner_share_code = p_row.get("share_code")

    return {
        "username": username,
        "nickname": user_row.get("nickname") or username,
        "share_code": user_row.get("share_code"),
        "partner": partner_name,
        "partner_nickname": partner_nickname,
        "partner_share_code": partner_share_code,
        "paired_list": get_paired_list_cloud(sb, username, partner_name),
    }


@app.get("/health")
def health_check():
    return {"status": "ok", "storage": "supabase"}


@app.post("/register")
def register(
    username: str = Form(...),
    password: str = Form(...),
    nickname: str = Form(""),
):
    """註冊新帳號：檢查帳號重複，建立帳密雜湊、暱稱與終身 6 位數分享碼"""
    clean_user = username.strip()
    clean_pwd = password.strip()
    clean_nick = (nickname or "").strip() or clean_user

    if not clean_user or not clean_pwd:
        raise HTTPException(status_code=400, detail="帳號與密碼不可為空")

    sb = get_supabase()
    if get_user_row(sb, clean_user) is not None:
        raise HTTPException(status_code=409, detail="帳號重複")

    pwd_info = hash_password(clean_pwd)
    share_code = generate_unique_share_code(sb)

    sb.table("users").insert({
        "username": clean_user,
        "password_salt": pwd_info["salt"],
        "password_hash": pwd_info["hash"],
        "nickname": clean_nick,
        "share_code": share_code,
    }).execute()

    payload = build_session_payload(sb, clean_user)
    payload["status"] = "success"
    payload["message"] = "註冊成功"
    return payload


@app.post("/login")
def login(username: str = Form(...), password: str = Form(...)):
    """登入驗證：檢查帳號是否存在與密碼是否正確"""
    clean_user = username.strip()
    clean_pwd = password.strip()

    if not clean_user or not clean_pwd:
        raise HTTPException(status_code=400, detail="帳號與密碼不可為空")

    sb = get_supabase()
    user_row = get_user_row(sb, clean_user)
    if user_row is None:
        raise HTTPException(status_code=404, detail="查無此帳號，請先註冊")

    if not verify_password(
        clean_pwd,
        user_row.get("password_salt", ""),
        user_row.get("password_hash", ""),
    ):
        raise HTTPException(status_code=401, detail="密碼錯誤")

    payload = build_session_payload(sb, clean_user)
    payload["status"] = "success"
    return payload


@app.post("/reset_password")
def reset_password(username: str = Form(...), new_password: str = Form(...)):
    """忘記密碼重設"""
    clean_user = username.strip()
    clean_pwd = new_password.strip()

    if not clean_user or not clean_pwd:
        raise HTTPException(status_code=400, detail="帳號與新密碼不可為空")

    sb = get_supabase()
    if get_user_row(sb, clean_user) is None:
        raise HTTPException(status_code=404, detail="查無此帳號")

    pwd_info = hash_password(clean_pwd)
    sb.table("users").update({
        "password_salt": pwd_info["salt"],
        "password_hash": pwd_info["hash"],
    }).eq("username", clean_user).execute()

    return {
        "status": "success",
        "username": clean_user,
        "message": "密碼已重設，請使用新密碼登入",
    }


@app.post("/update_nickname")
def update_nickname(username: str = Form(...), nickname: str = Form(...)):
    """更新自己在別人畫面中顯示的暱稱"""
    clean_user = username.strip()
    clean_nick = nickname.strip()

    if not clean_nick:
        raise HTTPException(status_code=400, detail="暱稱不可為空")

    sb = get_supabase()
    if get_user_row(sb, clean_user) is None:
        raise HTTPException(status_code=404, detail="帳號不存在")

    sb.table("users").update({"nickname": clean_nick}).eq("username", clean_user).execute()

    return {
        "status": "success",
        "username": clean_user,
        "nickname": clean_nick,
    }


@app.post("/set_friend_nickname")
def set_friend_nickname(
    username: str = Form(...),
    target_username: str = Form(...),
    friend_nickname: str = Form(...),
):
    """為指定對象設定自己在畫面中看到的「對方暱稱」"""
    clean_user = username.strip()
    clean_target = target_username.strip()
    clean_nick = friend_nickname.strip()

    sb = get_supabase()
    if get_user_row(sb, clean_user) is None:
        raise HTTPException(status_code=404, detail="目前帳號不存在")

    target_row = get_user_row(sb, clean_target)
    if not clean_target or target_row is None:
        raise HTTPException(status_code=404, detail="尚未指定有效的對象帳號")

    if clean_nick:
        sb.table("friend_nicknames").upsert({
            "username": clean_user,
            "target_username": clean_target,
            "friend_nickname": clean_nick,
        }).execute()
    else:
        sb.table("friend_nicknames").delete().eq("username", clean_user).eq(
            "target_username", clean_target
        ).execute()

    custom_map = get_friend_nicknames_map(sb, clean_user)
    return {
        "status": "success",
        "target_username": clean_target,
        "display_nickname": resolve_display_name(clean_user, clean_target, target_row, custom_map),
    }


@app.post("/pair_by_code")
def pair_by_code(username: str = Form(...), share_code: str = Form(...)):
    """透過 6 位數分享號碼配對，並寫入已配對清單"""
    clean_user = username.strip()
    clean_code = share_code.strip().upper()

    sb = get_supabase()
    if get_user_row(sb, clean_user) is None:
        raise HTTPException(status_code=404, detail="目前帳號不存在")

    if len(clean_code) != 6:
        raise HTTPException(status_code=404, detail="查無此 6 位數分享號碼，請確認是否輸入正確")

    code_res = (
        sb.table("users")
        .select("username, nickname, share_code")
        .eq("share_code", clean_code)
        .limit(1)
        .execute()
    )
    if not code_res.data:
        raise HTTPException(status_code=404, detail="查無此 6 位數分享號碼，請確認是否輸入正確")

    target_row = code_res.data[0]
    target_user = target_row["username"]
    if target_user == clean_user:
        raise HTTPException(status_code=400, detail="不能輸入自己的分享號碼進行配對")

    sb.table("partner_pairings").upsert({
        "username": clean_user,
        "partner_username": target_user,
    }).execute()

    sb.table("paired_history").upsert(
        {
            "username": clean_user,
            "target_username": target_user,
        },
        on_conflict="username,target_username",
    ).execute()

    custom_map = get_friend_nicknames_map(sb, clean_user)
    return {
        "status": "success",
        "partner": target_user,
        "partner_nickname": resolve_display_name(clean_user, target_user, target_row, custom_map),
        "partner_share_code": clean_code,
        "paired_list": get_paired_list_cloud(sb, clean_user, target_user),
    }


@app.post("/upload_canvas")
async def upload_canvas(username: str = Form(...), file: UploadFile = File(...)):
    """上傳 PNG 至 Supabase Storage 並寫入歷史紀錄（超過 100 張自動刪除最舊的）"""
    clean_user = username.strip()
    sb = get_supabase()
    if get_user_row(sb, clean_user) is None:
        raise HTTPException(status_code=404, detail="帳號不存在")

    file_bytes = await file.read()
    if not file_bytes:
        raise HTTPException(status_code=400, detail="上傳的畫布檔案為空")

    timestamp = datetime.now().strftime("%Y%m%d_%H%M%S_%f")
    filename = f"{clean_user}_{timestamp}.png"
    storage_path = f"{clean_user}/{filename}"

    bucket = sb.storage.from_(SUPABASE_BUCKET)
    bucket.upload(
        path=storage_path,
        file=file_bytes,
        file_options={"content-type": "image/png", "upsert": "true"},
    )
    image_url = bucket.get_public_url(storage_path)
    created_at = datetime.now().strftime("%Y-%m-%d %H:%M:%S")

    sb.table("canvas_history").insert({
        "username": clean_user,
        "filename": filename,
        "storage_path": storage_path,
        "image_url": image_url,
        "created_at": created_at,
    }).execute()

    all_rows_res = (
        sb.table("canvas_history")
        .select("id, storage_path")
        .eq("username", clean_user)
        .order("id", desc=False)
        .execute()
    )
    all_rows = all_rows_res.data or []

    while len(all_rows) > MAX_HISTORY:
        oldest = all_rows.pop(0)
        old_path = oldest.get("storage_path")
        if old_path:
            try:
                bucket.remove([old_path])
            except Exception:
                pass
        if oldest.get("id") is not None:
            sb.table("canvas_history").delete().eq("id", oldest["id"]).execute()

    return {
        "status": "success",
        "message": "畫布已更新並存入雲端歷史紀錄",
        "image_url": image_url,
        "total_history": len(all_rows),
    }


@app.get("/my_history/{username}")
def get_my_history(username: str):
    """取得自己的歷史畫布（由新到舊）"""
    clean_user = username.strip()
    sb = get_supabase()
    res = (
        sb.table("canvas_history")
        .select("filename, image_url, created_at")
        .eq("username", clean_user)
        .order("id", desc=True)
        .execute()
    )
    records = [
        {
            "filename": r["filename"],
            "url": r["image_url"],
            "created_at": r["created_at"],
        }
        for r in (res.data or [])
    ]
    return {"history": records}


@app.get("/partner_latest/{username}")
def get_partner_latest(username: str):
    """取得已配對對象的最新畫布與顯示暱稱"""
    clean_user = username.strip()
    sb = get_supabase()
    paired_list = get_paired_list_cloud(
        sb,
        clean_user,
        None,
    )

    pair_res = (
        sb.table("partner_pairings")
        .select("partner_username")
        .eq("username", clean_user)
        .limit(1)
        .execute()
    )
    partner_name = pair_res.data[0]["partner_username"] if pair_res.data else None
    paired_list = get_paired_list_cloud(sb, clean_user, partner_name)

    if not partner_name:
        return {
            "partner": None,
            "partner_nickname": None,
            "partner_share_code": None,
            "latest": None,
            "paired_list": paired_list,
        }

    p_row = get_user_row(sb, partner_name)
    if not p_row:
        return {
            "partner": None,
            "partner_nickname": None,
            "partner_share_code": None,
            "latest": None,
            "paired_list": paired_list,
        }

    custom_map = get_friend_nicknames_map(sb, clean_user)
    display_nick = resolve_display_name(clean_user, partner_name, p_row, custom_map)

    latest_res = (
        sb.table("canvas_history")
        .select("filename, image_url, created_at")
        .eq("username", partner_name)
        .order("id", desc=True)
        .limit(1)
        .execute()
    )
    latest_record = None
    if latest_res.data:
        row = latest_res.data[0]
        latest_record = {
            "filename": row["filename"],
            "url": row["image_url"],
            "created_at": row["created_at"],
        }

    return {
        "partner": partner_name,
        "partner_nickname": display_nick,
        "partner_share_code": p_row.get("share_code"),
        "latest": latest_record,
        "paired_list": paired_list,
    }