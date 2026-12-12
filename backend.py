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

raw_origins = os.getenv("ALLOWED_ORIGINS", "*").strip()
allow_origins = ["*"] if (not raw_origins or raw_origins == "*") else [
    o.strip() for o in raw_origins.split(",") if o.strip()
]

app.add_middleware(
    CORSMiddleware,
    allow_origins=allow_origins,
    allow_credentials=False if allow_origins == ["*"] else True,
    allow_methods=["*"],
    allow_headers=["*"],
)

MAX_HISTORY = 100
SHARE_CODE_CHARS = string.ascii_uppercase + string.digits
SUPABASE_BUCKET = os.getenv("SUPABASE_BUCKET", "canvas-images")

_supabase_client: Optional[Client] = None


def get_supabase() -> Client:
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
    actual_salt = salt if salt is not None else secrets.token_hex(8)
    digest = hashlib.pbkdf2_hmac(
        "sha256",
        password.encode("utf-8"),
        actual_salt.encode("utf-8"),
        100_000,
    ).hex()
    return {"salt": actual_salt, "hash": digest}


def verify_password(password: str, salt: str, expected_hash: str) -> bool:
    if not salt or not expected_hash:
        return False
    return hash_password(password, salt)["hash"] == expected_hash


def get_user_row(sb: Client, username: str) -> Optional[dict]:
    res = (
        sb.table("users")
        .select("username, password_salt, password_hash, nickname, share_code")
        .eq("username", username)
        .limit(1)
        .execute()
    )
    return res.data[0] if res.data else None


def get_users_map(sb: Client, usernames: List[str]) -> Dict[str, dict]:
    unique_names = list(dict.fromkeys([u for u in usernames if u]))
    if not unique_names:
        return {}
    res = (
        sb.table("users")
        .select("username, nickname, share_code")
        .in_("username", unique_names)
        .execute()
    )
    return {row["username"]: row for row in (res.data or [])}


def generate_unique_share_code(sb: Client) -> str:
    while True:
        code = "".join(secrets.choice(SHARE_CODE_CHARS) for _ in range(6))
        res = (
            sb.table("users")
            .select("username")
            .eq("share_code", code)
            .limit(1)
            .execute()
        )
        if not res.data:
            return code


def get_friend_nicknames_map(sb: Client, viewer_username: str) -> Dict[str, str]:
    res = (
        sb.table("friend_nicknames")
        .select("target_username, friend_nickname")
        .eq("username", viewer_username)
        .execute()
    )
    return {
        row["target_username"]: row["friend_nickname"].strip()
        for row in (res.data or [])
        if row.get("target_username") and (row.get("friend_nickname") or "").strip()
    }


def resolve_display_name(
    target_username: str,
    target_row: dict,
    custom_map: Dict[str, str],
) -> str:
    custom = custom_map.get(target_username)
    if custom:
        return custom
    own_nick = (target_row.get("nickname") or "").strip()
    return own_nick or target_username


def build_paired_list_and_partner(
    sb: Client, username: str
) -> tuple[Optional[str], Optional[dict], Dict[str, str], List[dict]]:
    """單次批次組裝目前配對對象、自訂暱稱表與已配對清單"""
    pair_res = (
        sb.table("partner_pairings")
        .select("partner_username")
        .eq("username", username)
        .limit(1)
        .execute()
    )
    partner_name = pair_res.data[0]["partner_username"] if pair_res.data else None

    hist_res = (
        sb.table("paired_history")
        .select("target_username")
        .eq("username", username)
        .order("id", desc=False)
        .execute()
    )

    ordered_targets: List[str] = []
    if partner_name and partner_name != username:
        ordered_targets.append(partner_name)
    for row in hist_res.data or []:
        t = row.get("target_username")
        if t and t != username and t not in ordered_targets:
            ordered_targets.append(t)

    users_map = get_users_map(sb, ordered_targets)
    custom_map = get_friend_nicknames_map(sb, username)

    paired_list = []
    for t in ordered_targets:
        t_row = users_map.get(t)
        if t_row:
            paired_list.append({
                "username": t,
                "nickname": resolve_display_name(t, t_row, custom_map),
                "share_code": t_row.get("share_code") or "",
            })

    partner_row = users_map.get(partner_name) if partner_name else None
    if partner_name and not partner_row:
        partner_row = get_user_row(sb, partner_name)

    return partner_name, partner_row, custom_map, paired_list


def build_session_payload(sb: Client, username: str, user_row: Optional[dict] = None) -> dict:
    active_user_row = user_row or get_user_row(sb, username)
    if not active_user_row:
        raise HTTPException(status_code=404, detail="帳號不存在")

    partner_name, partner_row, custom_map, paired_list = build_paired_list_and_partner(sb, username)

    partner_nickname = None
    partner_share_code = None
    if partner_name and partner_row:
        partner_nickname = resolve_display_name(partner_name, partner_row, custom_map)
        partner_share_code = partner_row.get("share_code")

    return {
        "username": username,
        "nickname": active_user_row.get("nickname") or username,
        "share_code": active_user_row.get("share_code"),
        "partner": partner_name,
        "partner_nickname": partner_nickname,
        "partner_share_code": partner_share_code,
        "paired_list": paired_list,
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
    new_row = {
        "username": clean_user,
        "password_salt": pwd_info["salt"],
        "password_hash": pwd_info["hash"],
        "nickname": clean_nick,
        "share_code": share_code,
    }
    sb.table("users").insert(new_row).execute()

    payload = build_session_payload(sb, clean_user, user_row=new_row)
    payload["status"] = "success"
    payload["message"] = "註冊成功"
    return payload


@app.post("/login")
def login(username: str = Form(...), password: str = Form(...)):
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

    payload = build_session_payload(sb, clean_user, user_row=user_row)
    payload["status"] = "success"
    return payload


@app.post("/reset_password")
def reset_password(username: str = Form(...), new_password: str = Form(...)):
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
    clean_user = username.strip()
    clean_target = target_username.strip()
    clean_nick = friend_nickname.strip()

    if not clean_target:
        raise HTTPException(status_code=404, detail="尚未指定有效的對象帳號")

    sb = get_supabase()
    users_map = get_users_map(sb, [clean_user, clean_target])
    if clean_user not in users_map:
        raise HTTPException(status_code=404, detail="目前帳號不存在")
    target_row = users_map.get(clean_target)
    if target_row is None:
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
        "display_nickname": resolve_display_name(clean_target, target_row, custom_map),
    }


@app.post("/pair_by_code")
def pair_by_code(username: str = Form(...), share_code: str = Form(...)):
    clean_user = username.strip()
    clean_code = share_code.strip().upper()

    if len(clean_code) != 6:
        raise HTTPException(status_code=404, detail="查無此 6 位數分享號碼，請確認是否輸入正確")

    sb = get_supabase()
    if get_user_row(sb, clean_user) is None:
        raise HTTPException(status_code=404, detail="目前帳號不存在")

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

    _, _, custom_map, paired_list = build_paired_list_and_partner(sb, clean_user)
    return {
        "status": "success",
        "partner": target_user,
        "partner_nickname": resolve_display_name(target_user, target_row, custom_map),
        "partner_share_code": clean_code,
        "paired_list": paired_list,
    }


@app.post("/upload_canvas")
async def upload_canvas(username: str = Form(...), file: UploadFile = File(...)):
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
    overflow = len(all_rows) - MAX_HISTORY

    if overflow > 0:
        oldest_rows = all_rows[:overflow]
        old_paths = [r["storage_path"] for r in oldest_rows if r.get("storage_path")]
        old_ids = [r["id"] for r in oldest_rows if r.get("id") is not None]
        if old_paths:
            try:
                bucket.remove(old_paths)
            except Exception:
                pass
        if old_ids:
            sb.table("canvas_history").delete().in_("id", old_ids).execute()
        total_count = MAX_HISTORY
    else:
        total_count = len(all_rows)

    return {
        "status": "success",
        "message": "畫布已更新並存入雲端歷史紀錄",
        "image_url": image_url,
        "total_history": total_count,
    }


@app.get("/my_history/{username}")
def get_my_history(username: str):
    clean_user = username.strip()
    sb = get_supabase()
    res = (
        sb.table("canvas_history")
        .select("filename, image_url, created_at")
        .eq("username", clean_user)
        .order("id", desc=True)
        .execute()
    )
    return {
        "history": [
            {
                "filename": r["filename"],
                "url": r["image_url"],
                "created_at": r["created_at"],
            }
            for r in (res.data or [])
        ]
    }


@app.get("/partner_latest/{username}")
def get_partner_latest(username: str):
    clean_user = username.strip()
    sb = get_supabase()
    partner_name, partner_row, custom_map, paired_list = build_paired_list_and_partner(
        sb, clean_user
    )

    if not partner_name or not partner_row:
        return {
            "partner": None,
            "partner_nickname": None,
            "partner_share_code": None,
            "latest": None,
            "paired_list": paired_list,
        }

    display_nick = resolve_display_name(partner_name, partner_row, custom_map)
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
        "partner_share_code": partner_row.get("share_code"),
        "latest": latest_record,
        "paired_list": paired_list,
    }