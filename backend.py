import hashlib
import json
import os
import secrets
import shutil
import string
from datetime import datetime
from typing import Dict, List
from fastapi import FastAPI, UploadFile, File, Form, HTTPException
from fastapi.staticfiles import StaticFiles

app = FastAPI(title="抒發畫布後端伺服器")

UPLOAD_DIR = "uploads"
os.makedirs(UPLOAD_DIR, exist_ok=True)

DB_FILE = "canvas_data.json"
app.mount("/images", StaticFiles(directory=UPLOAD_DIR), name="images")

MAX_HISTORY = 100
SHARE_CODE_CHARS = string.ascii_uppercase + string.digits


def hash_password(password: str, salt: str = None) -> dict:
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


def verify_password(password: str, auth_record: dict) -> bool:
    """驗證密碼是否與儲存雜湊相符"""
    if not auth_record:
        return False
    computed = hash_password(password, auth_record["salt"])
    return computed["hash"] == auth_record["hash"]


def load_db() -> dict:
    """讀取本機 JSON 資料庫"""
    if os.path.exists(DB_FILE):
        try:
            with open(DB_FILE, "r", encoding="utf-8") as f:
                data = json.load(f)
                return {
                    "users": data.get("users", {}),
                    "code_to_user": data.get("code_to_user", {}),
                    "history": data.get("history", {}),
                    "partners": data.get("partners", {}),
                    "paired_history": data.get("paired_history", {}),
                    "friend_nicknames": data.get("friend_nicknames", {}),
                }
        except Exception:
            pass
    return {
        "users": {},
        "code_to_user": {},
        "history": {},
        "partners": {},
        "paired_history": {},
        "friend_nicknames": {},
    }


def save_db():
    """持久化寫入 JSON 檔"""
    with open(DB_FILE, "w", encoding="utf-8") as f:
        json.dump(
            {
                "users": users_db,
                "code_to_user": code_to_user_db,
                "history": history_db,
                "partners": partner_db,
                "paired_history": paired_history_db,
                "friend_nicknames": friend_nicknames_db,
            },
            f,
            ensure_ascii=False,
            indent=2,
        )


db_state = load_db()
users_db: Dict[str, dict] = db_state["users"]
code_to_user_db: Dict[str, str] = db_state["code_to_user"]
history_db: Dict[str, List[dict]] = db_state["history"]
partner_db: Dict[str, str] = db_state["partners"]
paired_history_db: Dict[str, List[str]] = db_state["paired_history"]
friend_nicknames_db: Dict[str, Dict[str, str]] = db_state["friend_nicknames"]


def generate_unique_share_code() -> str:
    """產生獨立唯一且終身綁定的 6 位數分享號碼（英數混雜大寫）"""
    while True:
        code = "".join(secrets.choice(SHARE_CODE_CHARS) for _ in range(6))
        if code not in code_to_user_db:
            return code


def ensure_user_record(username: str, password: str = None, nickname: str = None):
    clean_user = username.strip()
    if clean_user not in users_db:
        share_code = generate_unique_share_code()
        clean_nick = (nickname or "").strip() or clean_user
        users_db[clean_user] = {
            "auth": hash_password(password or "1234"),
            "nickname": clean_nick,
            "share_code": share_code,
        }
        code_to_user_db[share_code] = clean_user
    else:
        u_rec = users_db[clean_user]
        if not u_rec.get("share_code"):
            share_code = generate_unique_share_code()
            u_rec["share_code"] = share_code
            code_to_user_db[share_code] = clean_user
        if not u_rec.get("nickname"):
            u_rec["nickname"] = clean_user
        if nickname and nickname.strip():
            u_rec["nickname"] = nickname.strip()

    history_db.setdefault(clean_user, [])
    paired_history_db.setdefault(clean_user, [])
    friend_nicknames_db.setdefault(clean_user, {})
    save_db()
    return users_db[clean_user]


def get_display_name_for_viewer(viewer_username: str, target_username: str) -> str:
    """
    取得 viewer 看到的 target 顯示名稱：
    1. 若 viewer 有替 target 設定自訂「對方暱稱」 -> 優先使用
    2. 否則使用 target 自己的暱稱
    3. 最後退回 target 帳號名
    """
    custom_map = friend_nicknames_db.get(viewer_username, {})
    custom_nick = (custom_map.get(target_username) or "").strip()
    if custom_nick:
        return custom_nick

    target_rec = users_db.get(target_username, {})
    return (target_rec.get("nickname") or "").strip() or target_username


def get_paired_list(username: str) -> List[dict]:
    """取得該帳號曾配對過的對象清單（去重並保留順序，套用自訂朋友暱稱）"""
    clean_user = username.strip()
    raw_list = paired_history_db.get(clean_user, [])
    current_p = partner_db.get(clean_user)

    ordered_targets: List[str] = []
    if current_p and current_p in users_db and current_p != clean_user:
        ordered_targets.append(current_p)
    for t in raw_list:
        if t in users_db and t != clean_user and t not in ordered_targets:
            ordered_targets.append(t)

    result = []
    for t in ordered_targets:
        t_rec = users_db[t]
        result.append({
            "username": t,
            "nickname": get_display_name_for_viewer(clean_user, t),
            "share_code": t_rec.get("share_code") or "",
        })
    return result


def build_user_session_payload(username: str) -> dict:
    clean_user = username.strip()
    u_rec = users_db[clean_user]
    partner_name = partner_db.get(clean_user)
    partner_rec = users_db.get(partner_name) if partner_name else None

    return {
        "username": clean_user,
        "nickname": u_rec.get("nickname") or clean_user,
        "share_code": u_rec.get("share_code"),
        "partner": partner_name,
        "partner_nickname": get_display_name_for_viewer(clean_user, partner_name) if partner_name else None,
        "partner_share_code": partner_rec.get("share_code") if partner_rec else None,
        "paired_list": get_paired_list(clean_user),
    }


@app.post("/register")
def register(
    username: str = Form(...),
    password: str = Form(...),
    nickname: str = Form(""),
):
    """註冊新帳號：檢查帳號重複，建立帳密、暱稱與終身 6 位數分享碼"""
    clean_user = username.strip()
    clean_pwd = password.strip()
    clean_nick = (nickname or "").strip() or clean_user

    if not clean_user or not clean_pwd:
        raise HTTPException(status_code=400, detail="帳號與密碼不可為空")

    if clean_user in users_db:
        raise HTTPException(status_code=409, detail="帳號重複")

    ensure_user_record(clean_user, password=clean_pwd, nickname=clean_nick)
    payload = build_user_session_payload(clean_user)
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

    if clean_user not in users_db:
        raise HTTPException(status_code=404, detail="查無此帳號，請先註冊")

    u_rec = ensure_user_record(clean_user)
    if not verify_password(clean_pwd, u_rec.get("auth")):
        raise HTTPException(status_code=401, detail="密碼錯誤")

    payload = build_user_session_payload(clean_user)
    payload["status"] = "success"
    return payload


@app.post("/reset_password")
def reset_password(username: str = Form(...), new_password: str = Form(...)):
    """忘記密碼重設：驗證帳號存在後更新雜湊密碼"""
    clean_user = username.strip()
    clean_pwd = new_password.strip()

    if not clean_user or not clean_pwd:
        raise HTTPException(status_code=400, detail="帳號與新密碼不可為空")

    if clean_user not in users_db:
        raise HTTPException(status_code=404, detail="查無此帳號")

    users_db[clean_user]["auth"] = hash_password(clean_pwd)
    save_db()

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

    if clean_user not in users_db:
        raise HTTPException(status_code=404, detail="帳號不存在")
    if not clean_nick:
        raise HTTPException(status_code=400, detail="暱稱不可為空")

    users_db[clean_user]["nickname"] = clean_nick
    save_db()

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
    """為指定對象設定自己在畫面中看到的「對方暱稱」（方便區分同名暱稱）"""
    clean_user = username.strip()
    clean_target = target_username.strip()
    clean_nick = friend_nickname.strip()

    if clean_user not in users_db:
        raise HTTPException(status_code=404, detail="目前帳號不存在")
    if not clean_target or clean_target not in users_db:
        raise HTTPException(status_code=404, detail="尚未指定有效的對象帳號")

    friend_nicknames_db.setdefault(clean_user, {})
    if clean_nick:
        friend_nicknames_db[clean_user][clean_target] = clean_nick
    else:
        friend_nicknames_db[clean_user].pop(clean_target, None)

    save_db()

    return {
        "status": "success",
        "target_username": clean_target,
        "display_nickname": get_display_name_for_viewer(clean_user, clean_target),
    }


@app.post("/pair_by_code")
def pair_by_code(username: str = Form(...), share_code: str = Form(...)):
    """透過 6 位數分享號碼配對，並記錄至已配對清單供下拉選單快速查看"""
    clean_user = username.strip()
    clean_code = share_code.strip().upper()

    if clean_user not in users_db:
        raise HTTPException(status_code=404, detail="目前帳號不存在")

    if len(clean_code) != 6 or clean_code not in code_to_user_db:
        raise HTTPException(status_code=404, detail="查無此 6 位數分享號碼，請確認是否輸入正確")

    target_user = code_to_user_db[clean_code]
    if target_user == clean_user:
        raise HTTPException(status_code=400, detail="不能輸入自己的分享號碼進行配對")

    partner_db[clean_user] = target_user
    history_db.setdefault(target_user, [])
    paired_history_db.setdefault(clean_user, [])
    if target_user not in paired_history_db[clean_user]:
        paired_history_db[clean_user].append(target_user)
    save_db()

    return {
        "status": "success",
        "partner": target_user,
        "partner_nickname": get_display_name_for_viewer(clean_user, target_user),
        "partner_share_code": clean_code,
        "paired_list": get_paired_list(clean_user),
    }


@app.post("/upload_canvas")
async def upload_canvas(username: str = Form(...), file: UploadFile = File(...)):
    """上傳畫布並存入歷史紀錄（超過 100 張自動刪除最舊的）"""
    clean_user = username.strip()
    if clean_user not in users_db:
        raise HTTPException(status_code=404, detail="帳號不存在")

    timestamp = datetime.now().strftime("%Y%m%d_%H%M%S_%f")
    filename = f"{clean_user}_{timestamp}.png"
    filepath = os.path.join(UPLOAD_DIR, filename)

    with open(filepath, "wb") as buffer:
        shutil.copyfileobj(file.file, buffer)

    image_url = f"http://127.0.0.1:8000/images/{filename}"

    record = {
        "filename": filename,
        "filepath": filepath,
        "url": image_url,
        "created_at": datetime.now().strftime("%Y-%m-%d %H:%M:%S"),
    }
    history_db[clean_user].append(record)

    while len(history_db[clean_user]) > MAX_HISTORY:
        oldest_record = history_db[clean_user].pop(0)
        old_filepath = oldest_record.get("filepath")
        if old_filepath and os.path.exists(old_filepath):
            try:
                os.remove(old_filepath)
            except Exception:
                pass

    save_db()

    return {
        "status": "success",
        "message": "畫布已更新並存入歷史紀錄",
        "image_url": image_url,
        "total_history": len(history_db[clean_user]),
    }


@app.get("/my_history/{username}")
def get_my_history(username: str):
    clean_user = username.strip()
    records = history_db.get(clean_user, [])
    return {"history": list(reversed(records))}


@app.get("/partner_latest/{username}")
def get_partner_latest(username: str):
    clean_user = username.strip()
    paired_list = get_paired_list(clean_user)
    partner_name = partner_db.get(clean_user)

    if not partner_name or partner_name not in users_db:
        return {
            "partner": None,
            "partner_nickname": None,
            "partner_share_code": None,
            "latest": None,
            "paired_list": paired_list,
        }

    p_rec = users_db[partner_name]
    partner_records = history_db.get(partner_name, [])
    latest_record = partner_records[-1] if partner_records else None

    return {
        "partner": partner_name,
        "partner_nickname": get_display_name_for_viewer(clean_user, partner_name),
        "partner_share_code": p_rec.get("share_code"),
        "latest": latest_record,
        "paired_list": paired_list,
    }