import sqlite3, secrets, hashlib, hmac
from datetime import datetime, timezone
from fastapi import FastAPI, HTTPException, Header
from pydantic import BaseModel
from typing import Optional

DB = "deagram.db"
app = FastAPI(title="DeaGram Server", version="0.1.0")

def connect():
    db = sqlite3.connect(DB)
    db.row_factory = sqlite3.Row
    return db

def init_db():
    with connect() as db:
        db.executescript("""
        CREATE TABLE IF NOT EXISTS users(
          id INTEGER PRIMARY KEY AUTOINCREMENT,
          username TEXT UNIQUE NOT NULL,
          display_name TEXT NOT NULL,
          salt TEXT NOT NULL,
          password_hash TEXT NOT NULL,
          created_at TEXT NOT NULL
        );
        CREATE TABLE IF NOT EXISTS sessions(
          token TEXT PRIMARY KEY,
          user_id INTEGER NOT NULL,
          created_at TEXT NOT NULL,
          FOREIGN KEY(user_id) REFERENCES users(id)
        );
        CREATE TABLE IF NOT EXISTS messages(
          id INTEGER PRIMARY KEY AUTOINCREMENT,
          sender_id INTEGER NOT NULL,
          recipient_id INTEGER NOT NULL,
          body TEXT NOT NULL,
          created_at TEXT NOT NULL,
          FOREIGN KEY(sender_id) REFERENCES users(id),
          FOREIGN KEY(recipient_id) REFERENCES users(id)
        );
        """)
init_db()

def now():
    return datetime.now(timezone.utc).isoformat()

def hash_password(password, salt):
    return hashlib.pbkdf2_hmac("sha256", password.encode(), bytes.fromhex(salt), 250_000).hex()

def current_user(authorization: Optional[str]):
    if not authorization or not authorization.startswith("Bearer "):
        raise HTTPException(401, "Войдите в DeaGram")
    token = authorization[7:]
    with connect() as db:
        row = db.execute("""SELECT users.id, users.username, users.display_name
                            FROM sessions JOIN users ON users.id=sessions.user_id
                            WHERE sessions.token=?""", (token,)).fetchone()
    if not row:
        raise HTTPException(401, "Сессия истекла. Войдите снова.")
    return dict(row)

class AuthData(BaseModel):
    username: str
    password: str
    display_name: str = ""

class MessageData(BaseModel):
    to: str
    body: str

@app.get("/")
def home():
    return {"app":"DeaGram","status":"online","version":"0.1.0"}

@app.post("/register")
def register(data: AuthData):
    username=data.username.strip().lower()
    if len(username)<3 or len(username)>24 or not username.replace("_","").isalnum():
        raise HTTPException(400,"Логин: 3–24 символа, латиница, цифры и _")
    if len(data.password)<8:
        raise HTTPException(400,"Пароль должен содержать минимум 8 символов")
    salt=secrets.token_hex(16)
    display=(data.display_name.strip() or username)[:40]
    try:
        with connect() as db:
            cur=db.execute("INSERT INTO users(username,display_name,salt,password_hash,created_at) VALUES(?,?,?,?,?)",
                (username,display,salt,hash_password(data.password,salt),now()))
            uid=cur.lastrowid
    except sqlite3.IntegrityError:
        raise HTTPException(409,"Такой логин уже занят")
    token=secrets.token_urlsafe(32)
    with connect() as db:
        db.execute("INSERT INTO sessions VALUES(?,?,?)",(token,uid,now()))
    return {"token":token,"user":{"id":uid,"username":username,"display_name":display}}

@app.post("/login")
def login(data: AuthData):
    with connect() as db:
        row=db.execute("SELECT * FROM users WHERE username=?",(data.username.strip().lower(),)).fetchone()
    if not row or not hmac.compare_digest(hash_password(data.password,row["salt"]),row["password_hash"]):
        raise HTTPException(401,"Неверный логин или пароль")
    token=secrets.token_urlsafe(32)
    with connect() as db:
        db.execute("INSERT INTO sessions VALUES(?,?,?)",(token,row["id"],now()))
    return {"token":token,"user":{"id":row["id"],"username":row["username"],"display_name":row["display_name"]}}

@app.get("/me")
def me(authorization: Optional[str]=Header(default=None)):
    return {"user":current_user(authorization)}

@app.get("/users")
def users(authorization: Optional[str]=Header(default=None)):
    user=current_user(authorization)
    with connect() as db:
        rows=db.execute("SELECT username,display_name FROM users WHERE id<>? ORDER BY username",(user["id"],)).fetchall()
    return {"users":[dict(x) for x in rows]}

@app.get("/messages/{username}")
def get_messages(username: str, authorization: Optional[str]=Header(default=None)):
    user=current_user(authorization)
    with connect() as db:
        other=db.execute("SELECT id FROM users WHERE username=?",(username.lower(),)).fetchone()
        if not other: raise HTTPException(404,"Пользователь не найден")
        rows=db.execute("""SELECT m.id,m.body,m.created_at,
             u.username AS sender
             FROM messages m JOIN users u ON u.id=m.sender_id
             WHERE (m.sender_id=? AND m.recipient_id=?) OR (m.sender_id=? AND m.recipient_id=?)
             ORDER BY m.id DESC LIMIT 200""",(user["id"],other["id"],other["id"],user["id"])).fetchall()
    return {"messages":[dict(x) for x in reversed(rows)]}

@app.post("/messages")
def send_message(data: MessageData, authorization: Optional[str]=Header(default=None)):
    user=current_user(authorization)
    body=data.body.strip()
    if not body: raise HTTPException(400,"Пустое сообщение")
    if len(body)>4000: raise HTTPException(400,"Сообщение слишком длинное (максимум 4000 символов)")
    with connect() as db:
        other=db.execute("SELECT id FROM users WHERE username=?",(data.to.strip().lower(),)).fetchone()
        if not other: raise HTTPException(404,"Пользователь не найден")
        cur=db.execute("INSERT INTO messages(sender_id,recipient_id,body,created_at) VALUES(?,?,?,?)",
                       (user["id"],other["id"],body,now()))
        mid=cur.lastrowid
    return {"ok":True,"id":mid}

@app.post("/logout")
def logout(authorization: Optional[str]=Header(default=None)):
    if authorization and authorization.startswith("Bearer "):
        with connect() as db: db.execute("DELETE FROM sessions WHERE token=?",(authorization[7:],))
    return {"ok":True}
