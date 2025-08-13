from typing import Optional, List, Generator
from contextlib import asynccontextmanager

from fastapi import FastAPI, Depends, HTTPException
from fastapi.middleware.cors import CORSMiddleware
from pydantic import BaseModel

from .utils.db import init_db, get_session
from .utils.security import hash_password, verify_password
from .utils.jwt import encode as jwt_encode, decode_and_verify as jwt_decode
from .utils.models import User
from .utils.auth import get_current_user
from sqlalchemy.orm import Session
from .utils import db as crud


@asynccontextmanager
async def lifespan(app: FastAPI):
    # Startup logic
    init_db()
    yield
    # Shutdown logic (if needed)


app = FastAPI(title="Chat API", version="0.1.0", lifespan=lifespan)

# CORS（开发环境允许任意来源，可按需收紧）
app.add_middleware(
    CORSMiddleware,
    allow_origins=["*"],
    allow_credentials=True,
    allow_methods=["*"],
    allow_headers=["*"],
)

@app.get("/")
def root():
    return {"message": "Hello FastAPI"}

def get_db() -> Generator[Session, None, None]:
    with get_session() as session:
        yield session


# ---- 简化：注册用户（仅用户名+密码哈希，演示用，不做实际加密） ----
class RegisterIn(BaseModel):
    username: str
    password: str
    display_name: str


class UserOut(BaseModel):
    id: int
    username: str
    display_name: str

    @classmethod
    def from_model(cls, u: User):
        return cls(id=u.id, username=u.username, display_name=u.display_name)


class LoginIn(BaseModel):
    username: str
    password: str


@app.post("/login")
def login(body: LoginIn, db: Session = Depends(get_db)):
    u = db.query(User).filter_by(username=body.username).first()
    if not u or not verify_password(body.password, u.password_hash):
        raise HTTPException(status_code=401, detail="invalid credentials")
    # issue JWT
    token = jwt_encode({"sub": str(u.id), "username": u.username})
    # 将 token 放在响应头或响应体，这里简化放在头部与体内都返回
    from fastapi import Response
    user_out = UserOut.from_model(u)
    # 直接返回 JSON 附带 token 字段（不改变 response_model，保持轻量）
    # FastAPI 会根据 response_model 过滤字段，因此我们改成返回 dict
    return {"id": user_out.id, "username": user_out.username, "display_name": user_out.display_name, "token": token}


@app.get("/me")
def me(authorization: str | None = None, db: Session = Depends(get_db)):
    if not authorization or not authorization.lower().startswith("bearer "):
        raise HTTPException(status_code=401, detail="missing bearer token")
    token = authorization.split(" ", 1)[1]
    try:
        payload = jwt_decode(token)
    except Exception:
        raise HTTPException(status_code=401, detail="invalid token")
    user_id = int(payload.get("sub", 0))
    u = db.get(User, user_id)
    if not u:
        raise HTTPException(status_code=401, detail="user not found")
    return UserOut.from_model(u)


@app.post("/register", response_model=UserOut)
def register_user(body: RegisterIn, db: Session = Depends(get_db)):
    if not body.username.strip():
        raise HTTPException(status_code=400, detail="username empty")
    exists = db.query(User).filter_by(username=body.username).first()
    if exists:
        raise HTTPException(status_code=400, detail="username exist")
    pw_hash = hash_password(body.password)
    u = User(username=body.username.strip(), password_hash=pw_hash, display_name=body.display_name)
    db.add(u)
    db.flush()
    return UserOut.from_model(u)
    


class MessageIn(BaseModel):
    peer_user_id: Optional[int] = None
    content: str

@app.post("/message/send")
def send_message(body: MessageIn, current: User = Depends(get_current_user), db: Session = Depends(get_db)):
    content = (body.content or "").strip()
    if not content:
        raise HTTPException(status_code=400, detail="content empty")
    conv = crud.get_or_create_conversation(db, user1_id=min(current.id, body.peer_user_id), user2_id=max(current.id, body.peer_user_id))

    if conv.id is None:
        raise HTTPException(status_code=404, detail="user not found")

    try:
        msg = crud.create_message(db, conversation_id=conv.id, sender_id=current.id, content=content)
    except ValueError:
        raise HTTPException(status_code=404, detail="conversation not found")
    except PermissionError:
        raise HTTPException(status_code=403, detail="not a participant")

    return {"status": "success", "peer_user_id": body.peer_user_id, "message_id": msg.id, "time": msg.created_at.isoformat()}

class MessageOut(BaseModel):
    message_id: int
    sender_id: int
    content: str
    time: str
    @classmethod
    def from_model(cls, m):
        return cls(
            message_id=m.id,
            sender_id=m.sender_id,
            content=m.content,
            time=m.created_at.isoformat(),
        )
class MessageQuery(BaseModel):
    peer_user_id: int
    after_id: int = 0
    limit: int = 50

@app.post("/message/get", response_model=List[MessageOut])
def get_messages(body: MessageQuery, current: User = Depends(get_current_user), db: Session = Depends(get_db)):
    conv = crud.get_or_create_conversation(db, user1_id=min(current.id, body.peer_user_id), user2_id=max(current.id, body.peer_user_id))
    rows = crud.list_messages(db, conversation_id=conv.id, after_id=body.after_id, limit=body.limit)
    return [MessageOut.from_model(r) for r in rows]

class UserList(BaseModel):
    id: int
    username: str
    display_name: str
    status: str
    @classmethod
    def from_model(cls, u: User):
        return cls(id=u.id, 
                   username=u.username, 
                   display_name=u.display_name,
                   status="online"
            )

@app.get("/user/list", response_model=List[UserList])
def get_user(current: User = Depends(get_current_user), db: Session = Depends(get_db)):
    users = db.query(User).all()
    return [UserList.from_model(u) for u in users]

class UserProfile(BaseModel):
    id: int
    username: str
    display_name: str
    @classmethod
    def from_model(cls, u: User):
        return cls(id=u.id, 
                   username=u.username, 
                   display_name=u.display_name,
            )

@app.get("/user/profile", response_model=UserProfile)
def get_user_profile(current: User = Depends(get_current_user), db: Session = Depends(get_db)):
    return UserProfile.from_model(current)
