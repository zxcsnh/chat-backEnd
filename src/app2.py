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
    

# -------------------- 普通会话与消息 CRUD --------------------
class ConversationCreateIn(BaseModel):
    peer_user_id: int


class ConversationOut(BaseModel):
    id: int
    user_a_id: int
    user_b_id: int
    last_message_at: Optional[str] = None

    @classmethod
    def from_model(cls, c):
        return cls(
            id=c.id,
            user_a_id=c.user_a_id,
            user_b_id=c.user_b_id,
            last_message_at=None if not c.last_message_at else c.last_message_at.isoformat(),
        )


@app.post("/conversations", response_model=ConversationOut)
def create_conversation(body: ConversationCreateIn, current: User = Depends(get_current_user), db: Session = Depends(get_db)):
    if current.id == body.peer_user_id:
        raise HTTPException(status_code=400, detail="cannot chat with self")
    try:
        conv = crud.get_or_create_conversation(db, user1_id=current.id, user2_id=body.peer_user_id)
    except ValueError:
        raise HTTPException(status_code=404, detail="user not found")
    return ConversationOut.from_model(conv)


@app.get("/conversations", response_model=List[ConversationOut])
def list_my_conversations(limit: int = 50, current: User = Depends(get_current_user), db: Session = Depends(get_db)):
    rows = crud.list_conversations(db, user_id=current.id, limit=limit)
    return [ConversationOut.from_model(r) for r in rows]


@app.delete("/conversations/{conversation_id}")
def delete_conversation(conversation_id: int, current: User = Depends(get_current_user), db: Session = Depends(get_db)):
    try:
        ok = crud.delete_conversation(db, conversation_id=conversation_id, by_user_id=current.id)
    except PermissionError:
        raise HTTPException(status_code=403, detail="not a participant")
    if not ok:
        raise HTTPException(status_code=404, detail="conversation not found")
    return {"deleted": True}


class MessageCreateIn(BaseModel):
    conversation_id: Optional[int] = None
    peer_user_id: Optional[int] = None
    content: str


class MessageOut(BaseModel):
    id: int
    conversation_id: int
    sender_id: int
    recipient_id: int
    content: str
    created_at: str
    delivered_at: Optional[str] = None
    read_at: Optional[str] = None
    is_deleted: bool

    @classmethod
    def from_model(cls, m):
        return cls(
            id=m.id,
            conversation_id=m.conversation_id,
            sender_id=m.sender_id,
            recipient_id=m.recipient_id,
            content=m.content,
            created_at=m.created_at.isoformat(),
            delivered_at=None if not m.delivered_at else m.delivered_at.isoformat(),
            read_at=None if not m.read_at else m.read_at.isoformat(),
            is_deleted=m.is_deleted,
        )


@app.post("/messages", response_model=MessageOut)
def send_message(body: MessageCreateIn, current: User = Depends(get_current_user), db: Session = Depends(get_db)):
    content = (body.content or "").strip()
    if not content:
        raise HTTPException(status_code=400, detail="content empty")

    conv_id: Optional[int] = body.conversation_id
    if conv_id is None:
        # 尝试通过 peer_user_id 自动创建/获取会话
        if body.peer_user_id is None:
            raise HTTPException(status_code=400, detail="conversation_id or peer_user_id required")
        if body.peer_user_id == current.id:
            raise HTTPException(status_code=400, detail="cannot chat with self")
        try:
            conv = crud.get_or_create_conversation(db, user1_id=current.id, user2_id=body.peer_user_id)
        except ValueError:
            raise HTTPException(status_code=404, detail="user not found")
        conv_id = conv.id
    else:
        # 权限校验：当前用户必须在该会话内
        convs = crud.list_conversations(db, user_id=current.id, limit=500)
        if not any(c.id == conv_id for c in convs):
            raise HTTPException(status_code=403, detail="not a participant")

    try:
        msg = crud.create_message(db, conversation_id=conv_id, sender_id=current.id, content=content)
    except ValueError:
        raise HTTPException(status_code=404, detail="conversation not found")
    except PermissionError:
        raise HTTPException(status_code=403, detail="not a participant")
    return MessageOut.from_model(msg)


@app.get("/messages", response_model=List[MessageOut])
def list_messages(conversation_id: int, after_id: int = 0, limit: int = 50, current: User = Depends(get_current_user), db: Session = Depends(get_db)):
    # 权限：必须在会话内
    convs = crud.list_conversations(db, user_id=current.id, limit=500)
    if not any(c.id == conversation_id for c in convs):
        raise HTTPException(status_code=403, detail="not a participant")
    rows = crud.list_messages(db, conversation_id=conversation_id, after_id=after_id, limit=limit)
    return [MessageOut.from_model(r) for r in rows]


@app.post("/messages/{message_id}/deliver")
def mark_delivered(message_id: int, current: User = Depends(get_current_user), db: Session = Depends(get_db)):
    count = crud.mark_messages_delivered(db, message_ids=[message_id], recipient_id=current.id)
    if count == 0:
        raise HTTPException(status_code=404, detail="message not found or not recipient")
    return {"delivered": True}


@app.post("/messages/{message_id}/read")
def mark_read(message_id: int, current: User = Depends(get_current_user), db: Session = Depends(get_db)):
    try:
        ok = crud.mark_message_read(db, message_id=message_id, user_id=current.id)
    except PermissionError:
        raise HTTPException(status_code=403, detail="only recipient can mark read")
    if not ok:
        raise HTTPException(status_code=404, detail="message not found")
    return {"read": True}


@app.delete("/messages/{message_id}")
def delete_message(message_id: int, current: User = Depends(get_current_user), db: Session = Depends(get_db)):
    try:
        ok = crud.soft_delete_message(db, message_id=message_id, by_user_id=current.id)
    except PermissionError:
        raise HTTPException(status_code=403, detail="only sender can delete")
    if not ok:
        raise HTTPException(status_code=404, detail="message not found")
    return {"deleted": True}