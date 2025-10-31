from typing import Optional, List, Generator
from contextlib import asynccontextmanager

from fastapi import FastAPI, Depends, HTTPException, WebSocket, WebSocketDisconnect
from fastapi.middleware.cors import CORSMiddleware
from pydantic import BaseModel

from .utils.db import init_db, get_session
from .utils.security import hash_password, verify_password
from .utils.jwt import encode as jwt_encode, decode_and_verify as jwt_decode
from .utils.models import User
from .utils.auth import get_current_user
from sqlalchemy.orm import Session
from .utils import db as crud
from datetime import datetime, timezone, timedelta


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
    # from fastapi import Response

    user_out = UserOut.from_model(u)
    return {
        "id": user_out.id,
        "username": user_out.username,
        "display_name": user_out.display_name,
        "token": token,
    }


@app.post("/register", response_model=UserOut)
def register_user(body: RegisterIn, db: Session = Depends(get_db)):
    if not body.username.strip():
        raise HTTPException(status_code=400, detail="username empty")
    exists = db.query(User).filter_by(username=body.username).first()
    if exists:
        raise HTTPException(status_code=400, detail="username exist")
    pw_hash = hash_password(body.password)
    u = User(
        username=body.username.strip(),
        password_hash=pw_hash,
        display_name=body.display_name,
    )
    db.add(u)
    db.flush()
    return UserOut.from_model(u)


class UserList(BaseModel):
    id: int
    username: str
    display_name: str
    status: str
    pubkey: Optional[str] = None

    @classmethod
    def from_model(cls, u: User, *, is_online: bool = False):
        return cls(
            id=u.id,
            username=u.username,
            display_name=u.display_name,
            status="online" if is_online else "offline",
            pubkey=u.pubkey,
        )


@app.get("/user/list", response_model=List[UserList])
def get_user(current: User = Depends(get_current_user), db: Session = Depends(get_db)):
    users = db.query(User).filter(User.id != current.id).all()
    # 依据 WebSocket 活跃连接判断在线状态
    online_ids = set(manager.online_user_ids()) if "manager" in globals() else set()
    return [UserList.from_model(u, is_online=(u.id in online_ids)) for u in users]


class PubkeyBody(BaseModel):
    pubkey: str

@app.post("/user/sign-pubkey")
def set_pubkey(
    body: PubkeyBody,
    current: User = Depends(get_current_user),
    db: Session = Depends(get_db)
):
    # 更新 pubkey
    current.pubkey = body.pubkey
    db.commit()

    return {
        "detail": "pubkey set successfully",
        "pubkey": current.pubkey
    }


class UserProfile(BaseModel):
    id: int
    username: str
    display_name: str

    @classmethod
    def from_model(cls, u: User):
        return cls(
            id=u.id,
            username=u.username,
            display_name=u.display_name,
        )


@app.get("/user/profile", response_model=UserProfile)
def get_user_profile(
    current: User = Depends(get_current_user), db: Session = Depends(get_db)
):
    return UserProfile.from_model(current)


# 固定上海时区
def to_iso(dt_or_str) -> str:
    """
    将 datetime 或 ISO8601 字符串 (UTC) 转换为上海时区的 ISO 格式字符串
    """
    if isinstance(dt_or_str, str):
        # 解析字符串
        try:
            # 自动解析带时区的 ISO 格式字符串
            dt = datetime.fromisoformat(dt_or_str.replace("Z", "+00:00"))
        except ValueError as e:
            raise ValueError(f"无法解析时间字符串: {dt_or_str}") from e
    elif isinstance(dt_or_str, datetime):
        dt = dt_or_str
    else:
        raise TypeError("输入必须是 datetime 或 str 类型")

    # 如果没有时区信息，默认当成 UTC
    if dt.tzinfo is None:
        dt = dt.replace(tzinfo=timezone.utc)

    # 转换到上海时区
    dt_shanghai = dt.astimezone(timezone(timedelta(hours=8)))
    return dt_shanghai.isoformat()


# -------------------- WebSocket: 在线转发 --------------------
class ConnectionManager:
    def __init__(self) -> None:
        self._active: dict[int, WebSocket] = {}

    async def connect(self, user_id: int, websocket: WebSocket) -> None:
        # 若用户已在线，踢掉旧连接
        old = self._active.get(user_id)
        if old and old is not websocket:
            try:
                await old.close(code=4000)
            except Exception:
                pass
        self._active[user_id] = websocket

    def disconnect(self, user_id: int) -> None:
        self._active.pop(user_id, None)

    def get(self, user_id: int) -> Optional[WebSocket]:
        return self._active.get(user_id)

    async def send_to(self, user_id: int, message: dict) -> bool:
        ws = self._active.get(user_id)
        if not ws:
            return False
        try:
            await ws.send_json(message)
            return True
        except Exception:
            return False

    def online_user_ids(self) -> list[int]:
        return list(self._active.keys())


manager = ConnectionManager()


@app.websocket("/ws")
async def ws_endpoint(websocket: WebSocket):
    # token 支持两种方式：?token=... 或 headers[authorization] = Bearer ...
    token: Optional[str] = websocket.query_params.get("token")
    if not token:
        auth = websocket.headers.get("authorization") or websocket.headers.get(
            "Authorization"
        )
        if auth and auth.lower().startswith("bearer "):
            token = auth.split(" ", 1)[1]

    # 先校验 token，再 accept
    if not token:
        await websocket.close(code=4401)
        return
    try:
        payload = jwt_decode(token)
        user_id = int(payload.get("sub", 0))
    except Exception:
        await websocket.close(code=4401)
        return

    # 校验用户存在
    with get_session() as s:
        if not s.get(User, user_id):
            await websocket.close(code=4403)
            return

    await websocket.accept()
    await manager.connect(user_id, websocket)

    # 告知上线
    await manager.send_to(user_id, {"type": "welcome", "user_id": user_id})

    try:
        while True:
            data = await websocket.receive_json()
            msg_type = data.get("type")

            # --- WS 消息发送并持久化 ---
            if msg_type == "msg/send":
                content = (data.get("content") or "").strip()
                if not content:
                    await websocket.send_json(
                        {"type": "error", "detail": "content empty"}
                    )
                    continue

                conversation_id = data.get("conversation_id")
                recipient = data.get("recipient")

                # 计算/获取会话ID
                if conversation_id is None:
                    if not isinstance(recipient, int) or recipient == user_id:
                        await websocket.send_json(
                            {"type": "error", "detail": "recipient invalid"}
                        )
                        continue
                    with get_session() as s:
                        try:
                            conv = crud.get_or_create_conversation(
                                s,
                                user1_id=min(user_id, recipient),
                                user2_id=max(user_id, recipient),
                            )
                            conversation_id = conv.id
                        except ValueError:
                            await websocket.send_json(
                                {"type": "error", "detail": "user not found"}
                            )
                            continue

                # 创建消息并尝试在线转发
                with get_session() as s:
                    try:
                        m = crud.create_message(
                            s,
                            conversation_id=conversation_id,
                            sender_id=user_id,
                            content=content,
                        )
                    except ValueError:
                        await websocket.send_json(
                            {"type": "error", "detail": "conversation not found"}
                        )
                        continue
                    except PermissionError:
                        await websocket.send_json(
                            {"type": "error", "detail": "not a participant"}
                        )
                        continue

                delivered = await manager.send_to(
                    m.recipient_id,
                    {
                        "type": "msg/recv",
                        "conversation_id": conversation_id,
                        "sender_id": user_id,
                        "content": content,
                        "message_id": m.id,
                        "time": m.created_at.isoformat(),
                    },
                )
                await websocket.send_json(
                    {
                        "type": "msg/sent",
                        "conversation_id": conversation_id,
                        "recipient": m.recipient_id,
                        "message_id": m.id,
                        "delivered": bool(delivered),
                        "content": content,
                        "time": m.created_at.isoformat(),
                    }
                )
                continue

            # --- WS 历史消息拉取 ---
            if msg_type == "msg/get":
                conversation_id = data.get("conversation_id")
                recipient = data.get("recipient")
                after_id = int(data.get("after_id") or 0)
                limit = int(data.get("limit") or 50)

                if conversation_id is None:
                    if not isinstance(recipient, int) or recipient == user_id:
                        await websocket.send_json(
                            {"type": "error", "detail": "recipient invalid"}
                        )
                        continue
                    with get_session() as s:
                        try:
                            conv = crud.get_or_create_conversation(
                                s,
                                user1_id=min(user_id, recipient),
                                user2_id=max(user_id, recipient),
                            )
                            conversation_id = conv.id
                        except ValueError:
                            await websocket.send_json(
                                {"type": "error", "detail": "user not found"}
                            )
                            continue

                # 权限：必须为会话成员
                with get_session() as s:
                    convs = crud.list_conversations(s, user_id=user_id, limit=500)
                    if not any(c.id == conversation_id for c in convs):
                        await websocket.send_json(
                            {"type": "error", "detail": "not a participant"}
                        )
                        continue
                    rows = crud.list_messages(
                        s,
                        conversation_id=conversation_id,
                        after_id=after_id,
                        limit=limit,
                    )

                items = [
                    {
                        "message_id": r.id,
                        "conversation_id": r.conversation_id,
                        "sender_id": r.sender_id,
                        "recipient_id": r.recipient_id,
                        "content": r.content,
                        "time": to_iso(r.created_at),
                        "delivered_at": (
                            to_iso(r.delivered_at) if r.delivered_at else None
                        ),
                        "read_at": to_iso(r.read_at) if r.read_at else None,
                        "is_deleted": r.is_deleted,
                    }
                    for r in rows
                ]
                await websocket.send_json(
                    {
                        "type": "msg/list",
                        "conversation_id": conversation_id,
                        "items": items,
                    }
                )
                continue
            if msg_type[:4] == "e2ee":
                # --- 向后兼容：纯在线转发 ---
                recipient = data.get("recipient")
                ok = await manager.send_to(recipient, data)
                if not ok:
                    await websocket.send_json(
                        {
                            "type": "error",
                            "detail": "recipient offline",
                            "recipient": recipient,
                        }
                    )
                await websocket.send_json(
                    {
                        "type": "welcome",
                    }
                )
    except WebSocketDisconnect:
        pass
    finally:
        manager.disconnect(user_id)
