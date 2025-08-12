from typing import Optional, List
from contextlib import asynccontextmanager

from fastapi import FastAPI, Depends, HTTPException
from fastapi.middleware.cors import CORSMiddleware
from pydantic import BaseModel

from .utils.db import init_db, get_session
from .utils.db import get_prekey_bundle
from .utils.security import hash_password, verify_password
from .utils.jwt import encode as jwt_encode, decode_and_verify as jwt_decode
from .utils.models import EncryptedMessage, User, UserDevice
from .utils.models import SignedPreKey, OneTimePreKey
from .utils.auth import get_current_user
from typing import Generator
from sqlalchemy.orm import Session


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


@app.post("/login", response_model=UserOut)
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
    # 默认创建设备（device_id=1）
    dev = UserDevice(user_id=u.id, device_id=1, registration_id=12345, identity_key_public="demo_identity_pub")
    db.add(dev)
    db.flush()
    return UserOut.from_model(u)


# ---- 发送加密消息（ciphertext 由客户端根据 Signal 算法生成） ----
class SendEncryptedIn(BaseModel):
    recipient_user_id: int
    ciphertext: str
    ratchet_header: str | None = None
    message_type: str = "normal"
    # Added context for new classes and endpoints


class EncryptedMessageOut(BaseModel):
    id: int
    sender_user_id: int
    recipient_user_id: int
    ciphertext: str
    created_at: str

    @classmethod
    def from_model(cls, m: EncryptedMessage):
        return cls(
            id=m.id,
            sender_user_id=m.sender_user_id,
            recipient_user_id=m.recipient_user_id,
            ciphertext=m.ciphertext,
            created_at=m.created_at.isoformat(),
        )


@app.post("/encrypted/send", response_model=EncryptedMessageOut)
def send_encrypted(body: SendEncryptedIn, current: User = Depends(get_current_user), db: Session = Depends(get_db)):
    if current.id == body.recipient_user_id:
        raise HTTPException(status_code=400, detail="cannot send to self")
    # 简单存在校验
    if not db.get(User, body.recipient_user_id):
        raise HTTPException(status_code=404, detail="user not found")
    em = EncryptedMessage(
        sender_user_id=current.id,
        recipient_user_id=body.recipient_user_id,
        ciphertext=body.ciphertext,
        ratchet_header=body.ratchet_header,
        message_type=body.message_type,
    )
    db.add(em)
    db.flush()
    return EncryptedMessageOut.from_model(em)


@app.get("/encrypted/inbox", response_model=List[EncryptedMessageOut])
def poll_encrypted(after_id: int = 0, limit: int = 50, current: User = Depends(get_current_user), db: Session = Depends(get_db)):
    q = (
        db.query(EncryptedMessage)
    .filter(EncryptedMessage.recipient_user_id == current.id, EncryptedMessage.id > after_id)
        .order_by(EncryptedMessage.id.asc())
        .limit(min(limit, 100))
    )
    rows = q.all()
    return [EncryptedMessageOut.from_model(r) for r in rows]


# -------------------- 设备注册 & 预键管理 --------------------
class RegisterDeviceIn(BaseModel):
    device_id: int | None = None
    name: str | None = None
    registration_id: int | None = None
    identity_key_public: str


@app.post("/device/register")
def register_device(body: RegisterDeviceIn, current: User = Depends(get_current_user), db: Session = Depends(get_db)):
    # 计算 device_id
    if body.device_id is None:
        last = (
            db.query(UserDevice.device_id)
            .filter(UserDevice.user_id == current.id)
            .order_by(UserDevice.device_id.desc())
            .scalar()
        )
        device_id = (last or 0) + 1
    else:
        device_id = body.device_id
    reg_id = body.registration_id or (10000 + device_id)
    dev = UserDevice(
        user_id=current.id,
        device_id=device_id,
        name=body.name,
        registration_id=reg_id,
        identity_key_public=body.identity_key_public,
        is_primary=(device_id == 1),
    )
    db.add(dev)
    db.flush()
    return {"device_id": dev.device_id, "id": dev.id}


class SignedPreKeyIn(BaseModel):
    device_id: int
    key_id: int
    public_key: str
    signature: str


@app.post("/prekeys/signed")
def upload_signed_prekey(body: SignedPreKeyIn, current: User = Depends(get_current_user), db: Session = Depends(get_db)):
    dev = db.get(UserDevice, body.device_id)
    if not dev or dev.user_id != current.id:
        raise HTTPException(status_code=404, detail="device not found")
    spk = SignedPreKey(device_id=body.device_id, key_id=body.key_id, public_key=body.public_key, signature=body.signature)
    db.add(spk)
    db.flush()
    return {"id": spk.id}


class OneTimePreKeysIn(BaseModel):
    device_id: int
    items: list[dict]


@app.post("/prekeys/one-time")
def upload_onetime_prekeys(body: OneTimePreKeysIn, current: User = Depends(get_current_user), db: Session = Depends(get_db)):
    dev = db.get(UserDevice, body.device_id)
    if not dev or dev.user_id != current.id:
        raise HTTPException(status_code=404, detail="device not found")
    created = 0
    for item in body.items:
        key_id = int(item.get("key_id")) if item.get("key_id") is not None else None
        public_key = item.get("public_key")
        if key_id is None or not public_key:
            continue
        db.add(OneTimePreKey(device_id=body.device_id, key_id=key_id, public_key=public_key))
        created += 1
    return {"created": created}


@app.get("/prekeys/bundle")
def fetch_prekey_bundle(device_id: int, db: Session = Depends(get_db)):
    res = get_prekey_bundle(db, device_id=device_id, consume_onetime=True)
    if not res:
        raise HTTPException(status_code=404, detail="device not found")
    dev, spk, otpk = res
    return {
        "user_id": dev.user_id,
        "device_id": dev.device_id,
        "registration_id": dev.registration_id,
        "identity_key": dev.identity_key_public,
        "signed_prekey": None if not spk else {"key_id": spk.key_id, "public_key": spk.public_key, "signature": spk.signature},
        "one_time_prekey": None if not otpk else {"key_id": otpk.key_id, "public_key": otpk.public_key},
    }
