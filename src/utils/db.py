from __future__ import annotations

import os
from contextlib import contextmanager
from typing import Generator

from sqlalchemy import create_engine, select, and_
from sqlalchemy.orm import sessionmaker, DeclarativeBase, Session
from datetime import datetime, timezone
from typing import Optional, Iterable

DEFAULT_SQLITE_PATH = os.path.join(os.path.dirname(__file__), "..", "data", "app.db")
DEFAULT_SQLITE_PATH = os.path.abspath(DEFAULT_SQLITE_PATH)

#   sqlite:///absolute/path.db
#   sqlite:///./relative.db
#   postgresql+psycopg://user:pass@host:5432/dbname
#   mysql://user:pass@host:3306/dbname
DATABASE_URL = os.getenv("DATABASE_URL") or f"sqlite:///{DEFAULT_SQLITE_PATH}"  # 3 slashes for absolute

if DATABASE_URL.startswith("sqlite"):
    db_file = DATABASE_URL.split("sqlite:///")[-1]
    os.makedirs(os.path.dirname(db_file), exist_ok=True)

class Base(DeclarativeBase):
    pass

engine = create_engine(
    DATABASE_URL,
    echo=False,
    future=True,
)
SessionLocal = sessionmaker(bind=engine, expire_on_commit=False, class_=Session)


def init_db() -> None:
    """Create tables (idempotent)."""
    from . import models
    Base.metadata.create_all(bind=engine)


@contextmanager
def get_session() -> Generator[Session, None, None]:
    session = SessionLocal()
    try:
        yield session
        session.commit()
    except Exception:
        session.rollback()
        raise
    finally:
        session.close()


# ---------------------------------------------------------------------------
# CRUD 封装（直接操作 ORM，供 API/服务层调用）
# 说明：所有函数要求传入外部 session，避免内部独立提交带来的事务割裂。
#       若需要快捷一次性操作，可在上层使用 with get_session(): 包裹。
# ---------------------------------------------------------------------------
def _now() -> datetime:
    return datetime.now(timezone.utc)


# 为避免循环导入，在函数内部延迟导入 models

# -------------------- User --------------------
def create_user(session: Session, *, username: str, password_hash: str, display_name: Optional[str] = None, status: str = "normal"):
    from . import models
    if session.execute(select(models.User).where(models.User.username == username)).scalar_one_or_none():
        raise ValueError("username already exists")
    user = models.User(username=username, password_hash=password_hash, display_name=display_name, status=status)
    session.add(user)
    session.flush()
    return user


def get_user(session: Session, user_id: int):
    from . import models
    return session.get(models.User, user_id)


def list_users(session: Session, limit: int = 50):
    from . import models
    stmt = select(models.User).order_by(models.User.id.asc()).limit(limit)
    return session.execute(stmt).scalars().all()


def update_user(session: Session, user_id: int, *, display_name: Optional[str] = None, status: Optional[str] = None, password_hash: Optional[str] = None):
    from . import models
    u = session.get(models.User, user_id)
    if not u:
        return None
    if display_name is not None:
        u.display_name = display_name
    if status is not None:
        u.status = status
    if password_hash is not None:
        u.password_hash = password_hash
    return u


def delete_user(session: Session, user_id: int) -> bool:
    from . import models
    u = session.get(models.User, user_id)
    if not u:
        return False
    session.delete(u)
    return True


# -------------------- UserDevice --------------------
def create_device(session: Session, *, user_id: int, identity_key_public: str, device_id: Optional[int] = None, name: Optional[str] = None, registration_id: Optional[int] = None):
    from . import models
    # 计算 device_id
    if device_id is None:
        last = session.execute(select(models.UserDevice.device_id).where(models.UserDevice.user_id == user_id).order_by(models.UserDevice.device_id.desc())).scalar()
        device_id = (last or 0) + 1
    registration_id = registration_id or (10000 + device_id)
    dev = models.UserDevice(
        user_id=user_id,
        device_id=device_id,
        registration_id=registration_id,
        name=name,
        identity_key_public=identity_key_public,
        is_primary=(device_id == 1),
    )
    session.add(dev)
    session.flush()
    return dev


def list_devices(session: Session, user_id: int):
    from . import models
    stmt = select(models.UserDevice).where(models.UserDevice.user_id == user_id).order_by(models.UserDevice.device_id.asc())
    return session.execute(stmt).scalars().all()


def update_device(session: Session, device_pk: int, *, name: Optional[str] = None, is_primary: Optional[bool] = None):
    from . import models
    d = session.get(models.UserDevice, device_pk)
    if not d:
        return None
    if name is not None:
        d.name = name
    if is_primary is not None:
        d.is_primary = is_primary
    return d


def soft_delete_device(session: Session, device_pk: int) -> bool:
    from . import models
    d = session.get(models.UserDevice, device_pk)
    if not d:
        return False
    if d.deleted_at is None:
        d.deleted_at = _now()
    return True


# -------------------- SignedPreKey --------------------
def create_signed_prekey(session: Session, *, device_id: int, key_id: int, public_key: str, signature: str, expires_at: Optional[datetime] = None):
    from . import models
    spk = models.SignedPreKey(device_id=device_id, key_id=key_id, public_key=public_key, signature=signature, expires_at=expires_at)
    session.add(spk)
    session.flush()
    return spk


def list_signed_prekeys(session: Session, device_id: int, active_only: bool = True):
    from . import models
    stmt = select(models.SignedPreKey).where(models.SignedPreKey.device_id == device_id)
    if active_only:
        stmt = stmt.where(models.SignedPreKey.is_active == True)  # noqa: E712
    return session.execute(stmt.order_by(models.SignedPreKey.id.desc())).scalars().all()


def set_signed_prekey_active(session: Session, pk_id: int, active: bool) -> bool:
    from . import models
    spk = session.get(models.SignedPreKey, pk_id)
    if not spk:
        return False
    spk.is_active = active
    return True


def delete_signed_prekey(session: Session, pk_id: int) -> bool:
    from . import models
    spk = session.get(models.SignedPreKey, pk_id)
    if not spk:
        return False
    session.delete(spk)
    return True


# -------------------- OneTimePreKey --------------------
def create_onetime_prekey(session: Session, *, device_id: int, key_id: int, public_key: str):
    from . import models
    pk = models.OneTimePreKey(device_id=device_id, key_id=key_id, public_key=public_key)
    session.add(pk)
    session.flush()
    return pk


def list_onetime_prekeys(session: Session, device_id: int, only_unused: bool = True, limit: int = 50):
    from . import models
    stmt = select(models.OneTimePreKey).where(models.OneTimePreKey.device_id == device_id)
    if only_unused:
        stmt = stmt.where(models.OneTimePreKey.consumed_at.is_(None))
    return session.execute(stmt.order_by(models.OneTimePreKey.key_id.asc()).limit(limit)).scalars().all()


def consume_onetime_prekey(session: Session, pk_id: int) -> bool:
    from . import models
    pk = session.get(models.OneTimePreKey, pk_id)
    if not pk:
        return False
    if pk.consumed_at is None:
        pk.consumed_at = _now()
    return True


def delete_onetime_prekey(session: Session, pk_id: int) -> bool:
    from . import models
    pk = session.get(models.OneTimePreKey, pk_id)
    if not pk:
        return False
    session.delete(pk)
    return True


# -------------------- SessionState --------------------
def upsert_session_state(session: Session, *, local_device_id: int, remote_device_id: int, state_blob: str, session_version: int = 1):
    from . import models
    stmt = select(models.SessionState).where(and_(models.SessionState.local_device_id == local_device_id, models.SessionState.remote_device_id == remote_device_id))
    existing = session.execute(stmt).scalar_one_or_none()
    now = _now()
    if existing:
        existing.state_blob = state_blob
        existing.session_version = session_version
        existing.updated_at = now
        existing.last_used_at = now
        return existing
    s = models.SessionState(local_device_id=local_device_id, remote_device_id=remote_device_id, state_blob=state_blob, session_version=session_version, last_used_at=now)
    session.add(s)
    session.flush()
    return s


def list_session_states(session: Session, local_device_id: int):
    from . import models
    stmt = select(models.SessionState).where(models.SessionState.local_device_id == local_device_id).order_by(models.SessionState.id.asc())
    return session.execute(stmt).scalars().all()


def delete_session_state(session: Session, session_id: int) -> bool:
    from . import models
    s = session.get(models.SessionState, session_id)
    if not s:
        return False
    session.delete(s)
    return True


# -------------------- EncryptedMessage --------------------
def create_encrypted_message(session: Session, *, sender_user_id: int, recipient_user_id: int, ciphertext: str, message_type: str = "normal", ratchet_header: Optional[str] = None, sender_device_id: Optional[int] = None, recipient_device_id: Optional[int] = None):
    from . import models
    m = models.EncryptedMessage(
        sender_user_id=sender_user_id,
        recipient_user_id=recipient_user_id,
        ciphertext=ciphertext,
        message_type=message_type,
        ratchet_header=ratchet_header,
        sender_device_id=sender_device_id,
        recipient_device_id=recipient_device_id,
    )
    session.add(m)
    session.flush()
    return m


def list_encrypted_inbox(session: Session, recipient_user_id: int, after_id: int = 0, limit: int = 50):
    from . import models
    stmt = (
        select(models.EncryptedMessage)
        .where(models.EncryptedMessage.recipient_user_id == recipient_user_id, models.EncryptedMessage.id > after_id)
        .order_by(models.EncryptedMessage.id.asc())
        .limit(min(limit, 100))
    )
    return session.execute(stmt).scalars().all()


def get_encrypted_message(session: Session, message_id: int):
    from . import models
    return session.get(models.EncryptedMessage, message_id)


def delete_encrypted_message(session: Session, message_id: int) -> bool:
    from . import models
    m = session.get(models.EncryptedMessage, message_id)
    if not m:
        return False
    session.delete(m)
    return True


# -------------------- PreKey Bundle (X3DH) --------------------
def get_prekey_bundle(session: Session, *, device_id: int, consume_onetime: bool = True):
    """返回指定设备的预键包 (identity_key, registration_id, signed_prekey, one_time_prekey)。

    返回 (device, signed_prekey, one_time_prekey) 三元组，其中 one_time_prekey 可能为 None（如果已耗尽）。
    当 consume_onetime=True 时，会在返回时将选中的一次性预键标记为 consumed。
    """
    from . import models
    dev = session.get(models.UserDevice, device_id)
    if not dev:
        return None
    spk = (
        session.execute(
            select(models.SignedPreKey)
            .where(models.SignedPreKey.device_id == device_id, models.SignedPreKey.is_active == True)  # noqa: E712
            .order_by(models.SignedPreKey.id.desc())
            .limit(1)
        )
        .scalar_one_or_none()
    )
    otpk = (
        session.execute(
            select(models.OneTimePreKey)
            .where(models.OneTimePreKey.device_id == device_id, models.OneTimePreKey.consumed_at.is_(None))
            .order_by(models.OneTimePreKey.key_id.asc())
            .limit(1)
        )
        .scalar_one_or_none()
    )
    if otpk and consume_onetime and otpk.consumed_at is None:
        otpk.consumed_at = _now()
    return dev, spk, otpk

