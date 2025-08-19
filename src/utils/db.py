from __future__ import annotations

import os
from contextlib import contextmanager
from typing import Generator

from sqlalchemy import create_engine, select, or_
from sqlalchemy.orm import sessionmaker, DeclarativeBase, Session
from datetime import datetime, timezone
from typing import Optional, Iterable

DEFAULT_SQLITE_PATH = os.path.join(os.path.dirname(__file__), "..", "data", "app.db")
DEFAULT_SQLITE_PATH = os.path.abspath(DEFAULT_SQLITE_PATH)

#   sqlite:///absolute/path.db
#   sqlite:///./relative.db
#   postgresql+psycopg://user:pass@host:5432/dbname
#   mysql://user:pass@host:3306/dbname
DATABASE_URL = (
    os.getenv("DATABASE_URL") or f"sqlite:///{DEFAULT_SQLITE_PATH}"
)  # 3 slashes for absolute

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


# FastAPI 依赖注入友好版本：yield 出 Session 实例
def get_db_session() -> Generator[Session, None, None]:
    with get_session() as s:
        yield s


# ---------------------------------------------------------------------------
# CRUD 封装（直接操作 ORM，供 API/服务层调用）
# 说明：所有函数要求传入外部 session，避免内部独立提交带来的事务割裂。
#       若需要快捷一次性操作，可在上层使用 with get_session(): 包裹。
# ---------------------------------------------------------------------------
def _now() -> datetime:
    return datetime.now(timezone.utc)


# 为避免循环导入，在函数内部延迟导入 models


# ---------------------------------------------------------------------------
# Conversations & Messages (simplified normal chat)
# ---------------------------------------------------------------------------
def _normalize_pair(u1: int, u2: int) -> tuple[int, int]:
    if u1 == u2:
        raise ValueError("cannot create conversation with self")
    return (u1, u2) if u1 < u2 else (u2, u1)


def get_or_create_conversation(session: Session, *, user1_id: int, user2_id: int):
    """Return existing conversation for the user pair, or create one.

    Guarantees user_a_id < user_b_id.
    """
    from . import models

    a, b = _normalize_pair(user1_id, user2_id)
    # ensure users exist
    if not session.get(models.User, a) or not session.get(models.User, b):
        raise ValueError("user not found")
    stmt = select(models.Conversation).where(
        models.Conversation.user_a_id == a, models.Conversation.user_b_id == b
    )
    conv = session.execute(stmt).scalar_one_or_none()
    if conv:
        return conv
    conv = models.Conversation(user_a_id=a, user_b_id=b)
    session.add(conv)
    session.flush()
    return conv


def list_conversations(session: Session, *, user_id: int, limit: int = 50):
    from . import models

    stmt = (
        select(models.Conversation)
        .where(
            or_(
                models.Conversation.user_a_id == user_id,
                models.Conversation.user_b_id == user_id,
            )
        )
        .order_by(
            models.Conversation.last_message_at.desc().nullslast(),
            models.Conversation.id.desc(),
        )
        .limit(min(limit, 200))
    )
    return session.execute(stmt).scalars().all()


def delete_conversation(
    session: Session, *, conversation_id: int, by_user_id: int
) -> bool:
    from . import models

    conv = session.get(models.Conversation, conversation_id)
    if not conv:
        return False
    if by_user_id not in (conv.user_a_id, conv.user_b_id):
        raise PermissionError("not a participant")
    session.delete(conv)  # cascade deletes messages
    return True


def create_message(
    session: Session, *, conversation_id: int, sender_id: int, content: str
):
    from . import models

    conv = session.get(models.Conversation, conversation_id)
    if not conv:
        raise ValueError("conversation not found")
    if sender_id not in (conv.user_a_id, conv.user_b_id):
        raise PermissionError("sender not in conversation")
    recipient_id = conv.user_b_id if sender_id == conv.user_a_id else conv.user_a_id
    msg = models.Message(
        conversation_id=conversation_id,
        sender_id=sender_id,
        recipient_id=recipient_id,
        content=content,
    )
    conv.last_message_at = _now()
    session.add(msg)
    session.flush()
    return msg


def list_messages(
    session: Session, *, conversation_id: int, after_id: int = 0, limit: int = 50
):
    from . import models

    stmt = (
        select(models.Message)
        .where(
            models.Message.conversation_id == conversation_id,
            models.Message.id > after_id,
        )
        .order_by(models.Message.id.asc())
        .limit(min(limit, 200))
    )
    return session.execute(stmt).scalars().all()


def mark_messages_delivered(
    session: Session, *, message_ids: list[int], recipient_id: int
) -> int:
    from . import models

    if not message_ids:
        return 0
    count = 0
    for mid in message_ids:
        m = session.get(models.Message, mid)
        if not m:
            continue
        if m.recipient_id != recipient_id:
            continue
        if m.delivered_at is None:
            m.delivered_at = _now()
            count += 1
    return count


def mark_message_read(session: Session, *, message_id: int, user_id: int) -> bool:
    from . import models

    m = session.get(models.Message, message_id)
    if not m:
        return False
    if m.recipient_id != user_id:
        raise PermissionError("only recipient can mark read")
    if m.read_at is None:
        m.read_at = _now()
    return True


def soft_delete_message(session: Session, *, message_id: int, by_user_id: int) -> bool:
    from . import models

    m = session.get(models.Message, message_id)
    if not m:
        return False
    if m.sender_id != by_user_id:
        raise PermissionError("only sender can delete message")
    if not m.is_deleted:
        m.is_deleted = True
    return True
