from __future__ import annotations

from datetime import datetime, timezone
from typing import Optional

from sqlalchemy import (
    Integer,
    String,
    DateTime,
    ForeignKey,
    Text,
    Boolean,
    UniqueConstraint,
    Index,
    CheckConstraint,
)
from sqlalchemy.orm import Mapped, mapped_column, relationship
from sqlalchemy import func

from .db import Base


# ---------------------------------------------------------------------------
# User
# ---------------------------------------------------------------------------
class User(Base):
    __tablename__ = "users"
    # 主键ID
    id: Mapped[int] = mapped_column(Integer, primary_key=True, autoincrement=True)
    # 唯一用户名（登录标识）
    username: Mapped[str] = mapped_column(
        String(50), unique=True, nullable=False, index=True
    )
    # 展示昵称（可为空）
    display_name: Mapped[Optional[str]] = mapped_column(String(80))
    # 密码哈希
    password_hash: Mapped[str] = mapped_column(String(255))
    # 用户状态：normal / banned 等
    status: Mapped[str] = mapped_column(String(20), default="normal", nullable=False)
    # 签名公钥
    pubkey: Mapped[str] = mapped_column(String(255), nullable=True)
    # 创建时间（UTC）
    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True),
        default=lambda: datetime.now(timezone.utc),
        nullable=False,
    )
    # 更新时间（自动）
    updated_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True),
        server_default=func.now(),
        onupdate=func.now(),
        nullable=False,
    )

    # 关系
    messages_sent: Mapped[list["Message"]] = relationship(
        back_populates="sender",
        foreign_keys="Message.sender_id",
        cascade="all, delete-orphan",
        passive_deletes=True,
    )
    messages_received: Mapped[list["Message"]] = relationship(
        back_populates="recipient",
        foreign_keys="Message.recipient_id",
        passive_deletes=True,
    )

    conversations_as_a: Mapped[list["Conversation"]] = relationship(
        back_populates="user_a",
        foreign_keys="Conversation.user_a_id",
        cascade="all, delete-orphan",
        passive_deletes=True,
    )
    conversations_as_b: Mapped[list["Conversation"]] = relationship(
        back_populates="user_b",
        foreign_keys="Conversation.user_b_id",
        cascade="all, delete-orphan",
        passive_deletes=True,
    )

    def __repr__(self) -> str:  # pragma: no cover
        return f"<User id={self.id} username={self.username}>"


# ---------------------------------------------------------------------------
# Conversation 两人会话（去重：固定 user_a_id < user_b_id）
# ---------------------------------------------------------------------------
class Conversation(Base):
    __tablename__ = "conversations"
    __table_args__ = (
        # 保证两人唯一会话
        UniqueConstraint("user_a_id", "user_b_id", name="uq_conversation_pair"),
        # 约束顺序，避免 (u1,u2) 与 (u2,u1) 重复
        CheckConstraint("user_a_id < user_b_id", name="ck_conversation_order"),
        Index("ix_conversation_lastmsg", "last_message_at"),
    )

    id: Mapped[int] = mapped_column(Integer, primary_key=True, autoincrement=True)
    user_a_id: Mapped[int] = mapped_column(
        ForeignKey("users.id", ondelete="CASCADE"), nullable=False, index=True
    )
    user_b_id: Mapped[int] = mapped_column(
        ForeignKey("users.id", ondelete="CASCADE"), nullable=False, index=True
    )
    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True),
        default=lambda: datetime.now(timezone.utc),
        nullable=False,
    )
    updated_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True),
        default=lambda: datetime.now(timezone.utc),
        onupdate=lambda: datetime.now(timezone.utc),
        nullable=False,
    )
    last_message_at: Mapped[Optional[datetime]] = mapped_column(
        DateTime(timezone=True), index=True
    )

    user_a: Mapped[User] = relationship(
        back_populates="conversations_as_a", foreign_keys=[user_a_id]
    )
    user_b: Mapped[User] = relationship(
        back_populates="conversations_as_b", foreign_keys=[user_b_id]
    )

    messages: Mapped[list["Message"]] = relationship(
        back_populates="conversation",
        cascade="all, delete-orphan",
        passive_deletes=True,
        order_by="Message.created_at",
    )

    def __repr__(self) -> str:  # pragma: no cover
        return f"<Conversation id={self.id} a={self.user_a_id} b={self.user_b_id}>"


# ---------------------------------------------------------------------------
# Message 普通文本消息（一对一）
# ---------------------------------------------------------------------------
class Message(Base):
    __tablename__ = "messages"
    __table_args__ = (
        Index("ix_msg_conversation_time", "conversation_id", "created_at"),
        Index("ix_msg_recipient_unread", "recipient_id", "read_at"),
    )

    id: Mapped[int] = mapped_column(Integer, primary_key=True, autoincrement=True)
    conversation_id: Mapped[int] = mapped_column(
        ForeignKey("conversations.id", ondelete="CASCADE"), nullable=False, index=True
    )
    sender_id: Mapped[int] = mapped_column(
        ForeignKey("users.id", ondelete="CASCADE"), nullable=False, index=True
    )
    recipient_id: Mapped[int] = mapped_column(
        ForeignKey("users.id", ondelete="CASCADE"), nullable=False, index=True
    )
    content: Mapped[str] = mapped_column(Text, nullable=False)

    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True),
        default=lambda: datetime.now(timezone.utc),
        nullable=False,
    )
    delivered_at: Mapped[Optional[datetime]] = mapped_column(
        DateTime(timezone=True), index=True
    )
    read_at: Mapped[Optional[datetime]] = mapped_column(
        DateTime(timezone=True), index=True
    )
    is_deleted: Mapped[bool] = mapped_column(Boolean, default=False, nullable=False)

    conversation: Mapped[Conversation] = relationship(back_populates="messages")
    sender: Mapped[User] = relationship(
        back_populates="messages_sent", foreign_keys=[sender_id]
    )
    recipient: Mapped[User] = relationship(
        back_populates="messages_received", foreign_keys=[recipient_id]
    )

    def __repr__(self) -> str:  # pragma: no cover
        return f"<Message id={self.id} conv={self.conversation_id} from={self.sender_id} to={self.recipient_id}>"
