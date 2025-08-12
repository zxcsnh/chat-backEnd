
from __future__ import annotations

from datetime import datetime, timezone
from typing import Optional

from sqlalchemy import Integer, String, DateTime, ForeignKey, Text, UniqueConstraint, Boolean, SmallInteger, Index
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
    username: Mapped[str] = mapped_column(String(50), unique=True, nullable=False, index=True)
    # 展示昵称（可为空）
    display_name: Mapped[Optional[str]] = mapped_column(String(80))
    # 密码哈希（PBKDF2/BCrypt/Argon2 等）
    password_hash: Mapped[str] = mapped_column(String(255)) 
    # 用户状态：normal / banned 等
    status: Mapped[str] = mapped_column(String(20), default="normal", nullable=False)
    # 创建时间（UTC）
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=lambda: datetime.now(timezone.utc), nullable=False)
    # 更新时间（自动）
    updated_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), server_default=func.now(), onupdate=func.now(), nullable=False)

    # 旧的普通消息/会话关系已移除

    def __repr__(self) -> str:  # pragma: no cover
        return f"<User id={self.id} username={self.username}>"


## 已移除普通会话/消息模型，统一使用加密消息表 (EncryptedMessage) 承担投递载体。


# ---------------------------------------------------------------------------
# 以下为 Signal 协议所需的核心附加数据结构（多设备 + 预键 + 会话状态 + 加密载荷）
# 说明：
#   - 服务器仅存储公钥材料 / 会话状态密文，不存储用户私钥（客户端本地保存）。
#   - 可先实现『单设备』，多设备结构预留，不影响后续扩展。
# ---------------------------------------------------------------------------

# ---------------------------------------------------------------------------
# UserDevice  用户设备（支持多设备，Signal 中每个设备有独立的 device_id 与预键）
# ---------------------------------------------------------------------------
class UserDevice(Base):
    __tablename__ = "user_devices"
    __table_args__ = (
        UniqueConstraint("user_id", "device_id", name="uq_user_device_per_user"),
    )

    id: Mapped[int] = mapped_column(Integer, primary_key=True, autoincrement=True)  # 主键ID
    user_id: Mapped[int] = mapped_column(ForeignKey("users.id", ondelete="CASCADE"), index=True)  # 所属用户
    device_id: Mapped[int] = mapped_column(Integer, nullable=False, default=1)  # 设备序号（Signal 主设备=1，其它递增）
    registration_id: Mapped[int] = mapped_column(Integer, nullable=False)  # Signal Registration ID (16-bit)
    name: Mapped[Optional[str]] = mapped_column(String(50))  # 设备名称/备注
    identity_key_public: Mapped[str] = mapped_column(Text, nullable=False)  # 身份公钥(长效 Identity Key 公钥 Base64)
    identity_key_fingerprint: Mapped[Optional[str]] = mapped_column(String(128))  # 指纹（可存 SHA256 / safety number 一部分）
    is_primary: Mapped[bool] = mapped_column(Boolean, default=True, nullable=False)  # 是否主设备（首个设备）
    last_seen_at: Mapped[Optional[datetime]] = mapped_column(DateTime(timezone=True))  # 最近在线时间
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=lambda: datetime.now(timezone.utc), nullable=False)  # 注册时间
    deleted_at: Mapped[Optional[datetime]] = mapped_column(DateTime(timezone=True))  # 逻辑删除时间

    user: Mapped["User"] = relationship(back_populates="devices")
    signed_prekeys: Mapped[list["SignedPreKey"]] = relationship(back_populates="device", cascade="all, delete-orphan")
    one_time_prekeys: Mapped[list["OneTimePreKey"]] = relationship(back_populates="device", cascade="all, delete-orphan")
    sessions_local: Mapped[list["SessionState"]] = relationship(back_populates="local_device", foreign_keys="SessionState.local_device_id", cascade="all, delete-orphan")
    sessions_remote: Mapped[list["SessionState"]] = relationship(back_populates="remote_device", foreign_keys="SessionState.remote_device_id")
    sent_payloads: Mapped[list["EncryptedMessage"]] = relationship(back_populates="sender_device", foreign_keys="EncryptedMessage.sender_device_id")
    received_payloads: Mapped[list["EncryptedMessage"]] = relationship(back_populates="recipient_device", foreign_keys="EncryptedMessage.recipient_device_id")

    def __repr__(self) -> str:  # pragma: no cover
        return f"<UserDevice id={self.id} user={self.user_id} device={self.device_id}>"


# 将 devices 关系挂到 User（避免在上面修改大量现有代码，这里追加属性）
User.devices = relationship("UserDevice", back_populates="user", cascade="all, delete-orphan")  # type: ignore[attr-defined]


# ---------------------------------------------------------------------------
# SignedPreKey  当前有效的长期签名预键（通常定期轮换）
# ---------------------------------------------------------------------------
class SignedPreKey(Base):
    __tablename__ = "signed_prekeys"
    __table_args__ = (
        UniqueConstraint("device_id", "key_id", name="uq_signed_prekey_device_keyid"),
    )

    id: Mapped[int] = mapped_column(Integer, primary_key=True, autoincrement=True)  # 主键
    device_id: Mapped[int] = mapped_column(ForeignKey("user_devices.id", ondelete="CASCADE"), index=True)  # 所属设备
    key_id: Mapped[int] = mapped_column(Integer, nullable=False)  # 预键 ID（客户端生成）
    public_key: Mapped[str] = mapped_column(Text, nullable=False)  # 公钥(Base64)
    signature: Mapped[str] = mapped_column(Text, nullable=False)  # 对 public_key 的签名
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=lambda: datetime.now(timezone.utc), nullable=False)  # 创建时间
    expires_at: Mapped[Optional[datetime]] = mapped_column(DateTime(timezone=True))  # 过期时间（可选）
    is_active: Mapped[bool] = mapped_column(Boolean, default=True, nullable=False)  # 是否仍为当前有效

    device: Mapped[UserDevice] = relationship(back_populates="signed_prekeys")

    def __repr__(self) -> str:  # pragma: no cover
        return f"<SignedPreKey id={self.id} dev={self.device_id} kid={self.key_id}>"


# ---------------------------------------------------------------------------
# OneTimePreKey  一次性预键（被取用后标记 consumed）
# ---------------------------------------------------------------------------
class OneTimePreKey(Base):
    __tablename__ = "one_time_prekeys"
    __table_args__ = (
        UniqueConstraint("device_id", "key_id", name="uq_onetime_prekey_device_keyid"),
    )

    id: Mapped[int] = mapped_column(Integer, primary_key=True, autoincrement=True)  # 主键
    device_id: Mapped[int] = mapped_column(ForeignKey("user_devices.id", ondelete="CASCADE"), index=True)  # 所属设备
    key_id: Mapped[int] = mapped_column(Integer, nullable=False)  # 客户端生成的预键 ID
    public_key: Mapped[str] = mapped_column(Text, nullable=False)  # 公钥(Base64)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=lambda: datetime.now(timezone.utc), nullable=False)
    consumed_at: Mapped[Optional[datetime]] = mapped_column(DateTime(timezone=True), index=True)  # 被取用时间（非空表示已使用）

    device: Mapped[UserDevice] = relationship(back_populates="one_time_prekeys")

    def __repr__(self) -> str:  # pragma: no cover
        return f"<OneTimePreKey id={self.id} dev={self.device_id} kid={self.key_id} consumed={self.consumed_at is not None}>"


# ---------------------------------------------------------------------------
# SessionState  双向设备对之间的 Double Ratchet 会话状态（密文或序列化 blob）
# ---------------------------------------------------------------------------
class SessionState(Base):
    __tablename__ = "session_states"
    __table_args__ = (
        UniqueConstraint("local_device_id", "remote_device_id", name="uq_session_pair"),
    )

    id: Mapped[int] = mapped_column(Integer, primary_key=True, autoincrement=True)  # 主键
    local_device_id: Mapped[int] = mapped_column(ForeignKey("user_devices.id", ondelete="CASCADE"), index=True)  # 本端设备
    remote_device_id: Mapped[int] = mapped_column(ForeignKey("user_devices.id", ondelete="CASCADE"), index=True)  # 远端设备
    session_version: Mapped[int] = mapped_column(SmallInteger, default=1, nullable=False)  # 协议版本（预留）
    state_blob: Mapped[str] = mapped_column(Text, nullable=False)  # 会话状态序列化（可再加密存储）
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=lambda: datetime.now(timezone.utc), nullable=False)
    updated_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=lambda: datetime.now(timezone.utc), onupdate=lambda: datetime.now(timezone.utc), nullable=False)
    last_used_at: Mapped[Optional[datetime]] = mapped_column(DateTime(timezone=True), index=True)  # 最近使用时间（发/收消息）

    local_device: Mapped[UserDevice] = relationship(back_populates="sessions_local", foreign_keys=[local_device_id])
    remote_device: Mapped[UserDevice] = relationship(back_populates="sessions_remote", foreign_keys=[remote_device_id])

    def __repr__(self) -> str:  # pragma: no cover
        return f"<SessionState id={self.id} local={self.local_device_id} remote={self.remote_device_id}>"


# ---------------------------------------------------------------------------
# EncryptedMessage  消息加密载荷（与逻辑 Message 分离，可支持多设备多副本）
# 简化：当前一条逻辑消息只对应一条加密载荷（单设备），后续可拆成多条。
# ---------------------------------------------------------------------------
class EncryptedMessage(Base):
    __tablename__ = "encrypted_messages"
    __table_args__ = (
        Index("ix_encrypted_recipient", "recipient_user_id", "created_at"),
        Index("ix_encrypted_sender", "sender_user_id", "created_at"),
    )

    id: Mapped[int] = mapped_column(Integer, primary_key=True, autoincrement=True)  # 主键
    sender_user_id: Mapped[int] = mapped_column(ForeignKey("users.id", ondelete="CASCADE"), index=True)  # 发送者用户
    recipient_user_id: Mapped[int] = mapped_column(ForeignKey("users.id", ondelete="CASCADE"), index=True)  # 接收者用户
    sender_device_id: Mapped[Optional[int]] = mapped_column(ForeignKey("user_devices.id", ondelete="SET NULL"), index=True)  # 发送设备（可为空：历史迁移/兼容）
    recipient_device_id: Mapped[Optional[int]] = mapped_column(ForeignKey("user_devices.id", ondelete="SET NULL"), index=True)  # 接收设备（单设备可空）
    message_type: Mapped[str] = mapped_column(String(20), default="normal", nullable=False)  # normal / prekey / receipt / system
    ciphertext: Mapped[str] = mapped_column(Text, nullable=False)  # 密文主体
    ratchet_header: Mapped[Optional[str]] = mapped_column(Text)  # 双棘轮头部
    plaintext_sha256: Mapped[Optional[str]] = mapped_column(String(64))  # 可选的明文哈希校验
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=lambda: datetime.now(timezone.utc), nullable=False)  # 存储时间
    delivered_at: Mapped[Optional[datetime]] = mapped_column(DateTime(timezone=True), index=True)  # 投递给客户端确认时间（可选）
    read_at: Mapped[Optional[datetime]] = mapped_column(DateTime(timezone=True), index=True)  # 已读时间（由客户端回执）

    sender_device: Mapped[Optional[UserDevice]] = relationship("UserDevice", foreign_keys=[sender_device_id])
    recipient_device: Mapped[Optional[UserDevice]] = relationship("UserDevice", foreign_keys=[recipient_device_id])

    def __repr__(self) -> str:  # pragma: no cover
        return f"<EncryptedMessage id={self.id} from={self.sender_user_id} to={self.recipient_user_id}>"


# ---------------------------------------------------------------------------
# Attachment
# ---------------------------------------------------------------------------
# 附件表已移除（暂不需要）


# ---------------------------------------------------------------------------
# ConversationMember
# ---------------------------------------------------------------------------
# 已移除成员表（仅一对一暂不需要）
