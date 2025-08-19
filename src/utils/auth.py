from __future__ import annotations

from fastapi import Depends, HTTPException
from fastapi.security import OAuth2PasswordBearer
from sqlalchemy.orm import Session

from .jwt import decode_and_verify as jwt_decode
from .db import get_db_session
from .models import User

# 使用简单的 Bearer 方案获取 token，再用我们的 jwt_decode 校验
oauth2_scheme = OAuth2PasswordBearer(tokenUrl="/login")


def get_current_user(
    token: str = Depends(oauth2_scheme), db: Session = Depends(get_db_session)
) -> User:
    try:
        payload = jwt_decode(token)
    except Exception:
        raise HTTPException(status_code=401, detail="invalid token")
    user_id = int(payload.get("sub", 0))
    u = db.get(User, user_id)
    if not u:
        raise HTTPException(status_code=401, detail="user not found")
    return u
