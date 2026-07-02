"""A trivial protected endpoint used to demonstrate the auth dependency."""

from __future__ import annotations

from datetime import datetime, timezone

from fastapi import APIRouter, Depends

from app.api.deps import get_current_user
from app.services.user_store import User

router = APIRouter(prefix="/api", tags=["protected"])


@router.get("/secret")
def secret(user: User = Depends(get_current_user)) -> dict:
    return {
        "message": f"Hello {user.full_name}, this is a protected resource.",
        "user_id": user.id,
        "served_at": datetime.now(timezone.utc).isoformat(),
    }
