"""Tiny in-memory user store.

Production: replace with a database-backed repository. The shape of
:class:`UserStore` is the only contract the rest of the app depends on,
so swapping in SQLAlchemy/Tortoise is a localised change.
"""

from __future__ import annotations

import uuid
from dataclasses import dataclass

from app.core.config import settings
from app.core.security import hash_password, verify_password


@dataclass
class User:
    id: str
    email: str
    hashed_password: str
    full_name: str = "Demo User"


class UserStore:
    def __init__(self) -> None:
        self._by_id: dict[str, User] = {}
        self._by_email: dict[str, User] = {}
        # Seed a demo user from env config.
        self.create(settings.demo_user_email, settings.demo_user_password, "Demo User")

    def create(self, email: str, password: str, full_name: str = "") -> User:
        if email in self._by_email:
            raise ValueError(f"User {email!r} already exists")
        user = User(
            id=str(uuid.uuid4()),
            email=email,
            hashed_password=hash_password(password),
            full_name=full_name or email.split("@")[0],
        )
        self._by_id[user.id] = user
        self._by_email[email] = user
        return user

    def get(self, user_id: str) -> User | None:
        return self._by_id.get(user_id)

    def get_by_email(self, email: str) -> User | None:
        return self._by_email.get(email)

    def authenticate(self, email: str, password: str) -> User | None:
        user = self.get_by_email(email)
        if not user or not verify_password(password, user.hashed_password):
            return None
        return user


user_store = UserStore()
