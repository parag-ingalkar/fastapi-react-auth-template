"""In-memory refresh-token / family tracker.

What it tracks per refresh token (`jti`):

* ``family`` - the rotation lineage id; all jtis chained by one login share it.
* ``user_id`` - owning user.
* ``used`` - flips to True the moment the jti is rotated.
* ``revoked`` - True if its family has been killed (replay or logout).

Replay detection: presenting a ``used`` jti at /auth/refresh means somebody
captured it. We revoke the entire family so the legitimate user (and the
attacker) are both kicked out and forced to re-authenticate.

Production: replace with Redis (`SETEX jti …`) or a DB table. The
:class:`TokenStore` interface stays the same.
"""

from __future__ import annotations

from dataclasses import dataclass, field
from threading import Lock


@dataclass
class RefreshRecord:
    jti: str
    family: str
    user_id: str
    used: bool = False
    revoked: bool = False


@dataclass
class FamilyRecord:
    family: str
    user_id: str
    revoked: bool = False
    jtis: set[str] = field(default_factory=set)


class TokenStore:
    def __init__(self) -> None:
        self._refresh: dict[str, RefreshRecord] = {}
        self._families: dict[str, FamilyRecord] = {}
        self._lock = Lock()

    # ----- families ---------------------------------------------------------
    def register_family(self, family: str, user_id: str) -> None:
        with self._lock:
            self._families[family] = FamilyRecord(family=family, user_id=user_id)

    def revoke_family(self, family: str) -> None:
        with self._lock:
            fam = self._families.get(family)
            if not fam:
                return
            fam.revoked = True
            for jti in fam.jtis:
                rec = self._refresh.get(jti)
                if rec:
                    rec.revoked = True

    def is_family_revoked(self, family: str) -> bool:
        fam = self._families.get(family)
        return bool(fam and fam.revoked)

    # ----- individual jtis --------------------------------------------------
    def register_jti(self, jti: str, family: str, user_id: str) -> None:
        with self._lock:
            self._refresh[jti] = RefreshRecord(jti=jti, family=family, user_id=user_id)
            fam = self._families.setdefault(
                family, FamilyRecord(family=family, user_id=user_id)
            )
            fam.jtis.add(jti)

    def get(self, jti: str) -> RefreshRecord | None:
        return self._refresh.get(jti)

    def mark_used(self, jti: str) -> None:
        with self._lock:
            rec = self._refresh.get(jti)
            if rec:
                rec.used = True

    def clear(self) -> None:  # mostly for tests
        with self._lock:
            self._refresh.clear()
            self._families.clear()


token_store = TokenStore()
