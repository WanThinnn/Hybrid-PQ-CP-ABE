# SPDX-License-Identifier: Apache-2.0
"""Persistent, single-host replay admission for signed ciphertext envelopes.

Reference deployment code; SQLite must be on a local persistent filesystem.
Use one shared transactional database instead for multiple application hosts.
"""
import json
import re
import sqlite3
import time
from contextlib import closing

from pq_cp_abe.signatures import verify_ciphertext


def request_metadata(*, tenant, audience, request_id, issued_at, expires_at):
    """Sender and receiver construct the same exact authenticated bytes."""
    if not all(isinstance(v, str) and 0 < len(v) <= 256 for v in (tenant, audience)):
        raise ValueError("tenant and audience must be nonempty bounded strings")
    if not isinstance(request_id, str) or not re.fullmatch(r"[0-9a-f]{32}", request_id):
        raise ValueError("request_id must be a fresh random 128-bit lowercase hex ID")
    if any(type(v) is not int or not 0 <= v < 2**63 for v in (issued_at, expires_at)):
        raise ValueError("timestamps must be nonnegative Unix seconds")
    if expires_at <= issued_at:
        raise ValueError("expiry must follow issue time")
    return json.dumps(dict(version=1, tenant=tenant, audience=audience,
                           request_id=request_id, issued_at=issued_at, expires_at=expires_at),
                      sort_keys=True, separators=(",", ":"), ensure_ascii=True).encode("ascii")


class ReplayGuard:
    """At-most-once admission, not exactly-once business processing.

    A crash after admission consumes the ID. Business effects that need retry
    must use a transactional inbox/outbox in the application's own database.
    Never silently fall back to memory if persistence fails.
    """
    def __init__(self, database, *, max_lifetime=300, clock_skew=30):
        if str(database) == ":memory:":
            raise ValueError("persistent database required")
        if type(max_lifetime) is not int or max_lifetime <= 0:
            raise ValueError("max_lifetime must be positive")
        if type(clock_skew) is not int or clock_skew < 0:
            raise ValueError("clock_skew must be nonnegative")
        self.database, self.max_lifetime, self.clock_skew = str(database), max_lifetime, clock_skew
        with closing(self._connect()) as db, db:
            db.execute("CREATE TABLE IF NOT EXISTS admitted (tenant TEXT NOT NULL, audience TEXT NOT NULL, "
                       "request_id TEXT NOT NULL, retain_until INTEGER NOT NULL, "
                       "PRIMARY KEY(tenant,audience,request_id))")

    def _connect(self):
        return sqlite3.connect(self.database, timeout=10)

    def accept(self, envelope, public_key, algorithm, *, tenant, audience, request_id,
               issued_at, expires_at, now=None):
        metadata = request_metadata(tenant=tenant, audience=audience, request_id=request_id,
                                    issued_at=issued_at, expires_at=expires_at)
        now = int(time.time()) if now is None else now
        if type(now) is not int or now < 0:
            raise ValueError("invalid clock")
        if (expires_at-issued_at > self.max_lifetime or issued_at > now+self.clock_skew
                or now > expires_at+self.clock_skew):
            raise ValueError("request outside permitted time window")
        # Invalid signatures/metadata never reserve an ID. Only this verified
        # ciphertext can be returned after the durable uniqueness claim commits.
        ciphertext = verify_ciphertext(envelope, public_key, algorithm, expected_metadata=metadata)
        with closing(self._connect()) as db, db:
            db.execute("BEGIN IMMEDIATE")
            db.execute("DELETE FROM admitted WHERE retain_until < ?", (now,))
            try:
                db.execute("INSERT INTO admitted VALUES (?,?,?,?)",
                           (tenant, audience, request_id, expires_at+self.clock_skew))
            except sqlite3.IntegrityError as exc:
                raise ValueError("replayed request") from exc
        return ciphertext
