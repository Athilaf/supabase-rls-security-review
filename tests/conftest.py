import os
import uuid
from pathlib import Path

import psycopg
import pytest

DB_HOST = os.environ.get("PGHOST", "localhost")
DB_PORT = os.environ.get("PGPORT", "5432")
DB_NAME = os.environ.get("PGDATABASE", "supabase_test")
ADMIN_USER = os.environ.get("PGUSER", "postgres")
ADMIN_PASSWORD = os.environ.get("PGPASSWORD", "postgres")


def admin_dsn():
    return f"host={DB_HOST} port={DB_PORT} dbname={DB_NAME} user={ADMIN_USER} password={ADMIN_PASSWORD}"


def app_dsn():
    return f"host={DB_HOST} port={DB_PORT} dbname={DB_NAME} user=authenticated password=authenticated_password"


@pytest.fixture(scope="session", autouse=True)
def apply_schema():
    schema_path = Path(__file__).parent.parent / "db" / "schema.sql"
    with psycopg.connect(admin_dsn(), autocommit=True) as conn:
        conn.execute(schema_path.read_text(encoding="utf-8"))
    yield


@pytest.fixture()
def admin_conn():
    with psycopg.connect(admin_dsn(), autocommit=True) as conn:
        yield conn


@pytest.fixture(autouse=True)
def reset_tables(admin_conn):
    admin_conn.execute("TRUNCATE wallets RESTART IDENTITY CASCADE")
    yield


@pytest.fixture()
def as_user():
    """Open a connection as the low-privilege `authenticated` role, with auth.uid() pinned to
    the given user -- exactly what PostgREST does per-request in real Supabase: set the JWT
    subject claim as a session GUC, then run the request's queries on that connection."""
    conns = []

    def _connect(user_id):
        conn = psycopg.connect(app_dsn(), autocommit=True)
        conn.execute("SELECT set_config('request.jwt.claim.sub', %s, false)", (str(user_id),))
        conns.append(conn)
        return conn

    yield _connect
    for c in conns:
        c.close()


@pytest.fixture()
def two_users_with_wallets(admin_conn, reset_tables):
    alice = uuid.uuid4()
    bob = uuid.uuid4()
    wallet_alice = admin_conn.execute(
        "INSERT INTO wallets (user_id, balance_cents) VALUES (%s, 10000) RETURNING id", (alice,)
    ).fetchone()[0]
    wallet_bob = admin_conn.execute(
        "INSERT INTO wallets (user_id, balance_cents) VALUES (%s, 5000) RETURNING id", (bob,)
    ).fetchone()[0]
    return {
        "alice": alice,
        "bob": bob,
        "wallet_alice": wallet_alice,
        "wallet_bob": wallet_bob,
    }
