def test_user_sees_only_their_own_wallet(as_user, two_users_with_wallets):
    data = two_users_with_wallets
    conn = as_user(data["alice"])

    rows = conn.execute("SELECT id, balance_cents FROM wallets").fetchall()

    assert [r[0] for r in rows] == [data["wallet_alice"]]


def test_user_cannot_update_someone_elses_wallet(as_user, two_users_with_wallets, admin_conn):
    data = two_users_with_wallets
    conn = as_user(data["bob"])

    cur = conn.execute(
        "UPDATE wallets SET balance_cents = 0 WHERE id = %s", (data["wallet_alice"],)
    )

    assert cur.rowcount == 0

    alice_balance = admin_conn.execute(
        "SELECT balance_cents FROM wallets WHERE id = %s", (data["wallet_alice"],)
    ).fetchone()[0]
    assert alice_balance == 10000


def test_connection_with_no_jwt_claim_sees_nothing(two_users_with_wallets):
    import psycopg

    from tests.conftest import app_dsn

    conn = psycopg.connect(app_dsn(), autocommit=True)
    try:
        rows = conn.execute("SELECT id FROM wallets").fetchall()
        assert rows == []
    finally:
        conn.close()
