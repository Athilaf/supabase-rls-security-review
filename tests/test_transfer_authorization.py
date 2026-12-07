import psycopg
import pytest


def test_owner_can_transfer_their_own_funds(as_user, two_users_with_wallets, admin_conn):
    data = two_users_with_wallets
    conn = as_user(data["alice"])

    conn.execute(
        "SELECT transfer(%s, %s, %s)",
        (data["wallet_alice"], data["wallet_bob"], 2000),
    )

    alice_balance = admin_conn.execute(
        "SELECT balance_cents FROM wallets WHERE id = %s", (data["wallet_alice"],)
    ).fetchone()[0]
    bob_balance = admin_conn.execute(
        "SELECT balance_cents FROM wallets WHERE id = %s", (data["wallet_bob"],)
    ).fetchone()[0]

    assert alice_balance == 8000
    assert bob_balance == 7000


def test_user_cannot_drain_someone_elses_wallet_via_transfer(as_user, two_users_with_wallets, admin_conn):
    """The RPC runs SECURITY DEFINER as the postgres superuser, which bypasses row-level
    security unconditionally -- RLS cannot stop this call. Only the function's own ownership
    check can. This is the bug this project's test suite was built to catch: an earlier version
    of transfer() had no such check, and Bob could debit Alice's wallet by simply naming it."""
    data = two_users_with_wallets
    conn = as_user(data["bob"])

    with pytest.raises(psycopg.errors.RaiseException, match="not authorized"):
        conn.execute(
            "SELECT transfer(%s, %s, %s)",
            (data["wallet_alice"], data["wallet_bob"], 2000),
        )

    alice_balance = admin_conn.execute(
        "SELECT balance_cents FROM wallets WHERE id = %s", (data["wallet_alice"],)
    ).fetchone()[0]
    assert alice_balance == 10000


def test_transfer_rejects_insufficient_funds(as_user, two_users_with_wallets, admin_conn):
    data = two_users_with_wallets
    conn = as_user(data["alice"])

    with pytest.raises(psycopg.errors.RaiseException, match="insufficient funds"):
        conn.execute(
            "SELECT transfer(%s, %s, %s)",
            (data["wallet_alice"], data["wallet_bob"], 999999),
        )

    alice_balance = admin_conn.execute(
        "SELECT balance_cents FROM wallets WHERE id = %s", (data["wallet_alice"],)
    ).fetchone()[0]
    bob_balance = admin_conn.execute(
        "SELECT balance_cents FROM wallets WHERE id = %s", (data["wallet_bob"],)
    ).fetchone()[0]

    assert alice_balance == 10000
    assert bob_balance == 5000
