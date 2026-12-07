# Supabase RLS Security Review: When Row-Level Security Isn't Even in the Room

Row-Level Security is Supabase's headline answer to "how do I stop one user from reading another
user's data." It works -- for direct table access. It has nothing to say about a `SECURITY
DEFINER` RPC function, which is exactly how Supabase recommends exposing any business logic more
complex than plain CRUD. This project builds a wallet transfer feature the way Supabase actually
recommends building one, and documents a real authorization bug the test suite caught in the
process.

Built as a portfolio demonstration (no proprietary code or employer data involved).

## Why RLS can't help here

`auth.uid()` is reproduced here exactly as Supabase implements it: a SQL function reading the JWT
subject claim that PostgREST sets as a per-request session variable. Direct queries against
`wallets` go through RLS policies scoped to `user_id = auth.uid()` -- correct, and tested.

The `transfer(from_wallet, to_wallet, amount_cents)` RPC is different. It's marked `SECURITY
DEFINER` so an ordinary user can move funds between two wallets without being granted `UPDATE` on
rows they don't own -- the standard Supabase pattern for any RPC that needs to touch more than the
caller's own data. It runs as `postgres`, a superuser, in both real Supabase (every SQL migration
is applied as `postgres`) and in this project's CI. **Superusers are exempt from row-level
security, full stop** -- `FORCE ROW LEVEL SECURITY` on the table changes nothing for them. Inside
this function, RLS isn't bypassed by a misconfiguration; it was never in effect to begin with.

## The real bug the test suite caught

The first version of `transfer()` moved money without checking who was asking:

```sql
CREATE OR REPLACE FUNCTION transfer(from_wallet uuid, to_wallet uuid, amount_cents bigint)
RETURNS void LANGUAGE plpgsql SECURITY DEFINER AS $$
BEGIN
    UPDATE wallets SET balance_cents = balance_cents - amount_cents WHERE id = from_wallet;
    UPDATE wallets SET balance_cents = balance_cents + amount_cents WHERE id = to_wallet;
END;
$$;
```

Any authenticated user could call `transfer(victim_wallet, attacker_wallet, amount)` and drain a
wallet they had never been granted a single row-level privilege on -- RLS policies on `wallets`
were airtight and completely irrelevant, because the function runs with superuser privileges that
ignore them entirely.

`test_user_cannot_drain_someone_elses_wallet_via_transfer` failed against that version
immediately: Bob could successfully debit Alice's wallet. The fix adds one check at the top of the
function:

```sql
IF (SELECT user_id FROM wallets WHERE id = from_wallet) <> auth.uid() THEN
    RAISE EXCEPTION 'not authorized to debit wallet %', from_wallet;
END IF;
```

RLS protects reads and writes that go through PostgREST's normal row-filtered path. A `SECURITY
DEFINER` function is an escape hatch from that path by design -- which means it's the one place in
a Supabase schema where the policy engine can't save you, and the function has to do the
authorization check itself.

## Architecture

```mermaid
flowchart TD
    Client[Authenticated client] -->|direct query| PostgREST[PostgREST]
    PostgREST -->|sets request.jwt.claim.sub| DirectPath[RLS-filtered query]
    DirectPath -->|user_id = auth.uid| Wallets[(wallets table)]

    Client -->|supabase.rpc transfer| RPC[transfer SECURITY DEFINER]
    RPC -->|executes as postgres, a superuser| Bypass[RLS not evaluated at all]
    Bypass --> Wallets

    RPC --> Check{from_wallet.user_id equals auth.uid?}
    Check -- No --> Reject[RAISE EXCEPTION, nothing written]
    Check -- Yes --> Debit[Debit from_wallet, credit to_wallet]
```

## Sequence: the drain attempt, then the fix

```mermaid
sequenceDiagram
    participant Bob
    participant RPC as transfer()
    participant DB as wallets table

    Bob->>RPC: transfer(alice_wallet, bob_wallet, 2000)
    Note over RPC: Runs as postgres -- RLS is not evaluated here
    RPC->>DB: debit alice_wallet, credit bob_wallet
    DB-->>RPC: done, no authorization checked
    RPC-->>Bob: success -- the pre-fix version

    Note over RPC: After the fix
    Bob->>RPC: transfer(alice_wallet, bob_wallet, 2000)
    RPC->>DB: SELECT user_id FROM wallets WHERE id = alice_wallet
    DB-->>RPC: alice's user_id, does not match Bob's auth.uid()
    RPC-->>Bob: RAISE EXCEPTION not authorized, nothing written
```

## What's actually proven, not just claimed

Tests run against a real Postgres 16 instance (a GitHub Actions service container, not a mock),
simulating Supabase's actual request-scoped `auth.uid()` mechanism:

- `test_user_sees_only_their_own_wallet` / `test_user_cannot_update_someone_elses_wallet` --
  direct-table RLS does its job.
- `test_connection_with_no_jwt_claim_sees_nothing` -- a connection that never authenticates sees
  zero rows, not every row.
- `test_user_cannot_drain_someone_elses_wallet_via_transfer` -- the bug above, now fixed and
  guarded by a test that fails loudly if the check is ever removed.
- `test_transfer_rejects_insufficient_funds` -- a transfer that would overdraw the source wallet
  is rejected and leaves both balances untouched.

## Stack

PostgreSQL 16, PL/pgSQL, Python, `psycopg`, pytest, GitHub Actions.

## Running it locally

Requires a local Postgres instance.

```bash
createdb supabase_test
pip install -r requirements.txt
PGDATABASE=supabase_test pytest tests -v
```

## Project layout

- `db/schema.sql` -- the `auth.uid()` stub, the `wallets` table and its RLS policies, and the
  `transfer()` RPC.
- `tests/conftest.py` -- fixtures that open connections as the low-privilege `authenticated` role
  with a pinned `auth.uid()`, the same mechanism PostgREST uses per request.
- `tests/` -- direct-access RLS checks and the transfer authorization bug, 6 tests total.
