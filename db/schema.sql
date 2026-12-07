-- Run as the postgres superuser, mirroring how Supabase itself applies SQL migrations: every
-- migration-created object (tables, functions) is owned by `postgres`, a real superuser.

CREATE EXTENSION IF NOT EXISTS pgcrypto;

-- Supabase provides auth.uid() for real; reproduced here exactly as Supabase implements it --
-- it reads the JWT "sub" claim that PostgREST sets as a per-request GUC. Simulating a logged-in
-- user in a test is just setting this GUC before running a query, the same mechanism Supabase
-- uses in production.
CREATE SCHEMA IF NOT EXISTS auth;

CREATE OR REPLACE FUNCTION auth.uid() RETURNS uuid
LANGUAGE sql STABLE
AS $$
  SELECT nullif(current_setting('request.jwt.claim.sub', true), '')::uuid
$$;

DO $$
BEGIN
    IF NOT EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'authenticated') THEN
        CREATE ROLE authenticated LOGIN PASSWORD 'authenticated_password';
    END IF;
END
$$;

CREATE TABLE IF NOT EXISTS wallets (
    id uuid PRIMARY KEY DEFAULT gen_random_uuid(),
    user_id uuid NOT NULL,
    balance_cents bigint NOT NULL DEFAULT 0 CHECK (balance_cents >= 0)
);

-- No DELETE granted -- same "the capability doesn't exist" principle as an append-only ledger:
-- there's no row-level policy to misconfigure for a privilege the role was never given.
GRANT SELECT, INSERT, UPDATE ON wallets TO authenticated;

ALTER TABLE wallets ENABLE ROW LEVEL SECURITY;
ALTER TABLE wallets FORCE ROW LEVEL SECURITY;

DROP POLICY IF EXISTS wallets_select_own ON wallets;
CREATE POLICY wallets_select_own ON wallets
    FOR SELECT USING (user_id = auth.uid());

DROP POLICY IF EXISTS wallets_insert_own ON wallets;
CREATE POLICY wallets_insert_own ON wallets
    FOR INSERT WITH CHECK (user_id = auth.uid());

DROP POLICY IF EXISTS wallets_update_own ON wallets;
CREATE POLICY wallets_update_own ON wallets
    FOR UPDATE USING (user_id = auth.uid()) WITH CHECK (user_id = auth.uid());

-- RPC exposed to clients as supabase.rpc('transfer', {...}) -- SECURITY DEFINER so a regular
-- user can move funds between two wallets without holding UPDATE rights on a row they don't own.
-- It executes as `postgres`, a superuser -- which means it bypasses row-level security entirely
-- and unconditionally, FORCE ROW LEVEL SECURITY above notwithstanding (superusers are exempt from
-- RLS, full stop; FORCE only affects non-superuser table owners). RLS has no say inside this
-- function at all. The function's own authorization check is the only thing standing between
-- "transfer your own funds" and "drain anyone's wallet".
CREATE OR REPLACE FUNCTION transfer(from_wallet uuid, to_wallet uuid, amount_cents bigint)
RETURNS void
LANGUAGE plpgsql
SECURITY DEFINER
AS $$
DECLARE
    current_balance bigint;
BEGIN
    IF (SELECT user_id FROM wallets WHERE id = from_wallet) <> auth.uid() THEN
        RAISE EXCEPTION 'not authorized to debit wallet %', from_wallet;
    END IF;

    SELECT balance_cents INTO current_balance FROM wallets WHERE id = from_wallet;
    IF current_balance < amount_cents THEN
        RAISE EXCEPTION 'insufficient funds in wallet %', from_wallet;
    END IF;

    UPDATE wallets SET balance_cents = balance_cents - amount_cents WHERE id = from_wallet;
    UPDATE wallets SET balance_cents = balance_cents + amount_cents WHERE id = to_wallet;
END;
$$;

GRANT EXECUTE ON FUNCTION transfer(uuid, uuid, bigint) TO authenticated;
