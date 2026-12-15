-- Run this in Supabase SQL Editor (supabase.com > your project > SQL Editor)

-- ═══════════════════════════════════════════════
--  TABLE: tokens (existing - TikTok OAuth tokens)
-- ═══════════════════════════════════════════════
CREATE TABLE IF NOT EXISTS tokens (
  open_id TEXT PRIMARY KEY,
  access_token TEXT NOT NULL,
  refresh_token TEXT NOT NULL,
  expires_at BIGINT NOT NULL,
  refresh_expires_at BIGINT NOT NULL,
  scope TEXT,
  connected_at TIMESTAMPTZ DEFAULT NOW()
);

ALTER TABLE tokens ENABLE ROW LEVEL SECURITY;
CREATE POLICY "Service role full access on tokens" ON tokens
  FOR ALL USING (true) WITH CHECK (true);

-- ═══════════════════════════════════════════════
--  TABLE: users (Stage App accounts)
-- ═══════════════════════════════════════════════
CREATE TABLE IF NOT EXISTS users (
  id UUID DEFAULT gen_random_uuid() PRIMARY KEY,
  name TEXT NOT NULL,
  email TEXT UNIQUE NOT NULL,
  password_hash TEXT NOT NULL,
  plan TEXT DEFAULT 'free' CHECK (plan IN ('free', 'pro')),
  active BOOLEAN DEFAULT true,
  created_at TIMESTAMPTZ DEFAULT NOW()
);

ALTER TABLE users ENABLE ROW LEVEL SECURITY;
CREATE POLICY "Service role full access on users" ON users
  FOR ALL USING (true) WITH CHECK (true);

-- Index for fast email lookups
CREATE INDEX IF NOT EXISTS idx_users_email ON users(email);

-- ═══════════════════════════════════════════════
--  TABLE: payments (Cakto webhook events)
-- ═══════════════════════════════════════════════
CREATE TABLE IF NOT EXISTS payments (
  id UUID DEFAULT gen_random_uuid() PRIMARY KEY,
  cakto_order_id TEXT UNIQUE,
  email TEXT NOT NULL,
  customer_name TEXT,
  event TEXT NOT NULL,
  status TEXT,
  amount NUMERIC,
  product_name TEXT,
  raw_payload JSONB,
  created_at TIMESTAMPTZ DEFAULT NOW()
);

ALTER TABLE payments ENABLE ROW LEVEL SECURITY;
CREATE POLICY "Service role full access on payments" ON payments
  FOR ALL USING (true) WITH CHECK (true);

-- Index for email lookups on payments
CREATE INDEX IF NOT EXISTS idx_payments_email ON payments(email);

-- ═══════════════════════════════════════════════
--  TABLE: tiktok_connections (link user <-> TikTok)
-- ═══════════════════════════════════════════════
CREATE TABLE IF NOT EXISTS tiktok_connections (
  id UUID DEFAULT gen_random_uuid() PRIMARY KEY,
  user_id UUID REFERENCES users(id) ON DELETE CASCADE,
  open_id TEXT UNIQUE NOT NULL,
  tiktok_username TEXT,
  connected_at TIMESTAMPTZ DEFAULT NOW()
);

ALTER TABLE tiktok_connections ENABLE ROW LEVEL SECURITY;
CREATE POLICY "Service role full access on tiktok_connections" ON tiktok_connections
  FOR ALL USING (true) WITH CHECK (true);

-- Index for user lookups
CREATE INDEX IF NOT EXISTS idx_tiktok_connections_user ON tiktok_connections(user_id);
