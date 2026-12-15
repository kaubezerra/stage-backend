-- Run this in Supabase SQL Editor (supabase.com > your project > SQL Editor)
CREATE TABLE tokens (
  open_id TEXT PRIMARY KEY,
  access_token TEXT NOT NULL,
  refresh_token TEXT NOT NULL,
  expires_at BIGINT NOT NULL,
  refresh_expires_at BIGINT NOT NULL,
  scope TEXT,
  connected_at TIMESTAMPTZ DEFAULT NOW()
);

-- Enable Row Level Security (required by Supabase)
ALTER TABLE tokens ENABLE ROW LEVEL SECURITY;

-- Allow service role full access (backend uses service key)
CREATE POLICY "Service role full access" ON tokens
  FOR ALL USING (true) WITH CHECK (true);
