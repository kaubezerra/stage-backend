const path = require('path');
require('dotenv').config();
const express = require('express');
const cors = require('cors');
const axios = require('axios');
const QRCode = require('qrcode');
const { createClient } = require('@supabase/supabase-js');

const app = express();
const PORT = process.env.PORT || 3000;

// ── Config ──────────────────────────────────────────────
const CLIENT_KEY = process.env.TIKTOK_CLIENT_KEY;
const CLIENT_SECRET = process.env.TIKTOK_CLIENT_SECRET;
const TIKTOK_API = 'https://open.tiktokapis.com';

// ── Supabase ────────────────────────────────────────────
const supabase = createClient(
  process.env.SUPABASE_URL,
  process.env.SUPABASE_SERVICE_KEY
);

// ── CORS ────────────────────────────────────────────────
const allowedOrigins = [
  process.env.FRONTEND_URL || 'http://localhost:5500',
  'https://claude.ai',
  'https://stage-backend-kappa.vercel.app'
].filter(Boolean);

app.use(cors({
  origin: (origin, cb) => {
    if (!origin || allowedOrigins.some(o => origin.startsWith(o))) return cb(null, true);
    cb(null, false);
  },
  credentials: true
}));
app.use(express.json());
app.use(express.static(path.join(__dirname, 'public')));

// ── Token helpers ───────────────────────────────────────
async function saveToken(openId, tokenData) {
  const row = {
    open_id: openId,
    access_token: tokenData.access_token,
    refresh_token: tokenData.refresh_token,
    expires_at: Date.now() + (tokenData.expires_in * 1000),
    refresh_expires_at: Date.now() + (tokenData.refresh_expires_in * 1000),
    scope: tokenData.scope,
    connected_at: new Date().toISOString()
  };
  const { error } = await supabase.from('tokens').upsert(row, { onConflict: 'open_id' });
  if (error) console.error('[Supabase] Save error:', error);
  return row;
}

async function getToken(openId) {
  const { data, error } = await supabase.from('tokens').select('*').eq('open_id', openId).single();
  if (error || !data) return null;
  return data;
}

async function refreshAccessToken(openId) {
  const stored = await getToken(openId);
  if (!stored || !stored.refresh_token) return null;

  const response = await axios.post(
    `${TIKTOK_API}/v2/oauth/token/`,
    new URLSearchParams({
      client_key: CLIENT_KEY,
      client_secret: CLIENT_SECRET,
      grant_type: 'refresh_token',
      refresh_token: stored.refresh_token
    }).toString(),
    { headers: { 'Content-Type': 'application/x-www-form-urlencoded' } }
  );

  const tokenData = response.data.data || response.data;
  if (!tokenData.access_token) return null;

  await saveToken(openId, tokenData);
  return tokenData;
}

async function getValidToken(openId) {
  const stored = await getToken(openId);
  if (!stored) return null;

  if (Date.now() >= stored.expires_at) {
    console.log('[Auth] Token expired, refreshing...');
    const refreshed = await refreshAccessToken(openId);
    if (!refreshed) return null;
    return await getToken(openId);
  }

  return stored;
}

// ── QR code generation logic ────────────────────────────
async function generateQrCode() {
  const response = await axios.post(
    `${TIKTOK_API}/v2/oauth/get_qrcode/`,
    new URLSearchParams({
      client_key: CLIENT_KEY,
      client_secret: CLIENT_SECRET,
      scope: 'user.info.profile,user.info.stats,video.list,video.manage',
      state: `stage_${Date.now()}`
    }).toString(),
    { headers: { 'Content-Type': 'application/x-www-form-urlencoded' } }
  );

  const raw = response.data;
  const d = raw.data || raw;
  const scanUrl = d.scan_qrcode_url;
  const qrToken = d.token;

  if (!scanUrl) throw new Error('TikTok API did not return scan URL');

  const qrDataUrl = await QRCode.toDataURL(scanUrl, { width: 300, margin: 2 });

  return { qr_url: scanUrl, qr_image: qrDataUrl, token: qrToken, expires_in: d.expires_in || 300 };
}

// ── Health check ────────────────────────────────────────
app.get('/api/health', (req, res) => {
  res.json({
    status: 'ok',
    configured: !!(CLIENT_KEY && CLIENT_SECRET),
    supabase: !!process.env.SUPABASE_URL,
    timestamp: new Date().toISOString()
  });
});

// ════════════════════════════════════════════════════════
//  1. GENERATE QR CODE
// ════════════════════════════════════════════════════════
app.post('/api/qrcode/generate', async (req, res) => {
  try {
    if (!CLIENT_KEY || !CLIENT_SECRET) {
      return res.status(500).json({ error: 'Server not configured' });
    }

    const qrData = await generateQrCode();
    res.json({ success: true, ...qrData });

  } catch (err) {
    console.error('[QR Generate Error]', err.response?.data || err.message);
    res.status(500).json({ error: 'Failed to generate QR code', message: err.message });
  }
});

// ════════════════════════════════════════════════════════
//  1b. QR CODE PAGE (visual)
// ════════════════════════════════════════════════════════
app.get('/qrcode', async (req, res) => {
  try {
    const { qr_image, token } = await generateQrCode();

    res.send(`<!DOCTYPE html>
<html><head><meta charset="utf-8"><title>Stage App - Login TikTok</title>
<style>
  body { font-family: system-ui; background: #0a0a0a; color: #fff; display: flex;
         justify-content: center; align-items: center; min-height: 100vh; margin: 0; }
  .card { text-align: center; background: #1a1a1a; padding: 40px; border-radius: 16px; }
  .card h1 { font-size: 24px; margin-bottom: 8px; }
  .card p { color: #888; margin-bottom: 24px; }
  .card img { border-radius: 12px; }
  #status { margin-top: 16px; font-size: 14px; color: #69C9D0; }
</style></head>
<body>
<div class="card">
  <h1>Stage App</h1>
  <p>Escaneie com o TikTok para conectar sua conta</p>
  <img src="${qr_image}" width="300" height="300" />
  <div id="status">Aguardando scan...</div>
</div>
<script>
  const token = "${token}";
  async function poll() {
    try {
      const r = await fetch("/api/qrcode/poll?token=" + token);
      const d = await r.json();
      const el = document.getElementById("status");
      if (d.status === "confirmed") {
        if (d.connected) {
          el.textContent = "Conta conectada com sucesso! open_id: " + d.open_id;
          el.style.color = "#25F4EE";
        } else {
          el.textContent = "Confirmado, mas token exchange falhou.";
          el.style.color = "#ff4444";
        }
        return;
      }
      if (d.status === "scanned") { el.textContent = "QR escaneado! Confirme no app..."; }
      if (d.status === "expired") { el.textContent = "QR expirou. Recarregue a pagina."; el.style.color="#ff4444"; return; }
      setTimeout(poll, 2000);
    } catch(e) { setTimeout(poll, 3000); }
  }
  poll();
</script>
</body></html>`);
  } catch (err) {
    res.status(500).send('Erro ao gerar QR code: ' + err.message);
  }
});

// ════════════════════════════════════════════════════════
//  2. POLL QR CODE STATUS
// ════════════════════════════════════════════════════════
app.get('/api/qrcode/poll', async (req, res) => {
  try {
    const { token } = req.query;
    if (!token) return res.status(400).json({ error: 'Token is required' });

    const response = await axios.post(
      `${TIKTOK_API}/v2/oauth/check_qrcode/`,
      new URLSearchParams({
        client_key: CLIENT_KEY,
        client_secret: CLIENT_SECRET,
        token: token
      }).toString(),
      { headers: { 'Content-Type': 'application/x-www-form-urlencoded' } }
    );

    const raw = response.data;
    const data = raw.data || raw;

    const result = {
      status: data.status || 'pending',
      client_ticket: data.client_ticket || null
    };

    // If confirmed, exchange code for tokens
    if (result.status === 'confirmed' && data.code) {
      console.log('[QR Poll] Code received, exchanging for tokens...');

      try {
        const tokenRes = await axios.post(
          `${TIKTOK_API}/v2/oauth/token/`,
          new URLSearchParams({
            client_key: CLIENT_KEY,
            client_secret: CLIENT_SECRET,
            code: data.code,
            grant_type: 'authorization_code'
          }).toString(),
          { headers: { 'Content-Type': 'application/x-www-form-urlencoded' } }
        );

        const tokenData = (tokenRes.data.data || tokenRes.data);

        if (tokenData.access_token) {
          const openId = tokenData.open_id;
          await saveToken(openId, tokenData);
          console.log(`[Auth] Account connected: ${openId}`);
          result.connected = true;
          result.open_id = openId;
        }
      } catch (tokenErr) {
        console.error('[QR Poll] Token exchange error:', tokenErr.response?.data || tokenErr.message);
        result.token_error = tokenErr.response?.data?.message || tokenErr.message;
      }
    }

    res.json(result);

  } catch (err) {
    console.error('[QR Poll Error]', err.response?.data || err.message);
    res.status(500).json({ error: 'Failed to check QR status', message: err.message });
  }
});

// ════════════════════════════════════════════════════════
//  2b. OAUTH CALLBACK
// ════════════════════════════════════════════════════════
app.get('/api/oauth/callback', async (req, res) => {
  const { code, error, error_description } = req.query;

  if (error) {
    return res.send(`<h1>Erro</h1><p>${error}: ${error_description}</p>`);
  }
  if (!code) {
    return res.send('<h1>Erro</h1><p>Nenhum code recebido</p>');
  }

  try {
    const tokenRes = await axios.post(
      `${TIKTOK_API}/v2/oauth/token/`,
      new URLSearchParams({
        client_key: CLIENT_KEY,
        client_secret: CLIENT_SECRET,
        code: code,
        grant_type: 'authorization_code'
      }).toString(),
      { headers: { 'Content-Type': 'application/x-www-form-urlencoded' } }
    );

    const tokenData = (tokenRes.data.data || tokenRes.data);
    if (!tokenData.access_token) {
      return res.send(`<h1>Erro no token</h1><pre>${JSON.stringify(tokenRes.data, null, 2)}</pre>`);
    }

    const openId = tokenData.open_id;
    await saveToken(openId, tokenData);

    res.send(`<!DOCTYPE html><html><head><meta charset="utf-8">
<style>body{font-family:system-ui;background:#0a0a0a;color:#fff;display:flex;justify-content:center;align-items:center;min-height:100vh;margin:0}
.card{text-align:center;background:#1a1a1a;padding:40px;border-radius:16px}
h1{color:#25F4EE}p{color:#888}</style></head>
<body><div class="card">
<h1>Conta Conectada!</h1>
<p>open_id: ${openId}</p>
<p>scopes: ${tokenData.scope}</p>
</div></body></html>`);

  } catch (err) {
    res.send(`<h1>Erro</h1><pre>${err.response?.data ? JSON.stringify(err.response.data, null, 2) : err.message}</pre>`);
  }
});

// ════════════════════════════════════════════════════════
//  3. EXCHANGE AUTH CODE
// ════════════════════════════════════════════════════════
app.post('/api/oauth/token', async (req, res) => {
  try {
    const { code } = req.body;
    if (!code) return res.status(400).json({ error: 'Authorization code is required' });

    const response = await axios.post(
      `${TIKTOK_API}/v2/oauth/token/`,
      new URLSearchParams({
        client_key: CLIENT_KEY,
        client_secret: CLIENT_SECRET,
        code: code,
        grant_type: 'authorization_code'
      }).toString(),
      { headers: { 'Content-Type': 'application/x-www-form-urlencoded' } }
    );

    const tokenData = (response.data.data || response.data);
    if (!tokenData.access_token) {
      return res.status(400).json({ error: 'Token exchange failed', details: response.data });
    }

    const openId = tokenData.open_id;
    await saveToken(openId, tokenData);

    res.json({ success: true, open_id: openId, scope: tokenData.scope, expires_in: tokenData.expires_in });

  } catch (err) {
    res.status(500).json({ error: 'Token exchange failed', message: err.message });
  }
});

// ════════════════════════════════════════════════════════
//  4. REFRESH TOKEN
// ════════════════════════════════════════════════════════
app.post('/api/oauth/refresh', async (req, res) => {
  try {
    const { open_id } = req.body;
    const refreshed = await refreshAccessToken(open_id);
    if (!refreshed) return res.status(401).json({ error: 'Refresh failed' });
    res.json({ success: true });
  } catch (err) {
    res.status(500).json({ error: 'Token refresh failed', message: err.message });
  }
});

// ════════════════════════════════════════════════════════
//  5. GET CONNECTED ACCOUNTS
// ════════════════════════════════════════════════════════
app.get('/api/accounts', async (req, res) => {
  const { data, error } = await supabase.from('tokens').select('open_id, connected_at, scope, expires_at, refresh_expires_at');

  if (error) return res.status(500).json({ error: 'DB error' });

  const accounts = (data || []).map(row => ({
    open_id: row.open_id,
    connected_at: row.connected_at,
    scope: row.scope,
    token_valid: Date.now() < row.expires_at,
    refresh_valid: Date.now() < row.refresh_expires_at
  }));

  res.json({ accounts });
});

// ════════════════════════════════════════════════════════
//  6. GET USER INFO
// ════════════════════════════════════════════════════════
app.get('/api/user/:openId', async (req, res) => {
  try {
    const stored = await getValidToken(req.params.openId);
    if (!stored) return res.status(401).json({ error: 'Account not connected or token expired' });

    const response = await axios.get(
      `${TIKTOK_API}/v2/user/info/`,
      {
        params: { fields: 'open_id,union_id,avatar_url,display_name,username,follower_count,following_count,likes_count,video_count,bio_description,profile_deep_link,is_verified' },
        headers: { 'Authorization': `Bearer ${stored.access_token}` }
      }
    );

    res.json(response.data);

  } catch (err) {
    res.status(500).json({ error: 'Failed to fetch user info', message: err.message });
  }
});

// ════════════════════════════════════════════════════════
//  6b. VIDEOS - List user's TikTok videos
// ════════════════════════════════════════════════════════
app.get('/api/videos/:openId', async (req, res) => {
  try {
    const stored = await getValidToken(req.params.openId);
    if (!stored) return res.status(401).json({ error: 'Account not connected or token expired' });

    const cursor = req.query.cursor || 0;
    const max_count = req.query.max_count || 20;

    const response = await axios.post(
      `${TIKTOK_API}/v2/video/list/`,
      { max_count: parseInt(max_count), cursor: parseInt(cursor) },
      {
        headers: {
          'Authorization': `Bearer ${stored.access_token}`,
          'Content-Type': 'application/json'
        },
        params: { fields: 'id,title,video_description,duration,cover_image_url,share_url,view_count,like_count,comment_count,share_count,create_time' }
      }
    );

    res.json(response.data);

  } catch (err) {
    res.status(500).json({ error: 'Failed to fetch videos', message: err.message, details: err.response?.data });
  }
});

// ════════════════════════════════════════════════════════
//  7. PROXY - Generic TikTok API proxy
// ════════════════════════════════════════════════════════
app.post('/api/proxy', async (req, res) => {
  try {
    const { open_id, method = 'GET', path, params, data } = req.body;
    if (!open_id || !path) return res.status(400).json({ error: 'open_id and path are required' });

    const stored = await getValidToken(open_id);
    if (!stored) return res.status(401).json({ error: 'Account not connected or token expired' });

    const response = await axios({
      method: method.toLowerCase(),
      url: `${TIKTOK_API}${path}`,
      params, data,
      headers: {
        'Authorization': `Bearer ${stored.access_token}`,
        'Content-Type': 'application/json'
      }
    });

    res.json(response.data);

  } catch (err) {
    res.status(err.response?.status || 500).json({
      error: 'API proxy error',
      details: err.response?.data || err.message
    });
  }
});

// ── Start (only when running directly, not on Vercel) ──
if (process.env.VERCEL !== '1') {
  app.listen(PORT, () => {
    console.log(`\n  Stage App Backend v2.0.0`);
    console.log(`  Server:  http://localhost:${PORT}`);
    console.log(`  Config:  ${CLIENT_KEY ? 'Keys loaded' : 'Missing .env'}`);
    console.log(`  Supabase: ${process.env.SUPABASE_URL ? 'Connected' : 'Missing'}\n`);
  });
}

module.exports = app;
