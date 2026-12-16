require('dotenv').config();
const express = require('express');
const cors = require('cors');
const axios = require('axios');
const crypto = require('crypto');
const path = require('path');
const QRCode = require('qrcode');
const { createClient } = require('@supabase/supabase-js');

const app = express();
const PORT = process.env.PORT || 3000;

// ── Config ──────────────────────────────────────────────
const CLIENT_KEY = process.env.TIKTOK_CLIENT_KEY;
const CLIENT_SECRET = process.env.TIKTOK_CLIENT_SECRET;
const TIKTOK_API = 'https://open.tiktokapis.com';
const JWT_SECRET = process.env.JWT_SECRET || 'stage-mvp-secret-change-me';
const CAKTO_WEBHOOK_SECRET = process.env.CAKTO_WEBHOOK_SECRET || '';
const FASTMOSS_CLIENT_ID = process.env.FASTMOSS_CLIENT_ID || '';
const FASTMOSS_CLIENT_SECRET = process.env.FASTMOSS_CLIENT_SECRET || '';
const FASTMOSS_BASE_URL = 'https://openapi.fastmoss.com';
const ANTHROPIC_API_KEY = process.env.ANTHROPIC_API_KEY || '';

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

// Raw body for webhook signature verification
app.use('/api/webhook/cakto', express.raw({ type: 'application/json' }));
app.use(express.json());

// ── Serve frontend ─────────────────────────────────────
app.use(express.static(path.join(__dirname, 'public')));

// ════════════════════════════════════════════════════════
//  JWT AUTH HELPERS
// ════════════════════════════════════════════════════════
function signJwt(payload) {
  const header = Buffer.from(JSON.stringify({ alg: 'HS256', typ: 'JWT' })).toString('base64url');
  const body = Buffer.from(JSON.stringify({ ...payload, iat: Math.floor(Date.now() / 1000), exp: Math.floor(Date.now() / 1000) + 86400 * 7 })).toString('base64url');
  const sig = crypto.createHmac('sha256', JWT_SECRET).update(`${header}.${body}`).digest('base64url');
  return `${header}.${body}.${sig}`;
}

function verifyJwt(token) {
  try {
    const [header, body, sig] = token.split('.');
    const expected = crypto.createHmac('sha256', JWT_SECRET).update(`${header}.${body}`).digest('base64url');
    if (sig !== expected) return null;
    const payload = JSON.parse(Buffer.from(body, 'base64url').toString());
    if (payload.exp && payload.exp < Math.floor(Date.now() / 1000)) return null;
    return payload;
  } catch { return null; }
}

function hashPassword(password) {
  return crypto.createHash('sha256').update(password + JWT_SECRET).digest('hex');
}

// ── Auth middleware ─────────────────────────────────────
function authMiddleware(req, res, next) {
  const authHeader = req.headers.authorization;
  if (!authHeader || !authHeader.startsWith('Bearer ')) {
    return res.status(401).json({ error: 'Token não fornecido' });
  }
  const payload = verifyJwt(authHeader.slice(7));
  if (!payload) return res.status(401).json({ error: 'Token inválido ou expirado' });
  req.user = payload;
  next();
}

// ── TikTok Token helpers ───────────────────────────────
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

// ════════════════════════════════════════════════════════
//  HEALTH CHECK
// ════════════════════════════════════════════════════════
app.get('/api/health', (req, res) => {
  res.json({
    status: 'ok',
    configured: !!(CLIENT_KEY && CLIENT_SECRET),
    supabase: !!process.env.SUPABASE_URL,
    fastmoss: {
      client_id: FASTMOSS_CLIENT_ID || '(empty)',
      secret_set: !!FASTMOSS_CLIENT_SECRET,
      secret_len: FASTMOSS_CLIENT_SECRET ? FASTMOSS_CLIENT_SECRET.length : 0
    },
    anthropic: !!ANTHROPIC_API_KEY,
    timestamp: new Date().toISOString()
  });
});

// Temporary debug: test FastMoss API call
app.get('/api/debug/fastmoss-test', async (req, res) => {
  try {
    // Step 1: test token exchange
    const tokenRes = await axios.post(`${FASTMOSS_BASE_URL}/v1/token`, {
      client_id: FASTMOSS_CLIENT_ID,
      client_secret: FASTMOSS_CLIENT_SECRET
    });
    const tokenRaw = JSON.stringify(tokenRes.data).substring(0, 500);

    // Step 2: extract token
    const d = tokenRes.data?.data || tokenRes.data;
    const token = d.access_token || d.token || d.accessToken;

    if (!token) {
      return res.json({ success: false, step: 'token', tokenRaw, msg: 'No token found in response' });
    }

    // Step 3: test API call with token
    const testBody = { page: 1, pagesize: 1, country: 'BR' };
    const uri = '/product/v1/rankTopSelling';
    const timestamp = Math.floor(Date.now() / 1000);
    const sign = fastmossSign(uri, testBody);
    const r = await axios.post(`${FASTMOSS_BASE_URL}${uri}`, testBody, {
      params: { client_id: FASTMOSS_CLIENT_ID, access_token: token, timestamp, sign, signature_version: 2 },
      headers: { 'Content-Type': 'application/json' }
    });
    res.json({ success: true, step: 'api_call', tokenRaw, code: r.data?.code, sample: JSON.stringify(r.data).substring(0, 300) });
  } catch (err) {
    res.status(500).json({ success: false, error: err.message, response_data: err.response?.data ? JSON.stringify(err.response.data).substring(0, 500) : null });
  }
});

// ════════════════════════════════════════════════════════
//  AUTH: REGISTER
// ════════════════════════════════════════════════════════
app.post('/api/auth/register', async (req, res) => {
  try {
    const { name, email, password } = req.body;
    if (!name || !email || !password) {
      return res.status(400).json({ error: 'Nome, email e senha são obrigatórios' });
    }
    if (password.length < 6) {
      return res.status(400).json({ error: 'Senha deve ter no mínimo 6 caracteres' });
    }

    // Check if email exists
    const { data: existing } = await supabase.from('users').select('id').eq('email', email.toLowerCase()).single();
    if (existing) {
      return res.status(409).json({ error: 'Email já cadastrado' });
    }

    const passwordHash = hashPassword(password);
    const { data: user, error } = await supabase.from('users').insert({
      name,
      email: email.toLowerCase(),
      password_hash: passwordHash,
      plan: 'free',
      active: true
    }).select('id, name, email, plan, active, created_at').single();

    if (error) {
      console.error('[Register] DB error:', error);
      return res.status(500).json({ error: 'Erro ao criar conta' });
    }

    const token = signJwt({ id: user.id, email: user.email, plan: user.plan });
    res.json({ success: true, user, token });

  } catch (err) {
    console.error('[Register] Error:', err.message);
    res.status(500).json({ error: 'Erro interno' });
  }
});

// ════════════════════════════════════════════════════════
//  AUTH: LOGIN
// ════════════════════════════════════════════════════════
app.post('/api/auth/login', async (req, res) => {
  try {
    const { email, password } = req.body;
    if (!email || !password) {
      return res.status(400).json({ error: 'Email e senha são obrigatórios' });
    }

    const { data: user, error } = await supabase.from('users')
      .select('id, name, email, plan, active, password_hash, created_at')
      .eq('email', email.toLowerCase()).single();

    if (error || !user) {
      return res.status(401).json({ error: 'Email ou senha incorretos' });
    }

    if (hashPassword(password) !== user.password_hash) {
      return res.status(401).json({ error: 'Email ou senha incorretos' });
    }

    if (!user.active) {
      return res.status(403).json({ error: 'Conta desativada' });
    }

    const token = signJwt({ id: user.id, email: user.email, plan: user.plan });
    const { password_hash, ...safeUser } = user;
    res.json({ success: true, user: safeUser, token });

  } catch (err) {
    console.error('[Login] Error:', err.message);
    res.status(500).json({ error: 'Erro interno' });
  }
});

// ════════════════════════════════════════════════════════
//  AUTH: ME (get current user)
// ════════════════════════════════════════════════════════
app.get('/api/auth/me', authMiddleware, async (req, res) => {
  try {
    const { data: user, error } = await supabase.from('users')
      .select('id, name, email, plan, active, created_at')
      .eq('id', req.user.id).single();

    if (error || !user) return res.status(404).json({ error: 'Usuário não encontrado' });

    // Get linked TikTok accounts
    const { data: connections } = await supabase.from('tiktok_connections')
      .select('open_id, tiktok_username, connected_at')
      .eq('user_id', user.id);

    res.json({ user, tiktok_accounts: connections || [] });

  } catch (err) {
    res.status(500).json({ error: 'Erro interno' });
  }
});

// ════════════════════════════════════════════════════════
//  CAKTO WEBHOOK - Auto-activate after payment
// ════════════════════════════════════════════════════════
app.post('/api/webhook/cakto', async (req, res) => {
  try {
    const rawBody = req.body;
    let payload;

    if (Buffer.isBuffer(rawBody)) {
      payload = JSON.parse(rawBody.toString());
    } else {
      payload = rawBody;
    }

    console.log('[Cakto Webhook] Event:', payload.event);

    // Validate secret if configured
    if (CAKTO_WEBHOOK_SECRET && payload.secret !== CAKTO_WEBHOOK_SECRET) {
      console.warn('[Cakto Webhook] Invalid secret');
      return res.status(401).json({ error: 'Invalid secret' });
    }

    // Handle signature validation (recommended method)
    if (CAKTO_WEBHOOK_SECRET && req.headers['x-cakto-signature']) {
      const timestamp = req.headers['x-cakto-timestamp'];
      const signature = req.headers['x-cakto-signature'];
      const bodyStr = Buffer.isBuffer(rawBody) ? rawBody.toString() : JSON.stringify(rawBody);
      const expected = 'v1=' + crypto.createHmac('sha256', CAKTO_WEBHOOK_SECRET)
        .update(`${timestamp}.${bodyStr}`).digest('hex');
      if (signature !== expected) {
        console.warn('[Cakto Webhook] Invalid HMAC signature');
        return res.status(401).json({ error: 'Invalid signature' });
      }
    }

    // Handle array (webhook V2) or single order
    const orders = Array.isArray(payload.data) ? payload.data : [payload.data];

    for (const order of orders) {
      if (!order) continue;

      const customerEmail = order.customer?.email?.toLowerCase();
      if (!customerEmail) {
        console.warn('[Cakto Webhook] No customer email in order');
        continue;
      }

      // Log payment
      await supabase.from('payments').upsert({
        cakto_order_id: order.id || order.refId,
        email: customerEmail,
        customer_name: order.customer?.name,
        event: payload.event,
        status: order.status,
        amount: order.amount,
        product_name: order.product?.name,
        raw_payload: payload,
        created_at: new Date().toISOString()
      }, { onConflict: 'cakto_order_id' });

      // On purchase_approved, activate user
      if (payload.event === 'purchase_approved' && order.status === 'paid') {
        const { data: user } = await supabase.from('users')
          .select('id').eq('email', customerEmail).single();

        if (user) {
          await supabase.from('users')
            .update({ plan: 'pro', active: true })
            .eq('id', user.id);
          console.log(`[Cakto] Activated PRO for user ${customerEmail}`);
        } else {
          // Auto-create account with temporary password
          const tempPassword = crypto.randomBytes(8).toString('hex');
          const { data: newUser } = await supabase.from('users').insert({
            name: order.customer?.name || 'Creator',
            email: customerEmail,
            password_hash: hashPassword(tempPassword),
            plan: 'pro',
            active: true
          }).select('id').single();
          console.log(`[Cakto] Auto-created PRO account for ${customerEmail}`);
          // TODO: Send welcome email with temp password
        }
      }

      // Handle refund/chargeback - downgrade
      if (['refund', 'chargeback'].includes(payload.event)) {
        await supabase.from('users')
          .update({ plan: 'free' })
          .eq('email', customerEmail);
        console.log(`[Cakto] Downgraded ${customerEmail} to free`);
      }
    }

    res.status(200).json({ received: true });

  } catch (err) {
    console.error('[Cakto Webhook] Error:', err.message);
    res.status(200).json({ received: true, error: err.message });
  }
});

// ════════════════════════════════════════════════════════
//  QR CODE GENERATION
// ════════════════════════════════════════════════════════
async function generateQrCode() {
  const response = await axios.post(
    `${TIKTOK_API}/v2/oauth/get_qrcode/`,
    new URLSearchParams({
      client_key: CLIENT_KEY,
      client_secret: CLIENT_SECRET,
      scope: 'user.info.profile,user.info.stats,video.list',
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

app.post('/api/qrcode/generate', authMiddleware, async (req, res) => {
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
//  POLL QR CODE STATUS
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
    const result = { status: data.status || 'pending', client_ticket: data.client_ticket || null };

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

          // If user is authenticated, link TikTok to their account
          const authHeader = req.headers.authorization;
          if (authHeader && authHeader.startsWith('Bearer ')) {
            const jwtPayload = verifyJwt(authHeader.slice(7));
            if (jwtPayload) {
              // Fetch TikTok username
              let tiktokUsername = '';
              try {
                const userRes = await axios.get(`${TIKTOK_API}/v2/user/info/`, {
                  params: { fields: 'display_name,username,avatar_url' },
                  headers: { 'Authorization': `Bearer ${tokenData.access_token}` }
                });
                const userData = userRes.data.data?.user || {};
                tiktokUsername = userData.username || userData.display_name || '';
              } catch (e) { /* silent */ }

              await supabase.from('tiktok_connections').upsert({
                user_id: jwtPayload.id,
                open_id: openId,
                tiktok_username: tiktokUsername,
                connected_at: new Date().toISOString()
              }, { onConflict: 'open_id' });
            }
          }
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
//  OAUTH CALLBACK
// ════════════════════════════════════════════════════════
app.get('/api/oauth/callback', async (req, res) => {
  const { code, error, error_description } = req.query;
  if (error) return res.send(`<h1>Erro</h1><p>${error}: ${error_description}</p>`);
  if (!code) return res.send('<h1>Erro</h1><p>Nenhum code recebido</p>');

  try {
    const tokenRes = await axios.post(
      `${TIKTOK_API}/v2/oauth/token/`,
      new URLSearchParams({
        client_key: CLIENT_KEY, client_secret: CLIENT_SECRET,
        code, grant_type: 'authorization_code'
      }).toString(),
      { headers: { 'Content-Type': 'application/x-www-form-urlencoded' } }
    );
    const tokenData = (tokenRes.data.data || tokenRes.data);
    if (!tokenData.access_token) {
      return res.send(`<h1>Erro no token</h1><pre>${JSON.stringify(tokenRes.data, null, 2)}</pre>`);
    }
    const openId = tokenData.open_id;
    await saveToken(openId, tokenData);
    res.redirect(`/?connected=${openId}`);
  } catch (err) {
    res.send(`<h1>Erro</h1><pre>${err.response?.data ? JSON.stringify(err.response.data, null, 2) : err.message}</pre>`);
  }
});

// ════════════════════════════════════════════════════════
//  GET USER INFO (TikTok profile)
// ════════════════════════════════════════════════════════
app.get('/api/user/:openId', authMiddleware, async (req, res) => {
  try {
    const stored = await getValidToken(req.params.openId);
    if (!stored) return res.status(401).json({ error: 'Conta TikTok não conectada ou token expirado' });

    const [profileRes, statsRes] = await Promise.all([
      axios.get(`${TIKTOK_API}/v2/user/info/`, {
        params: { fields: 'open_id,union_id,avatar_url,display_name,username,bio_description' },
        headers: { 'Authorization': `Bearer ${stored.access_token}` }
      }),
      axios.get(`${TIKTOK_API}/v2/user/info/`, {
        params: { fields: 'follower_count,following_count,likes_count,video_count' },
        headers: { 'Authorization': `Bearer ${stored.access_token}` }
      })
    ]);

    const profile = profileRes.data.data?.user || {};
    const stats = statsRes.data.data?.user || {};

    res.json({ data: { user: { ...profile, ...stats } } });

  } catch (err) {
    res.status(500).json({ error: 'Failed to fetch user info', message: err.message });
  }
});

// ════════════════════════════════════════════════════════
//  GET VIDEOS LIST
// ════════════════════════════════════════════════════════
app.get('/api/videos/:openId', authMiddleware, async (req, res) => {
  try {
    const stored = await getValidToken(req.params.openId);
    if (!stored) return res.status(401).json({ error: 'Token expirado' });

    const allVideos = [];
    let cursor = null;
    let hasMore = true;
    let page = 0;
    const maxPages = 5;

    while (hasMore && page < maxPages) {
      const body = { max_count: 20 };
      if (cursor) body.cursor = cursor;

      const response = await axios.post(
        `${TIKTOK_API}/v2/video/list/`,
        body,
        {
          params: { fields: 'id,title,video_description,create_time,cover_image_url,share_url,view_count,like_count,comment_count,share_count,duration' },
          headers: {
            'Authorization': `Bearer ${stored.access_token}`,
            'Content-Type': 'application/json'
          }
        }
      );

      const data = response.data.data || {};
      const videos = data.videos || [];
      allVideos.push(...videos);
      cursor = data.cursor;
      hasMore = data.has_more && videos.length > 0;
      page++;
    }

    res.json({ data: { videos: allVideos, total: allVideos.length } });

  } catch (err) {
    res.status(500).json({ error: 'Failed to fetch videos', message: err.message });
  }
});

// ════════════════════════════════════════════════════════
//  PROFILE ANALYSIS
// ════════════════════════════════════════════════════════
app.get('/api/analysis/:openId', authMiddleware, async (req, res) => {
  try {
    // Check if user has PRO plan
    if (req.user.plan !== 'pro') {
      return res.status(403).json({ error: 'Recurso exclusivo do plano PRO', upgrade: true });
    }

    const stored = await getValidToken(req.params.openId);
    if (!stored) return res.status(401).json({ error: 'Conta TikTok não conectada' });

    // Fetch profile
    const profileRes = await axios.get(`${TIKTOK_API}/v2/user/info/`, {
      params: { fields: 'open_id,avatar_url,display_name,username,bio_description,follower_count,following_count,likes_count,video_count' },
      headers: { 'Authorization': `Bearer ${stored.access_token}` }
    });
    const profile = profileRes.data.data?.user || {};

    // Fetch videos for analysis
    const allVideos = [];
    let cursor = null;
    let hasMore = true;
    let page = 0;
    while (hasMore && page < 5) {
      const body = { max_count: 20 };
      if (cursor) body.cursor = cursor;
      const vRes = await axios.post(`${TIKTOK_API}/v2/video/list/`, body, {
        params: { fields: 'id,title,create_time,view_count,like_count,comment_count,share_count,duration' },
        headers: { 'Authorization': `Bearer ${stored.access_token}`, 'Content-Type': 'application/json' }
      });
      const vData = vRes.data.data || {};
      allVideos.push(...(vData.videos || []));
      cursor = vData.cursor;
      hasMore = vData.has_more && (vData.videos || []).length > 0;
      page++;
    }

    // Calculate metrics
    const totalViews = allVideos.reduce((s, v) => s + (v.view_count || 0), 0);
    const totalLikes = allVideos.reduce((s, v) => s + (v.like_count || 0), 0);
    const totalComments = allVideos.reduce((s, v) => s + (v.comment_count || 0), 0);
    const totalShares = allVideos.reduce((s, v) => s + (v.share_count || 0), 0);
    const totalEngagement = totalLikes + totalComments + totalShares;

    const avgViews = allVideos.length ? Math.round(totalViews / allVideos.length) : 0;
    const avgLikes = allVideos.length ? Math.round(totalLikes / allVideos.length) : 0;
    const avgComments = allVideos.length ? Math.round(totalComments / allVideos.length) : 0;
    const avgShares = allVideos.length ? Math.round(totalShares / allVideos.length) : 0;

    const engagementRate = totalViews > 0 ? ((totalEngagement / totalViews) * 100).toFixed(2) : 0;
    const likeToViewRatio = totalViews > 0 ? ((totalLikes / totalViews) * 100).toFixed(2) : 0;
    const commentToViewRatio = totalViews > 0 ? ((totalComments / totalViews) * 100).toFixed(4) : 0;

    // Posting frequency
    let postingFrequency = 'Sem dados';
    if (allVideos.length >= 2) {
      const timestamps = allVideos.map(v => v.create_time).filter(Boolean).sort();
      if (timestamps.length >= 2) {
        const first = timestamps[0];
        const last = timestamps[timestamps.length - 1];
        const daySpan = (last - first) / 86400;
        if (daySpan > 0) {
          const postsPerDay = timestamps.length / daySpan;
          if (postsPerDay >= 1) postingFrequency = `${postsPerDay.toFixed(1)} videos/dia`;
          else if (postsPerDay >= 1/7) postingFrequency = `${(postsPerDay * 7).toFixed(1)} videos/semana`;
          else postingFrequency = `${(postsPerDay * 30).toFixed(1)} videos/mês`;
        }
      }
    }

    // Top performing videos
    const topVideos = [...allVideos]
      .sort((a, b) => (b.view_count || 0) - (a.view_count || 0))
      .slice(0, 5)
      .map(v => ({
        id: v.id,
        title: v.title || v.video_description || 'Sem titulo',
        cover: v.cover_image_url || '',
        link: v.share_url || ('https://www.tiktok.com/@/video/' + v.id),
        views: v.view_count,
        likes: v.like_count,
        comments: v.comment_count,
        shares: v.share_count,
        duration: v.duration,
        engagement: v.view_count > 0
          ? (((v.like_count + v.comment_count + v.share_count) / v.view_count) * 100).toFixed(2)
          : 0
      }));

    // Worst performing videos
    const worstVideos = [...allVideos]
      .sort((a, b) => (a.view_count || 0) - (b.view_count || 0))
      .slice(0, 5)
      .map(v => ({
        id: v.id,
        title: v.title || v.video_description || 'Sem titulo',
        cover: v.cover_image_url || '',
        link: v.share_url || ('https://www.tiktok.com/@/video/' + v.id),
        views: v.view_count,
        likes: v.like_count,
        engagement: v.view_count > 0
          ? (((v.like_count + v.comment_count + v.share_count) / v.view_count) * 100).toFixed(2)
          : 0
      }));

    // Duration analysis
    const durations = allVideos.map(v => v.duration).filter(Boolean);
    const avgDuration = durations.length ? Math.round(durations.reduce((s, d) => s + d, 0) / durations.length) : 0;

    // Score calculation (0-100)
    let score = 0;
    if (engagementRate >= 10) score += 30;
    else if (engagementRate >= 5) score += 20;
    else if (engagementRate >= 2) score += 10;
    if (profile.follower_count >= 10000) score += 20;
    else if (profile.follower_count >= 1000) score += 10;
    else if (profile.follower_count >= 100) score += 5;
    if (allVideos.length >= 50) score += 15;
    else if (allVideos.length >= 20) score += 10;
    else if (allVideos.length >= 5) score += 5;
    if (avgViews >= 10000) score += 20;
    else if (avgViews >= 1000) score += 10;
    else if (avgViews >= 100) score += 5;
    if (postingFrequency.includes('dia')) score += 15;
    else if (postingFrequency.includes('semana')) score += 10;
    else score += 5;

    score = Math.min(score, 100);

    res.json({
      profile: {
        display_name: profile.display_name,
        username: profile.username,
        avatar_url: profile.avatar_url,
        bio: profile.bio_description,
        followers: profile.follower_count,
        following: profile.following_count,
        total_likes: profile.likes_count,
        total_videos: profile.video_count
      },
      metrics: {
        score,
        engagement_rate: parseFloat(engagementRate),
        like_to_view_ratio: parseFloat(likeToViewRatio),
        comment_to_view_ratio: parseFloat(commentToViewRatio),
        avg_views: avgViews,
        avg_likes: avgLikes,
        avg_comments: avgComments,
        avg_shares: avgShares,
        total_views: totalViews,
        total_engagement: totalEngagement,
        posting_frequency: postingFrequency,
        avg_duration: avgDuration,
        videos_analyzed: allVideos.length
      },
      top_videos: topVideos,
      worst_videos: worstVideos,
      analyzed_at: new Date().toISOString()
    });

  } catch (err) {
    console.error('[Analysis] Error:', err.message);
    res.status(500).json({ error: 'Erro na análise', message: err.message });
  }
});

// ════════════════════════════════════════════════════════
//  CONNECTED ACCOUNTS
// ════════════════════════════════════════════════════════
app.get('/api/accounts', authMiddleware, async (req, res) => {
  const { data: connections } = await supabase.from('tiktok_connections')
    .select('open_id, tiktok_username, connected_at')
    .eq('user_id', req.user.id);

  if (!connections || connections.length === 0) {
    return res.json({ accounts: [] });
  }

  const accounts = [];
  for (const conn of connections) {
    const tokenData = await getToken(conn.open_id);
    accounts.push({
      open_id: conn.open_id,
      username: conn.tiktok_username,
      connected_at: conn.connected_at,
      token_valid: tokenData ? Date.now() < tokenData.expires_at : false
    });
  }

  res.json({ accounts });
});

// ════════════════════════════════════════════════════════
//  GENERIC PROXY
// ════════════════════════════════════════════════════════
app.post('/api/proxy', authMiddleware, async (req, res) => {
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

// ════════════════════════════════════════════════════════
//  FASTMOSS API CLIENT
// ════════════════════════════════════════════════════════
let fastmossToken = null;
let fastmossTokenExpiry = 0;

async function getFastmossToken() {
  if (fastmossToken && Date.now() < fastmossTokenExpiry) return fastmossToken;
  if (!FASTMOSS_CLIENT_ID || !FASTMOSS_CLIENT_SECRET) {
    throw new Error('FastMoss credentials not configured');
  }
  const res = await axios.post(`${FASTMOSS_BASE_URL}/v1/token`, {
    client_id: FASTMOSS_CLIENT_ID,
    client_secret: FASTMOSS_CLIENT_SECRET
  });
  const d = res.data?.data || res.data;
  const token = d.access_token || d.token || d.accessToken;
  if (!token) throw new Error('Token not in response: ' + JSON.stringify(res.data).substring(0, 500));
  fastmossToken = token;
  fastmossTokenExpiry = (d.expire_at || (Date.now() / 1000 + 3500)) * 1000;
  return fastmossToken;
}

function fastmossSign(uri, body) {
  const bodyStr = JSON.stringify(body);
  const raw = `${FASTMOSS_CLIENT_SECRET}|${uri}|${bodyStr}|${FASTMOSS_CLIENT_SECRET}`;
  return crypto.createHash('sha256').update(raw, 'utf8').digest('hex');
}

async function fastmossCall(uri, body = {}) {
  const token = await getFastmossToken();
  const timestamp = Math.floor(Date.now() / 1000);
  const sign = fastmossSign(uri, body);
  const url = `${FASTMOSS_BASE_URL}${uri}`;
  const res = await axios.post(url, body, {
    params: {
      client_id: FASTMOSS_CLIENT_ID,
      access_token: token,
      timestamp,
      sign,
      signature_version: 2
    },
    headers: { 'Content-Type': 'application/json' }
  });
  if (res.data?.code !== 0) {
    console.warn('[FastMoss] API error:', res.data?.msg, 'uri:', uri);
  }
  return res.data?.data || {};
}

// ════════════════════════════════════════════════════════
//  FASTMOSS ENDPOINTS: Produtos em Alta, Busca, Mercado
// ════════════════════════════════════════════════════════

// --- Produtos em Alta (Top Selling) ---
app.get('/api/trending-products', authMiddleware, async (req, res) => {
  try {
    const { category_id, date_type, date_value, page, pagesize, country, sort_by } = req.query;
    const body = {
      page: parseInt(page) || 1,
      pagesize: Math.min(parseInt(pagesize) || 10, 10),
      country: country || 'BR'
    };
    if (category_id) body.category_id = category_id;
    if (date_type) body.date_type = date_type;
    if (date_value) body.date_value = date_value;
    if (sort_by) body.sort_by = sort_by;
    const data = await fastmossCall('/product/v1/rankTopSelling', body);
    res.json({ success: true, data });
  } catch (err) {
    console.error('[TrendingProducts]', err.message);
    res.status(500).json({ error: 'Erro ao buscar produtos em alta', message: err.message });
  }
});

// --- Busca de Produtos ---
app.get('/api/search-products', authMiddleware, async (req, res) => {
  try {
    const { keywords, category_id, page, pagesize, country, sort_by, min_price, max_price } = req.query;
    const body = {
      page: parseInt(page) || 1,
      pagesize: Math.min(parseInt(pagesize) || 10, 10),
      country: country || 'BR'
    };
    if (keywords) body.keywords = keywords;
    if (category_id) body.category_id = category_id;
    if (sort_by) body.sort_by = sort_by;
    if (min_price) body.min_price = parseFloat(min_price);
    if (max_price) body.max_price = parseFloat(max_price);
    const data = await fastmossCall('/product/v1/search', body);
    res.json({ success: true, data });
  } catch (err) {
    console.error('[SearchProducts]', err.message);
    res.status(500).json({ error: 'Erro ao buscar produtos', message: err.message });
  }
});

// --- Detalhe do Produto ---
app.get('/api/product-detail/:productId', authMiddleware, async (req, res) => {
  try {
    const { productId } = req.params;
    const [info, overview, creators, videos] = await Promise.allSettled([
      fastmossCall('/product/v1/detailInfo', { product_id: productId }),
      fastmossCall('/product/v1/overview', { product_id: productId }),
      fastmossCall('/product/v1/creatorAnalysis', { product_id: productId, page: 1, pagesize: 10 }),
      fastmossCall('/product/v1/videoList', { product_id: productId, page: 1, pagesize: 10 })
    ]);
    res.json({
      success: true,
      data: {
        info: info.status === 'fulfilled' ? info.value : null,
        overview: overview.status === 'fulfilled' ? overview.value : null,
        creators: creators.status === 'fulfilled' ? creators.value : null,
        videos: videos.status === 'fulfilled' ? videos.value : null
      }
    });
  } catch (err) {
    console.error('[ProductDetail]', err.message);
    res.status(500).json({ error: 'Erro ao buscar detalhes do produto', message: err.message });
  }
});

// --- Pesquisa de Creators ---
app.get('/api/search-creators', authMiddleware, async (req, res) => {
  try {
    const { keywords, page, pagesize, country, sort_by, category_id } = req.query;
    const body = {
      keywords: keywords || '',
      page: parseInt(page) || 1,
      pagesize: Math.min(parseInt(pagesize) || 10, 10),
      country: country || 'BR'
    };
    if (sort_by) body.sort_by = sort_by;
    if (category_id) body.category_id = category_id;
    const data = await fastmossCall('/creator/v1/search', body);
    res.json({ success: true, data });
  } catch (err) {
    console.error('[SearchCreators]', err.message);
    res.status(500).json({ error: 'Erro ao buscar creators', message: err.message });
  }
});

// --- Detalhe do Creator ---
app.get('/api/creator-detail/:uid', authMiddleware, async (req, res) => {
  try {
    const { uid } = req.params;
    const [profile, products, videoAnalysis, trends, cargo] = await Promise.allSettled([
      fastmossCall('/creator/v1/profileOverview', { uid }),
      fastmossCall('/creator/v1/productList', { uid, page: 1, pagesize: 10 }),
      fastmossCall('/creator/v1/videoAnalysis', { uid, page: 1, pagesize: 10 }),
      fastmossCall('/creator/v1/dataTrends', { uid, time_range_days: 28 }),
      fastmossCall('/creator/v1/cargoSummary', { uid })
    ]);
    res.json({
      success: true,
      data: {
        profile: profile.status === 'fulfilled' ? profile.value : null,
        products: products.status === 'fulfilled' ? products.value : null,
        videoAnalysis: videoAnalysis.status === 'fulfilled' ? videoAnalysis.value : null,
        trends: trends.status === 'fulfilled' ? trends.value : null,
        cargo: cargo.status === 'fulfilled' ? cargo.value : null
      }
    });
  } catch (err) {
    console.error('[CreatorDetail]', err.message);
    res.status(500).json({ error: 'Erro ao buscar detalhes do creator', message: err.message });
  }
});

// --- Explorador de Lojas (Busca) ---
app.get('/api/search-shops', authMiddleware, async (req, res) => {
  try {
    const { keywords, page, pagesize, country, sort_by } = req.query;
    const body = {
      keywords: keywords || '',
      page: parseInt(page) || 1,
      pagesize: Math.min(parseInt(pagesize) || 10, 10),
      country: country || 'BR'
    };
    if (sort_by) body.sort_by = sort_by;
    const data = await fastmossCall('/shop/v1/search', body);
    res.json({ success: true, data });
  } catch (err) {
    console.error('[SearchShops]', err.message);
    res.status(500).json({ error: 'Erro ao buscar lojas', message: err.message });
  }
});

// --- Detalhe da Loja ---
app.get('/api/shop-detail/:shopId', authMiddleware, async (req, res) => {
  try {
    const { shopId } = req.params;
    const [info, products, sales, creators, trends] = await Promise.allSettled([
      fastmossCall('/shop/v1/baseInfo', { shop_id: shopId }),
      fastmossCall('/shop/v1/productAnalysis', { shop_id: shopId, page: 1, pagesize: 10 }),
      fastmossCall('/shop/v1/saleAnalysis', { shop_id: shopId }),
      fastmossCall('/shop/v1/creatorAnalysis', { shop_id: shopId, page: 1, pagesize: 10 }),
      fastmossCall('/shop/v1/dataTrends', { shop_id: shopId, time_range_days: 28 })
    ]);
    res.json({
      success: true,
      data: {
        info: info.status === 'fulfilled' ? info.value : null,
        products: products.status === 'fulfilled' ? products.value : null,
        sales: sales.status === 'fulfilled' ? sales.value : null,
        creators: creators.status === 'fulfilled' ? creators.value : null,
        trends: trends.status === 'fulfilled' ? trends.value : null
      }
    });
  } catch (err) {
    console.error('[ShopDetail]', err.message);
    res.status(500).json({ error: 'Erro ao buscar detalhes da loja', message: err.message });
  }
});

// --- Tendencias de Mercado (Categorias) ---
app.get('/api/market-trends', authMiddleware, async (req, res) => {
  try {
    const { category_id, country } = req.query;
    const baseBody = { country: country || 'BR' };
    if (category_id) baseBody.category_id = category_id;
    const [ranking, analysis] = await Promise.allSettled([
      fastmossCall('/market/v1/categoryRanking', { ...baseBody, page: 1, pagesize: 10 }),
      category_id ? fastmossCall('/market/v1/categoryAnalysis', { category_id, country: country || 'BR' }) : Promise.resolve(null)
    ]);
    res.json({
      success: true,
      data: {
        ranking: ranking.status === 'fulfilled' ? ranking.value : null,
        analysis: analysis.status === 'fulfilled' ? analysis.value : null
      }
    });
  } catch (err) {
    console.error('[MarketTrends]', err.message);
    res.status(500).json({ error: 'Erro ao buscar tendencias de mercado', message: err.message });
  }
});

// --- Busca de Categorias (helper) ---
app.get('/api/search-categories', authMiddleware, async (req, res) => {
  try {
    const { keywords, country } = req.query;
    const data = await fastmossCall('/product/v1/searchCategoryByWords', {
      keywords: keywords || '',
      country: country || 'BR'
    });
    res.json({ success: true, data });
  } catch (err) {
    console.error('[SearchCategories]', err.message);
    res.status(500).json({ error: 'Erro ao buscar categorias', message: err.message });
  }
});

// --- Busca de Videos ---
app.get('/api/search-videos', authMiddleware, async (req, res) => {
  try {
    const { keywords, page, pagesize, country, sort_by } = req.query;
    const body = {
      keywords: keywords || '',
      page: parseInt(page) || 1,
      pagesize: Math.min(parseInt(pagesize) || 10, 10),
      country: country || 'BR'
    };
    if (sort_by) body.sort_by = sort_by;
    const data = await fastmossCall('/video/v1/search', body);
    res.json({ success: true, data });
  } catch (err) {
    console.error('[SearchVideos]', err.message);
    res.status(500).json({ error: 'Erro ao buscar videos', message: err.message });
  }
});

// --- Detalhe do Video ---
app.get('/api/video-detail/:videoId', authMiddleware, async (req, res) => {
  try {
    const { videoId } = req.params;
    const [detail, trends, script] = await Promise.allSettled([
      fastmossCall('/video/v1/detailAnalysis', { video_id: videoId }),
      fastmossCall('/video/v1/dataTrends', { video_id: videoId }),
      fastmossCall('/video/v1/scriptInfo', { video_id: videoId })
    ]);
    res.json({
      success: true,
      data: {
        detail: detail.status === 'fulfilled' ? detail.value : null,
        trends: trends.status === 'fulfilled' ? trends.value : null,
        script: script.status === 'fulfilled' ? script.value : null
      }
    });
  } catch (err) {
    console.error('[VideoDetail]', err.message);
    res.status(500).json({ error: 'Erro ao buscar detalhes do video', message: err.message });
  }
});

// --- Ranking de Creators (Top E-commerce) ---
app.get('/api/top-creators', authMiddleware, async (req, res) => {
  try {
    const { date_type, date_value, page, pagesize, country, category_id } = req.query;
    const body = {
      page: parseInt(page) || 1,
      pagesize: Math.min(parseInt(pagesize) || 10, 10),
      country: country || 'BR'
    };
    if (date_type) body.date_type = date_type;
    if (date_value) body.date_value = date_value;
    if (category_id) body.category_id = category_id;
    const data = await fastmossCall('/creator/v1/rankTopEcommerce', body);
    res.json({ success: true, data });
  } catch (err) {
    console.error('[TopCreators]', err.message);
    res.status(500).json({ error: 'Erro ao buscar ranking de creators', message: err.message });
  }
});

// --- Ranking de Lojas (Top Selling) ---
app.get('/api/top-shops', authMiddleware, async (req, res) => {
  try {
    const { date_type, date_value, page, pagesize, country, category_id } = req.query;
    const body = {
      page: parseInt(page) || 1,
      pagesize: Math.min(parseInt(pagesize) || 10, 10),
      country: country || 'BR'
    };
    if (date_type) body.date_type = date_type;
    if (date_value) body.date_value = date_value;
    if (category_id) body.category_id = category_id;
    const data = await fastmossCall('/shop/v1/rankTopSelling', body);
    res.json({ success: true, data });
  } catch (err) {
    console.error('[TopShops]', err.message);
    res.status(500).json({ error: 'Erro ao buscar ranking de lojas', message: err.message });
  }
});

// ════════════════════════════════════════════════════════
//  REPORT: FastMoss + Anthropic Haiku
// ════════════════════════════════════════════════════════
app.get('/api/report/:openId', authMiddleware, async (req, res) => {
  try {
    // TODO: reativar gate de plano quando Cakto checkout estiver integrado
    // if (req.user.plan !== 'pro') {
    //   return res.status(403).json({ error: 'Recurso exclusivo do plano PRO', upgrade: true });
    // }

    const { openId } = req.params;
    const username = req.query.username || '';
    console.log(`[Report] Starting for openId=${openId}, username=${username}, plan=${req.user.plan}`);

    if (!ANTHROPIC_API_KEY) {
      console.error('[Report] ANTHROPIC_API_KEY not configured');
      return res.status(500).json({ error: 'Anthropic API not configured' });
    }

    // 1. Gather TikTok data from our own API
    const stored = await getValidToken(openId);
    let tiktokProfile = {};
    let tiktokVideos = [];

    if (stored) {
      try {
        const profileRes = await axios.get(`${TIKTOK_API}/v2/user/info/`, {
          params: { fields: 'display_name,username,bio_description,follower_count,following_count,likes_count,video_count' },
          headers: { 'Authorization': `Bearer ${stored.access_token}` }
        });
        tiktokProfile = profileRes.data.data?.user || {};
      } catch (e) { console.warn('[Report] TikTok profile error:', e.message); }

      try {
        const allVids = [];
        let cursor = null;
        let hasMore = true;
        let page = 0;
        while (hasMore && page < 5) {
          const body = { max_count: 20 };
          if (cursor) body.cursor = cursor;
          const vRes = await axios.post(`${TIKTOK_API}/v2/video/list/`, body, {
            params: { fields: 'id,title,create_time,view_count,like_count,comment_count,share_count,duration' },
            headers: { 'Authorization': `Bearer ${stored.access_token}`, 'Content-Type': 'application/json' }
          });
          const vData = vRes.data.data || {};
          allVids.push(...(vData.videos || []));
          cursor = vData.cursor;
          hasMore = vData.has_more && (vData.videos || []).length > 0;
          page++;
        }
        tiktokVideos = allVids;
      } catch (e) { console.warn('[Report] TikTok videos error:', e.message); }
    }

    // 2. Gather FastMoss data (if credentials available)
    let fmProfile = null;
    let fmProducts = null;
    let fmVideoAnalysis = null;
    let fmTrends = null;

    console.log('[Report] FastMoss check: client_id=' + (FASTMOSS_CLIENT_ID ? 'SET' : 'EMPTY') + ', secret=' + (FASTMOSS_CLIENT_SECRET ? 'SET(' + FASTMOSS_CLIENT_SECRET.length + ')' : 'EMPTY') + ', username=' + username);
    if (FASTMOSS_CLIENT_ID && FASTMOSS_CLIENT_SECRET && username) {
      try {
        // Search creator by username to get UID
        console.log('[Report] FastMoss: searching creator...');
        const searchResult = await fastmossCall('/creator/v1/search', {
          keywords: username, page: 1, pagesize: 5
        });
        const creators = searchResult.list || searchResult || [];
        const match = Array.isArray(creators) ? creators.find(c =>
          (c.unique_id || '').toLowerCase() === username.toLowerCase() ||
          (c.nickname || '').toLowerCase() === username.toLowerCase()
        ) || creators[0] : null;

        if (match && match.uid) {
          const uid = match.uid;
          console.log(`[Report] FastMoss UID found: ${uid} for @${username}`);

          // Parallel fetch profile, products, video analysis, trends
          const [profileData, productData, videoData, trendData] = await Promise.allSettled([
            fastmossCall('/creator/v1/profileOverview', { uid }),
            fastmossCall('/creator/v1/productList', { uid, page: 1, pagesize: 10 }),
            fastmossCall('/creator/v1/videoAnalysis', { uid, page: 1, pagesize: 10 }),
            fastmossCall('/creator/v1/dataTrends', { uid, time_range_days: 28 })
          ]);

          fmProfile = profileData.status === 'fulfilled' ? profileData.value : null;
          fmProducts = productData.status === 'fulfilled' ? productData.value : null;
          fmVideoAnalysis = videoData.status === 'fulfilled' ? videoData.value : null;
          fmTrends = trendData.status === 'fulfilled' ? trendData.value : null;
        } else {
          console.warn(`[Report] Creator not found on FastMoss: ${username}`);
        }
      } catch (fmErr) {
        console.warn('[Report] FastMoss error:', fmErr.message);
      }
    }

    // 3. Build data summary for AI
    const videoStats = tiktokVideos.length > 0 ? {
      total: tiktokVideos.length,
      totalViews: tiktokVideos.reduce((s, v) => s + (v.view_count || 0), 0),
      totalLikes: tiktokVideos.reduce((s, v) => s + (v.like_count || 0), 0),
      avgViews: Math.round(tiktokVideos.reduce((s, v) => s + (v.view_count || 0), 0) / tiktokVideos.length),
      avgLikes: Math.round(tiktokVideos.reduce((s, v) => s + (v.like_count || 0), 0) / tiktokVideos.length),
      top5: tiktokVideos.sort((a, b) => (b.view_count || 0) - (a.view_count || 0)).slice(0, 5).map(v => ({
        title: v.title || 'Sem legenda', views: v.view_count, likes: v.like_count,
        comments: v.comment_count, shares: v.share_count, duration: v.duration
      })),
      worst5: [...tiktokVideos].sort((a, b) => (a.view_count || 0) - (b.view_count || 0)).slice(0, 5).map(v => ({
        title: v.title || 'Sem legenda', views: v.view_count, likes: v.like_count
      }))
    } : null;

    const dataSummary = {
      tiktokProfile: tiktokProfile,
      videoStats: videoStats,
      fastmoss: {
        profile: fmProfile,
        topProducts: fmProducts,
        videoAnalysis: fmVideoAnalysis,
        trends: fmTrends
      }
    };

    // 4. Call Anthropic Haiku to generate report
    const systemPrompt = `Voce e um analista especialista em TikTok Shop e comercio social. Gere um relatorio completo em portugues brasileiro, direto e pratico. Use markdown com ## para secoes. Seja especifico com numeros. Nao use travessoes (—). Inclua:
1. Resumo do perfil e posicionamento atual
2. Analise de desempenho dos videos (o que funcionou, o que nao funcionou, padroes de views/engagement)
3. Produtos que mais venderam (se dados disponiveis do FastMoss)
4. Videos que mais converteram (se dados disponiveis do FastMoss)
5. Pontos fortes e fracos da conta
6. Plano pratico com 5-7 acoes concretas para melhorar resultados
7. O que replicar (conteudos/formatos que performaram) e o que parar de fazer`;

    const userPrompt = `Analise os seguintes dados do perfil @${username || 'criador'} no TikTok Shop e gere um relatorio completo:\n\n${JSON.stringify(dataSummary, null, 2)}`;

    console.log('[Report] Calling Anthropic API, model=claude-haiku-5-5, key_prefix=' + ANTHROPIC_API_KEY.substring(0, 10) + '...');
    let reportText = '';
    try {
      const aiRes = await axios.post('https://api.anthropic.com/v1/messages', {
        model: 'claude-haiku-5-5',
        max_tokens: 2048,
        system: systemPrompt,
        messages: [{ role: 'user', content: userPrompt }]
      }, {
        headers: {
          'x-api-key': ANTHROPIC_API_KEY,
          'anthropic-version': '2023-06-01',
          'Content-Type': 'application/json'
        },
        timeout: 30000
      });
      console.log('[Report] Anthropic response status:', aiRes.status);
      console.log('[Report] Anthropic response keys:', Object.keys(aiRes.data || {}));
      console.log('[Report] Anthropic content length:', aiRes.data?.content?.length);
      if (aiRes.data?.error) {
        console.error('[Report] Anthropic API error:', JSON.stringify(aiRes.data.error));
      }
      // Haiku 5.5 has adaptive thinking: content may be [{type:"thinking",...},{type:"text",text:"..."}]
      const contentBlocks = aiRes.data?.content || [];
      const textBlock = contentBlocks.find(b => b.type === 'text');
      reportText = textBlock?.text || '';
      console.log('[Report] Content blocks types:', contentBlocks.map(b => b.type));
      if (!reportText) {
        console.error('[Report] Empty report text. Full response:', JSON.stringify(aiRes.data).substring(0, 500));
        reportText = 'Nao foi possivel gerar o relatorio. A API retornou resposta vazia.';
      }
    } catch (aiErr) {
      console.error('[Report] Anthropic call failed:', aiErr.response?.status, JSON.stringify(aiErr.response?.data || aiErr.message));
      reportText = 'Erro na chamada a IA: ' + (aiErr.response?.data?.error?.message || aiErr.message);
    }

    res.json({
      success: true,
      report: reportText,
      data_sources: {
        tiktok_api: !!stored,
        fastmoss: !!(fmProfile || fmProducts),
        videos_analyzed: tiktokVideos.length
      },
      generated_at: new Date().toISOString()
    });

  } catch (err) {
    console.error('[Report] Error:', JSON.stringify(err.response?.data || err.message));
    console.error('[Report] Stack:', err.stack?.split('\n').slice(0,3).join(' | '));
    res.status(500).json({ error: 'Erro ao gerar relatorio', message: err.message, details: err.response?.data });
  }
});

// ── Catch-all: serve frontend for non-API routes ───────
app.get('*', (req, res) => {
  res.sendFile(path.join(__dirname, 'public', 'index.html'));
});

// ── Start ──────────────────────────────────────────────
if (process.env.VERCEL !== '1') {
  app.listen(PORT, () => {
    console.log(`\n  Stage App Backend v3.0.0 (MVP)`);
    console.log(`  Server:  http://localhost:${PORT}`);
    console.log(`  Config:  ${CLIENT_KEY ? 'Keys loaded' : 'Missing .env'}`);
    console.log(`  Supabase: ${process.env.SUPABASE_URL ? 'Connected' : 'Missing'}\n`);
  });
}

module.exports = app;
