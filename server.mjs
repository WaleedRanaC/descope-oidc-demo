// server.mjs
import express from 'express';
import session from 'express-session';
import crypto from 'crypto';
import * as jose from 'jose';
import 'dotenv/config';

const app = express();
const PORT = process.env.PORT || 3000;

// ─── Configuration ──────────────────────────────────────
const PROJECT_ID   = process.env.DESCOPE_PROJECT_ID;
const ACCESS_KEY   = process.env.DESCOPE_ACCESS_KEY;
const REDIRECT_URI = process.env.REDIRECT_URI;
const ISSUER       = `https://api.descope.com/${PROJECT_ID}`;

// OIDC Endpoints (from Descope's well-known configuration)
const AUTH_ENDPOINT  = 'https://api.descope.com/oauth2/v1/authorize';
const TOKEN_ENDPOINT = 'https://api.descope.com/oauth2/v1/token';
const USERINFO_URL   = 'https://api.descope.com/oauth2/v1/userinfo';
const LOGOUT_URL     = 'https://api.descope.com/oauth2/v1/logout';
const JWKS_URL       = `https://api.descope.com/${PROJECT_ID}/.well-known/jwks.json`;

// Create a remote JWKS key set for token verification
const JWKS = jose.createRemoteJWKSet(new URL(JWKS_URL));

// ─── Session middleware ────────────────────────────────
app.use(session({
  secret: process.env.SESSION_SECRET,
  resave: false,
  saveUninitialized: false,
  cookie: {
    secure: false,       // Set true in production with HTTPS
    httpOnly: true,      // Prevents JavaScript access to cookies
    sameSite: 'lax',     // CSRF protection
    maxAge: 3600000      // 1 hour
  }
}));

// ─── PKCE Helper Functions ─────────────────────────────
function generateCodeVerifier() {
  return crypto.randomBytes(64).toString('base64url');
}

function generateCodeChallenge(verifier) {
  return crypto.createHash('sha256').update(verifier).digest('base64url');
}

// ─── HTML Templates ────────────────────────────────────
function renderLoginPage() {
  return `
    <!DOCTYPE html>
    <html lang="en">
    <head>
      <meta charset="UTF-8">
      <title>Descope OIDC Demo - Login</title>
      <style>
        body { font-family: -apple-system, sans-serif; max-width: 600px;
               margin: 80px auto; text-align: center; background: #f5f5f5; }
        .card { background: white; padding: 40px; border-radius: 12px;
                box-shadow: 0 2px 10px rgba(0,0,0,0.1); }
        .login-btn { background: #4F46E5; color: white; border: none;
                     padding: 14px 32px; font-size: 16px; border-radius: 8px;
                     cursor: pointer; text-decoration: none; display: inline-block; }
        .login-btn:hover { background: #4338CA; }
        h1 { color: #1F2937; }
        p { color: #6B7280; }
      </style>
    </head>
    <body>
      <div class="card">
        <h1>IAM/SSO Demo</h1>
        <p>Authenticate using Descope as your OIDC Identity Provider</p>
        <a href="/auth/login" class="login-btn">Login with Descope</a>
      </div>
    </body>
    </html>`;
}

function renderDashboard(user, rawClaims) {
  const claimsJson = JSON.stringify(rawClaims, null, 2);
  return `
    <!DOCTYPE html>
    <html lang="en">
    <head>
      <meta charset="UTF-8">
      <title>Descope OIDC Demo - Dashboard</title>
      <style>
        body { font-family: -apple-system, sans-serif; max-width: 800px;
               margin: 40px auto; padding: 0 20px; background: #f5f5f5; }
        .card { background: white; padding: 30px; border-radius: 12px;
                box-shadow: 0 2px 10px rgba(0,0,0,0.1); margin-bottom: 20px; }
        h1 { color: #1F2937; } h2 { color: #374151; }
        .claim-row { display: flex; justify-content: space-between;
                     padding: 8px 0; border-bottom: 1px solid #E5E7EB; }
        .claim-key { font-weight: 600; color: #4F46E5; }
        .claim-value { color: #1F2937; max-width: 400px; word-break: break-all; }
        pre { background: #1F2937; color: #10B981; padding: 20px;
              border-radius: 8px; overflow-x: auto; font-size: 13px; }
        .logout-btn { background: #EF4444; color: white; border: none;
                      padding: 10px 24px; border-radius: 6px; cursor: pointer;
                      text-decoration: none; display: inline-block; }
        .badge { background: #DBEAFE; color: #1E40AF; padding: 4px 12px;
                 border-radius: 20px; font-size: 13px; margin: 2px; display: inline-block; }
        .section-title { font-size: 14px; color: #6B7280; text-transform: uppercase;
                         letter-spacing: 0.05em; margin-bottom: 12px; }
      </style>
    </head>
    <body>
      <div class="card">
        <h1>Protected Dashboard</h1>
        <p>You are authenticated via Descope OIDC Federation.</p>
        <a href="/auth/logout" class="logout-btn">Logout</a>
      </div>

      <div class="card">
        <div class="section-title">User Identity</div>
        <div class="claim-row">
          <span class="claim-key">Subject (sub)</span>
          <span class="claim-value">${user.sub || 'N/A'}</span>
        </div>
        <div class="claim-row">
          <span class="claim-key">Email</span>
          <span class="claim-value">${user.email || 'N/A'}</span>
        </div>
        <div class="claim-row">
          <span class="claim-key">Name</span>
          <span class="claim-value">${user.name || 'N/A'}</span>
        </div>
        <div class="claim-row">
          <span class="claim-key">Email Verified</span>
          <span class="claim-value">${user.email_verified ?? 'N/A'}</span>
        </div>
      </div>

      <div class="card">
        <div class="section-title">Custom Claims</div>
        <div class="claim-row">
          <span class="claim-key">Department</span>
          <span class="claim-value">${user.department || 'Not set'}</span>
        </div>
        <div class="claim-row">
          <span class="claim-key">Environment Role</span>
          <span class="claim-value">${user.environment_role || 'Not set'}</span>
        </div>
        <div class="claim-row">
          <span class="claim-key">Entitlement Level</span>
          <span class="claim-value">${user.entitlement_level || 'Not set'}</span>
        </div>
        ${user.tenants ? `
        <div class="claim-row">
          <span class="claim-key">Tenants / Roles</span>
          <span class="claim-value">${JSON.stringify(user.tenants)}</span>
        </div>` : ''}
      </div>

      <div class="card">
        <div class="section-title">Raw ID Token Claims</div>
        <pre>${claimsJson}</pre>
      </div>
    </body>
    </html>`;
}

// ─── Routes ─────────────────────────────────────────────

// Home — show login page or redirect to dashboard
app.get('/', (req, res) => {
  if (req.session.user) {
    return res.redirect('/dashboard');
  }
  res.send(renderLoginPage());
});

// Initiate OIDC login with PKCE
app.get('/auth/login', (req, res) => {
  const codeVerifier   = generateCodeVerifier();
  const codeChallenge  = generateCodeChallenge(codeVerifier);
  const state          = crypto.randomBytes(16).toString('hex');
  const nonce          = crypto.randomBytes(16).toString('hex');

  // Store PKCE verifier, state, and nonce in the session
  req.session.codeVerifier = codeVerifier;
  req.session.state        = state;
  req.session.nonce        = nonce;

  const params = new URLSearchParams({
    response_type:          'code',
    client_id:              PROJECT_ID,
    redirect_uri:           REDIRECT_URI,
    scope:                  'openid email profile descope.custom_claims descope.claims',
    code_challenge:         codeChallenge,
    code_challenge_method:  'S256',
    state:                  state,
    nonce:                  nonce,
  });

  res.redirect(`${AUTH_ENDPOINT}?${params}`);
});

// OIDC Callback — exchange code for tokens and validate
app.get('/auth/callback', async (req, res) => {
  try {
    const { code, state } = req.query;

    // ── Security Check 1: Validate state parameter (CSRF protection)
    if (!state || state !== req.session.state) {
      return res.status(400).send('Invalid state parameter. Possible CSRF attack.');
    }

    // ── Security Check 2: Ensure we received an authorization code
    if (!code) {
      return res.status(400).send('No authorization code received.');
    }

    // ── Step A: Exchange authorization code for tokens
    const tokenResponse = await fetch(TOKEN_ENDPOINT, {
      method: 'POST',
      headers: { 'Content-Type': 'application/x-www-form-urlencoded' },
      body: new URLSearchParams({
        grant_type:    'authorization_code',
        code:          code,
        redirect_uri:  REDIRECT_URI,
        client_id:     PROJECT_ID,
        client_secret: ACCESS_KEY,
        code_verifier: req.session.codeVerifier,
      }),
    });

    if (!tokenResponse.ok) {
      const err = await tokenResponse.text();
      console.error('Token exchange failed:', err);
      return res.status(500).send('Token exchange failed. Check server logs.');
    }

    const tokens = await tokenResponse.json();

    // ── Step B: Validate the ID token signature and claims
    const { payload } = await jose.jwtVerify(tokens.id_token, JWKS, {
      issuer:   ISSUER,
      audience: PROJECT_ID,
    });

    // ── Security Check 3: Validate nonce (replay protection)
    if (payload.nonce && payload.nonce !== req.session.nonce) {
      return res.status(400).send('Invalid nonce. Possible replay attack.');
    }

    // ── Store user in session
    req.session.user        = payload;
    req.session.accessToken = tokens.access_token;
    req.session.idToken     = tokens.id_token;

    // Clean up PKCE/state/nonce from session
    delete req.session.codeVerifier;
    delete req.session.state;
    delete req.session.nonce;

    res.redirect('/dashboard');
  } catch (error) {
    console.error('Authentication error:', error);
    res.status(500).send('Authentication failed. Check server logs.');
  }
});

// Protected dashboard — only accessible after authentication
app.get('/dashboard', (req, res) => {
  if (!req.session.user) {
    return res.redirect('/');
  }
  res.send(renderDashboard(req.session.user, req.session.user));
});

// Protected API endpoint — returns claims as JSON
app.get('/api/me', (req, res) => {
  if (!req.session.user) {
    return res.status(401).json({ error: 'Not authenticated' });
  }
  res.json({
    sub:               req.session.user.sub,
    email:             req.session.user.email,
    name:              req.session.user.name,
    email_verified:    req.session.user.email_verified,
    department:        req.session.user.department,
    environment_role:  req.session.user.environment_role,
    entitlement_level: req.session.user.entitlement_level,
    tenants:           req.session.user.tenants,
    amr:               req.session.user.amr,
    iss:               req.session.user.iss,
    aud:               req.session.user.aud,
    exp:               req.session.user.exp,
    iat:               req.session.user.iat,
  });
});

// Logout — destroy session and redirect to Descope logout
app.get('/auth/logout', (req, res) => {
  const idToken = req.session.idToken;
  req.session.destroy(() => {
    if (idToken) {
      const params = new URLSearchParams({
        id_token_hint:              idToken,
        post_logout_redirect_uri:   `http://localhost:${PORT}`,
      });
      res.redirect(`${LOGOUT_URL}?${params}`);
    } else {
      res.redirect('/');
    }
  });
});

// ─── Start Server ───────────────────────────────────────
app.listen(PORT, () => {
  console.log(`\n  Descope OIDC Demo running at http://localhost:${PORT}`);
  console.log(`  Project ID: ${PROJECT_ID}`);
  console.log(`  Issuer:     ${ISSUER}`);
  console.log(`  Callback:   ${REDIRECT_URI}\n`);
});
