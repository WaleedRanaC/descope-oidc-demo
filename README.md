# Descope OIDC SSO Demo

A Node.js/Express application demonstrating OIDC Federation with Descope as the Identity Provider. Built as an IAM/SSO demo for CVSH.

## Features

- **OIDC Authorization Code Flow with PKCE** — secure token exchange without exposing secrets to the browser
- **JWT token validation** — RS256 signature verification via JWKS endpoint using the `jose` library
- **Custom claims** — department, environment_role, and entitlement_level embedded in the ID token via Descope Flows
- **MFA** — TOTP (authenticator app) as a second factor after email magic link authentication
- **Protected routes** — `/dashboard` and `/api/me` require authentication
- **Session management** — server-side sessions with httpOnly cookies

## Architecture

```
User → Express App (/auth/login)
         → Redirects to Descope (OIDC authorize endpoint)
             → User authenticates (email magic link + TOTP)
             → Descope redirects back with authorization code
         → Express App (/auth/callback)
             → Exchanges code for tokens (server-to-server)
             → Validates ID token (signature, issuer, audience, nonce)
             → Stores claims in session
         → Protected Dashboard (/dashboard)
             → Displays user identity and custom claims
```

## Prerequisites

- Node.js 18+
- A [Descope](https://www.descope.com) account with:
  - A project with an OIDC Federated Application configured
  - An Access Key generated
  - `localhost` added to Approved Domains
  - A sign-up-or-in flow with Custom Claims and TOTP actions

## Setup

1. Clone the repository:
   ```bash
   git clone https://github.com/WaleedRanaC/descope-oidc-demo.git
   cd descope-oidc-demo
   ```

2. Install dependencies:
   ```bash
   npm install
   ```

3. Create a `.env` file in the project root with the following variables:
   ```
   DESCOPE_PROJECT_ID=<your value>
   DESCOPE_ACCESS_KEY=<your value>
   SESSION_SECRET=<your value>
   PORT=3000
   REDIRECT_URI=http://localhost:3000/auth/callback
   ```

   Where to find these in Descope:
   - **DESCOPE_PROJECT_ID** — Descope Console → Project Settings → General → Project ID
   - **DESCOPE_ACCESS_KEY** — Descope Console → Access Keys → Generate a new key
   - **SESSION_SECRET** — Any random string (used to encrypt Express sessions)

4. Start the server:
   ```bash
   npm start
   ```

5. Open `http://localhost:3000` in your browser

## Security Considerations

- PKCE prevents authorization code interception
- State parameter prevents CSRF attacks
- Nonce parameter prevents token replay attacks
- Tokens stored server-side in sessions, never in browser storage
- httpOnly cookies prevent XSS access to session IDs
- RS256 asymmetric signature verification via JWKS
- Session token lifetime: 30 minutes
- Refresh token lifetime: 4 weeks
