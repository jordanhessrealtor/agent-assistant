# Agent Assistant (route one, standalone)

A small web app any agent can open on their phone, sign in with Google, and see
their day: today's calendar, email checks, and follow-ups. Each person signs in
with their own Google account and only ever sees their own data.

- Real Google sign-in (OAuth 2.0) with the account picker. The app never sees
  or stores a Google password.
- Access is read-only: Google Calendar (read) and Gmail (read).
- Each user's permission token is stored on the server only, never in the
  browser. Disconnecting in the app revokes the token at Google too.
- No third-party code dependencies: plain Node.js (18 or newer).

## Run it locally

```
cp .env.example .env   # fill in the values below
node --env-file=.env server.js
```

Open http://localhost:8080

## One-time Google setup (the app owner does this once)

1. Go to https://console.cloud.google.com and create a project (any name, e.g.
   "Agent Assistant").
2. In "APIs & Services" -> "Library", enable:
   - Google Calendar API
   - Gmail API
3. In "APIs & Services" -> "OAuth consent screen":
   - User type: External. App name: Agent Assistant.
   - Add the scopes for Calendar (read-only) and Gmail (read-only).
   - While the app is in "Testing", add every tester under "Test users"
     (e.g. Bridger's Gmail). Testers can sign in right away; Google makes
     testing-mode users re-approve roughly weekly for these scopes.
4. In "APIs & Services" -> "Credentials" -> "Create credentials" ->
   "OAuth client ID" -> type "Web application":
   - Authorized redirect URI: `<BASE_URL>/auth/callback`
     (for local testing: `http://localhost:8080/auth/callback`)
   - Copy the Client ID and Client Secret into the app's environment.
5. Set SESSION_SECRET to a long random string and BASE_URL to the app's public
   address, then (re)start the server.

Going public later (any agent can sign up, no test-user list) requires
publishing the consent screen and passing Google's verification, including a
third-party security assessment for the Gmail scope. That is a separate,
deliberate step.

## Hosting (pick one when ready)

The app is a single Node file plus a JSON data file, so almost any host works:
Render (free tier), Railway, Fly.io, or a small VPS. Set the same environment
variables in the host's dashboard, set BASE_URL to the host's public address,
and add that address's `/auth/callback` as a second redirect URI in Google
Credentials.

## Files

- `server.js` — the whole app (server, sign-in, dashboard).
- `data.json` — created at runtime; per-user tokens and follow-ups. Keep it
  private (file mode 600) and backed up. Treat it like a password file.
- `.env.example` — the settings template. The real `.env` stays on the server.
