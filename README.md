# MineFast — Auth-enabled prototype

This is a local web app with username/password registration and login (no email).
It uses Node.js + Express, stores users/server lists in `data/users.json`, hashes passwords with Node's built-in scrypt, and uses HttpOnly session cookies.

## Run locally
1. Install Node.js LTS (18+ recommended).
2. Extract this folder.
3. Open a terminal in this folder.
4. Run `npm install`
5. Run `npm start`
6. Visit http://localhost:3000

Usernames: 3–24 chars, letters/numbers/underscore only.
Passwords: minimum 8 characters.
Accounts are stored on THIS machine/server. If deployed online, use HTTPS and persistent storage.
Server start/stop is still a visual simulation; real MineStrator control is not connected yet. Do not expose this service publicly until hardened (rate limiting, secure deployment, backups, CSRF considerations, and API authorization review).
