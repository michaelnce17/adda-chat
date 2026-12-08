# Adda: private chat rooms

[![Deploy to Cloudflare](https://deploy.workers.cloudflare.com/button)](https://deploy.workers.cloudflare.com/?url=https://github.com/michaelnce17/adda-chat)

Create a room, share its key, and chat. Messages are end-to-end encrypted with
the room key, so the server stores and relays only scrambled text.

- **Free to host.** Runs on the Cloudflare Workers Free plan. No credit card,
  no database setup, and no server to maintain. If you go over the free daily
  limit, requests are refused until midnight UTC. You are never billed.
- **No accounts.** Pick a name, create a room, and send the key or invite link.
- **End-to-end encrypted.** AES-256-GCM, with keys derived in the browser
  using PBKDF2. The server never sees room keys, names or message text.
- **Real-time.** Messages arrive instantly. The app shows who's online and who's
  typing, and reconnects automatically on flaky mobile networks.
- **History.** Each room keeps its last 200 messages, so people who join later
  can catch up. Rooms are deleted after 7 days with no activity.
- **Mobile-first, with light and dark themes.** No tracking and no third-party
  requests (fonts are self-hosted).

## Deploy your own (free, about 5 minutes)

You need [Node.js](https://nodejs.org) 22.12 or newer (the LTS version is fine) and a free
[Cloudflare account](https://dash.cloudflare.com/sign-up).

```bash
npm install
npx wrangler login      # opens your browser to authorise
npm run deploy
```

The first deploy asks you to choose a free `workers.dev` subdomain. When it
finishes, your app is live at:

```
https://adda-chat.<your-subdomain>.workers.dev
```

Share that URL. Anyone can open it, create rooms and chat.

### Deploy without installing anything

You can skip Node.js entirely:

- **Deploy button.** Click the **Deploy to Cloudflare** button at the top of
  this README. Cloudflare copies the repository to your GitHub account and
  deploys it.
- **Import from the dashboard.** In the Cloudflare dashboard, go to
  **Workers & Pages → Create application → Import a repository**, pick this
  repository, keep the name `adda-chat`, and choose **Save and Deploy**. Every
  push to `main` then redeploys automatically.

### Custom domain (optional)

If your domain is on Cloudflare, go to **Workers & Pages → adda-chat →
Settings → Domains & Routes → Add → Custom domain**.

## Run locally

```bash
npm install
npm run dev
```

Open http://localhost:8787 in two browser windows (one normal, one private) to
chat with yourself. Encryption needs a secure context, so use `localhost` or
`https`. A LAN IP address like `http://192.168.x.x` won't work.

## How it works

```
 Browser A                    Cloudflare                     Browser B
 ─────────                    ──────────                     ─────────
 room key ──PBKDF2──┐                                  ┌──PBKDF2── room key
                    ├─ AES key (never leaves device)   │
                    └─ room ID = SHA-256(...) ──► Durable Object ◄── room ID
 encrypt(msg) ─────── WebSocket ──► store + relay ──── WebSocket ──► decrypt(msg)
                                    (ciphertext only)
```

1. **Room key.** When you create a room, the browser generates 20 random
   characters (about 100 bits), shown as `XXXX-XXXX-XXXX-XXXX-XXXX`.
2. **Derivation.** PBKDF2-SHA256 (200,000 iterations) turns the key into
   512 bits. The first half becomes the AES-GCM key. A hash of the second half
   becomes the room ID that the server sees. Different keys give different
   rooms, so a wrong key gets an empty room, not someone else's.
3. **Invite links** put the key in the URL fragment (`/#k=...`). Browsers
   never send the fragment to the server.
4. **Server.** A Cloudflare Worker sends each room ID to its own
   [Durable Object](https://developers.cloudflare.com/durable-objects/). The
   Durable Object holds the WebSockets, broadcasts messages and keeps the last
   200 encrypted messages in SQLite. Through the WebSocket Hibernation API,
   idle rooms use no compute.

### What the server can see

| Can see | Can't see |
|---|---|
| Hashed room IDs | Room keys |
| When messages are sent, and their size | Message text |
| How many people are connected | Names |
| IP addresses (standard for any web server) | Typing contents |

### Limits and trade-offs

- **The key is the room.** Anyone who has the key can read the history and
  post. There are no admins and no way to kick someone out. To shut people out,
  create a new room and share the new key only with the people you want.
- Any member can clear the history for everyone.
- Names aren't verified. Within a room, anyone can type any name.
- Up to 50 people can be connected to one room at the same time. A text
  message can be up to 4,000 characters.
- On the free plan, each Cloudflare account gets 100,000 requests a day.
  Incoming chat messages count 1/20 of a request each, so that's about two
  million messages a day.
- This is a simple, auditable design. It's not a replacement for Signal. It
  has no forward secrecy, and someone who gets the key later can read the
  stored history.

## Project layout

```
public/
  index.html     UI markup
  style.css      Styles (light and dark)
  app.js         Client: key generation, encryption, WebSocket, rendering
  fonts/         Self-hosted fonts (SIL Open Font License)
src/
  index.js       Worker routes and the ChatRoom Durable Object
wrangler.jsonc   Cloudflare config (Durable Object binding, SQLite migration)
```

To change limits such as history size, room expiry or max people, edit the
constants at the top of `src/index.js`. To show a "Source code" link on the home
page, set the `adda-source` meta tag in `public/index.html` to your repository
URL.

## License

MIT. See [LICENSE](LICENSE). Fonts: Bungee and Atkinson Hyperlegible, both
under the SIL Open Font License 1.1 (licence files in `public/fonts/`).

