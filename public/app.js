/*
 * Adda client.
 *
 * Security model
 * --------------
 * A room key (20 random base32 characters ≈ 100 bits) is the only secret.
 * From it the browser derives, with PBKDF2-SHA256:
 *   - an AES-256-GCM key that encrypts every message, nickname and typing event
 *   - a room ID (SHA-256 hash) that tells the server which room to join
 * The key itself never leaves the device. It travels between people only in
 * the invite link's #fragment, which browsers do not send to servers.
 */

const ALPHABET = "0123456789ABCDEFGHJKMNPQRSTVWXYZ"; // Crockford base32: no I, L, O, U
const KEY_LEN = 20;
const SALT = "adda-chat/v1";
const ITERATIONS = 200_000;
const MAX_LEN = 4000;
const GROUP_GAP_MS = 5 * 60 * 1000;

const $ = (id) => document.getElementById(id);
const enc = new TextEncoder();
const dec = new TextDecoder();
const coarsePointer = matchMedia("(pointer: coarse)").matches;

// ---------------------------------------------------------------- storage

const store = {
  get(k, fallback) {
    try {
      const v = localStorage.getItem("adda:" + k);
      return v == null ? fallback : JSON.parse(v);
    } catch {
      return fallback;
    }
  },
  set(k, v) {
    try {
      localStorage.setItem("adda:" + k, JSON.stringify(v));
    } catch {}
  },
};

const me = { name: store.get("name", ""), uid: store.get("uid", null) };
if (!me.uid) {
  me.uid = hex(crypto.getRandomValues(new Uint8Array(8)));
  store.set("uid", me.uid);
}
let recents = store.get("rooms", []); // [{ key, label, last }]
let room = null; // the open room, see openRoom()

// ------------------------------------------------------------ keys & crypto

function generateKey() {
  // 256 is a multiple of 32, so `b & 31` is uniformly distributed.
  const bytes = crypto.getRandomValues(new Uint8Array(KEY_LEN));
  let s = "";
  for (const b of bytes) s += ALPHABET[b & 31];
  return s;
}

function normalizeKey(input) {
  let s = String(input || "").normalize("NFKC").trim();
  const hashAt = s.indexOf("#k=");
  if (hashAt !== -1) s = safeDecode(s.slice(hashAt + 3)); // a pasted invite link
  s = s.toUpperCase().replace(/[\s\-_.]+/g, "");
  // Forgive look-alike characters in typed keys.
  if (/^[0-9A-Z]+$/.test(s)) {
    s = s.replace(/O/g, "0").replace(/[IL]/g, "1").replace(/U/g, "V");
  }
  return s;
}

function isStandardKey(k) {
  return k.length === KEY_LEN && [...k].every((c) => ALPHABET.includes(c));
}

function displayKey(k) {
  return isStandardKey(k) ? k.match(/.{4}/g).join("-") : k;
}

async function deriveRoom(normKey) {
  const base = await crypto.subtle.importKey("raw", enc.encode(normKey), "PBKDF2", false, ["deriveBits"]);
  const bits = new Uint8Array(
    await crypto.subtle.deriveBits(
      { name: "PBKDF2", hash: "SHA-256", salt: enc.encode(SALT), iterations: ITERATIONS },
      base,
      512
    )
  );
  const aes = await crypto.subtle.importKey("raw", bits.slice(0, 32), "AES-GCM", false, ["encrypt", "decrypt"]);
  const roomId = hex(new Uint8Array(await crypto.subtle.digest("SHA-256", bits.slice(32))));
  return { aes, roomId };
}

async function seal(aes, obj) {
  const iv = crypto.getRandomValues(new Uint8Array(12));
  const ct = new Uint8Array(await crypto.subtle.encrypt({ name: "AES-GCM", iv }, aes, enc.encode(JSON.stringify(obj))));
  const out = new Uint8Array(12 + ct.length);
  out.set(iv);
  out.set(ct, 12);
  return toB64(out);
}

async function open(aes, blob) {
  try {
    const u8 = fromB64(blob);
    const pt = await crypto.subtle.decrypt({ name: "AES-GCM", iv: u8.slice(0, 12) }, aes, u8.slice(12));
    return JSON.parse(dec.decode(pt));
  } catch {
    return null; // tampered, or encrypted with a different key
  }
}

function hex(u8) {
  return [...u8].map((b) => b.toString(16).padStart(2, "0")).join("");
}
function toB64(u8) {
  let s = "";
  for (let i = 0; i < u8.length; i += 0x8000) s += String.fromCharCode.apply(null, u8.subarray(i, i + 0x8000));
  return btoa(s);
}
function fromB64(b) {
  return Uint8Array.from(atob(b), (c) => c.charCodeAt(0));
}
function safeDecode(s) {
  try {
    return decodeURIComponent(s);
  } catch {
    return s;
  }
}

// ------------------------------------------------------------------- home

function showHome() {
  closeRoom();
  $("room").hidden = true;
  $("home").hidden = false;
  if (location.hash) history.replaceState(null, "", location.pathname + location.search);
  document.title = "Adda — private chat rooms";
  renderRecents();
}

function homeError(msg, focusEl) {
  const e = $("home-error");
  e.textContent = msg;
  e.hidden = !msg;
  if (focusEl) focusEl.focus();
}

function takeName() {
  const name = $("name-input").value.replace(/\s+/g, " ").trim().slice(0, 32);
  if (!name) {
    homeError("Add your name so people know who's talking.", $("name-input"));
    return null;
  }
  me.name = name;
  store.set("name", name);
  return name;
}

function renderRecents() {
  const list = $("recent-list");
  list.replaceChildren();
  recents.sort((a, b) => b.last - a.last);
  $("recent").hidden = recents.length === 0;
  for (const r of recents) {
    const li = document.createElement("li");
    const openBtn = el("button", "recent-open");
    openBtn.type = "button";
    openBtn.append(el("span", "recent-name", r.label), el("span", "recent-meta", "Opened " + relTime(r.last)));
    openBtn.addEventListener("click", () => {
      if (!takeName()) return;
      openRoom(r.key);
    });
    const forget = el("button", "recent-forget");
    forget.type = "button";
    forget.setAttribute("aria-label", "Forget " + r.label);
    forget.innerHTML = '<svg viewBox="0 0 24 24" aria-hidden="true"><path d="M6 6l12 12M18 6L6 18"/></svg>';
    forget.addEventListener("click", async () => {
      const ok = await confirmBox(
        `Forget “${r.label}”?`,
        "This removes the room from this device. You can rejoin later with the key.",
        "Forget room"
      );
      if (!ok) return;
      recents = recents.filter((x) => x.key !== r.key);
      store.set("rooms", recents);
      renderRecents();
    });
    li.append(openBtn, forget);
    list.append(li);
  }
}

function saveRecent(key, patch = {}) {
  let r = recents.find((x) => x.key === key);
  if (!r) {
    r = { key, label: "Room " + displayKey(key).slice(0, 4), last: Date.now() };
    recents.push(r);
  }
  Object.assign(r, { last: Date.now() }, patch);
  recents = recents.slice(-30);
  store.set("rooms", recents);
  return r;
}

// ------------------------------------------------------------------- room

async function openRoom(key, { created = false } = {}) {
  closeRoom();
  const saved = saveRecent(key);
  const r = {
    key,
    label: saved.label,
    aes: null,
    roomId: null,
    ws: null,
    sid: null,
    seqs: new Set(),
    last: null,
    count: 0,
    people: new Map(), // uid -> name
    peerBySid: new Map(), // sid -> name
    typing: new Map(), // uid -> { name, until }
    queue: Promise.resolve(),
    alive: true,
    ready: false,
    retry: 0,
    retryTimer: 0,
    pingTimer: 0,
    lastTypingSent: 0,
    unread: 0,
  };
  room = r;

  history.replaceState(null, "", "#k=" + encodeURIComponent(displayKey(key)));
  $("home").hidden = true;
  $("room").hidden = false;
  $("room-name").textContent = r.label;
  $("log").replaceChildren();
  $("empty").hidden = true;
  $("unlocking").hidden = false;
  $("typing").textContent = "";
  setConn("connecting");
  setTitle();

  const { aes, roomId } = await deriveRoom(key);
  if (room !== r) return; // user navigated away while deriving
  r.aes = aes;
  r.roomId = roomId;
  connect(r);
  r.pingTimer = setInterval(() => {
    if (r.ws && r.ws.readyState === 1) r.ws.send("ping");
  }, 30_000);

  if (created) openShare(true);
  else if (!coarsePointer) $("msg-input").focus();
}

function closeRoom() {
  if (!room) return;
  const r = room;
  r.alive = false;
  clearTimeout(r.retryTimer);
  clearInterval(r.pingTimer);
  try {
    r.ws && r.ws.close(1000, "bye");
  } catch {}
  room = null;
}

function connect(r) {
  clearTimeout(r.retryTimer);
  const proto = location.protocol === "https:" ? "wss:" : "ws:";
  const ws = new WebSocket(`${proto}//${location.host}/api/room/${r.roomId}/ws`);
  r.ws = ws;
  r.sid = null;
  setConn("connecting");

  ws.onmessage = (ev) => {
    if (ev.data === "pong") return;
    let d;
    try {
      d = JSON.parse(ev.data);
    } catch {
      return;
    }
    // Decryption is async; a queue keeps messages in arrival order.
    r.queue = r.queue.then(() => handle(r, d)).catch((e) => console.error(e));
  };
  ws.onclose = () => {
    if (room !== r || !r.alive || r.ws !== ws) return;
    setConn("off");
    const delay = Math.min(15_000, 1000 * 2 ** r.retry++);
    r.retryTimer = setTimeout(() => room === r && connect(r), delay);
  };
}

async function handle(r, d) {
  if (room !== r) return;
  switch (d.t) {
    case "welcome": {
      r.sid = d.sid;
      r.retry = 0;
      r.ws.send(JSON.stringify({ t: "hello", blob: await seal(r.aes, { n: me.name, u: me.uid }) }));
      await updatePeers(r, d.peers);
      setConn("on");
      break;
    }
    case "history":
      for (const item of d.items) await addMessage(r, item, true);
      break;
    case "ready":
      r.ready = true;
      $("unlocking").hidden = true;
      updateEmpty(r);
      scrollToBottom();
      break;
    case "msg":
      await addMessage(r, d, false);
      break;
    case "peers":
      await updatePeers(r, d.peers);
      break;
    case "eph": {
      const p = await open(r.aes, d.blob);
      if (p && p.k === "typing" && p.u !== me.uid) {
        r.typing.set(p.u, { name: String(p.n || "Someone").slice(0, 32), until: Date.now() + 4000 });
        renderTyping(r);
        setTimeout(() => room === r && renderTyping(r), 4100);
      }
      break;
    }
    case "cleared": {
      $("log").replaceChildren();
      r.seqs.clear();
      r.last = null;
      r.count = 0;
      const who = d.from === r.sid ? "You" : r.peerBySid.get(d.from) || "Someone";
      $("log").append(el("p", "sys", `${who} cleared the history.`));
      updateEmpty(r);
      break;
    }
    case "error":
      toast(d.error);
      break;
  }
}

async function addMessage(r, item, fromHistory) {
  if (r.seqs.has(item.seq)) return;
  r.seqs.add(item.seq);
  const p = await open(r.aes, item.blob);
  if (!p || p.k !== "m" || typeof p.x !== "string") return;
  const m = {
    uid: String(p.u || ""),
    name: String(p.n || "Someone").slice(0, 32),
    text: p.x.slice(0, MAX_LEN),
    ts: Number(item.ts) || Date.now(),
  };
  const mine = m.uid === me.uid;
  const stick = mine || nearBottom();
  renderMessage(r, m);
  if (fromHistory) return;
  if (stick) scrollToBottom();
  if (!mine) {
    r.typing.delete(m.uid);
    renderTyping(r);
    if (document.hidden) {
      r.unread++;
      setTitle();
    }
  }
}

function renderMessage(r, m) {
  const log = $("log");
  const d = new Date(m.ts);
  const dayKey = d.toDateString();
  if (!r.last || r.last.dayKey !== dayKey) {
    log.append(el("div", "day", dayLabel(d)));
    r.last = null;
  }
  const mine = m.uid === me.uid;
  const cont = r.last && r.last.uid === m.uid && m.ts - r.last.ts < GROUP_GAP_MS;
  const wrap = el("div", "msg" + (mine ? " mine" : "") + (cont ? " cont" : ""));
  if (!mine && !cont) {
    const who = el("div", "who", m.name);
    who.style.setProperty("--h", hueFor(m.uid));
    wrap.append(who);
  }
  const bubble = el("div", "bubble");
  linkify(bubble, m.text);
  const time = el("time", "time", fmtTime(d));
  time.dateTime = d.toISOString();
  bubble.append(time);
  wrap.append(bubble);
  log.append(wrap);
  r.last = { uid: m.uid, ts: m.ts, dayKey };
  r.count++;
  $("empty").hidden = true;
}

async function updatePeers(r, list) {
  const people = new Map();
  const bySid = new Map();
  for (const p of list || []) {
    const x = await open(r.aes, p.blob);
    if (!x) continue;
    const name = String(x.n || "Someone").slice(0, 32);
    bySid.set(p.sid, name);
    people.set(String(x.u), name);
  }
  people.set(me.uid, me.name); // we are here even if our hello is in flight
  r.people = people;
  r.peerBySid = bySid;
  if (r.sid) setConn("on");
}

function presenceText(r) {
  const others = [...r.people.entries()].filter(([u]) => u !== me.uid).map(([, n]) => n);
  if (others.length === 0) return "Only you here";
  if (others.length === 1) return `You and ${others[0]}`;
  if (others.length === 2) return `You, ${others[0]} and ${others[1]}`;
  return `You, ${others[0]} and ${others.length - 1} others`;
}

function setConn(state) {
  const dot = $("conn-dot");
  dot.className = "dot" + (state === "on" ? " on" : state === "off" ? " off" : "");
  $("presence-text").textContent =
    state === "on" && room ? presenceText(room) : state === "off" ? "Reconnecting…" : "Connecting…";
}

function renderTyping(r) {
  const now = Date.now();
  for (const [u, t] of r.typing) if (t.until <= now) r.typing.delete(u);
  const names = [...r.typing.values()].map((t) => t.name);
  $("typing").textContent =
    names.length === 0
      ? ""
      : names.length === 1
      ? `${names[0]} is typing…`
      : names.length === 2
      ? `${names[0]} and ${names[1]} are typing…`
      : "Several people are typing…";
}

function updateEmpty(r) {
  $("empty").hidden = !(r.ready && r.count === 0 && !$("log").querySelector(".sys"));
}

// ------------------------------------------------------------- composer

const input = $("msg-input");

async function send() {
  const r = room;
  const text = input.value.replace(/^\n+/, "").replace(/\s+$/, "");
  if (!r || !text.trim()) return;
  if (!r.ws || r.ws.readyState !== 1 || !r.sid) {
    toast("Not connected yet. Your message is still in the box.");
    return;
  }
  const blob = await seal(r.aes, { k: "m", u: me.uid, n: me.name, x: text.slice(0, MAX_LEN) });
  r.ws.send(JSON.stringify({ t: "msg", blob }));
  input.value = "";
  r.lastTypingSent = 0;
  autosize();
  if (!coarsePointer) input.focus();
}

function autosize() {
  input.style.height = "auto";
  input.style.height = Math.min(input.scrollHeight + 4, 144) + "px";
}

input.addEventListener("input", async () => {
  autosize();
  const r = room;
  if (!r || !r.sid || !input.value.trim()) return;
  const now = Date.now();
  if (now - r.lastTypingSent < 3000) return;
  r.lastTypingSent = now;
  const blob = await seal(r.aes, { k: "typing", u: me.uid, n: me.name });
  if (r.ws && r.ws.readyState === 1) r.ws.send(JSON.stringify({ t: "eph", blob }));
});

input.addEventListener("keydown", (e) => {
  // On phones Enter adds a new line; the send button sends.
  if (e.key === "Enter" && !e.shiftKey && !e.isComposing && !coarsePointer) {
    e.preventDefault();
    send();
  }
});

$("composer").addEventListener("submit", (e) => {
  e.preventDefault();
  send();
});

// ---------------------------------------------------------------- share

function inviteLink() {
  return `${location.origin}${location.pathname}#k=${encodeURIComponent(displayKey(room.key))}`;
}

function openShare(created = false) {
  if (!room) return;
  $("share-title").textContent = created ? "Room created" : "Invite people";
  $("share-sub").textContent = created
    ? "Send this key or the invite link to the people you want to chat with."
    : "Send this key or the invite link to anyone you want in the room.";
  const plate = $("plate");
  plate.replaceChildren();
  if (isStandardKey(room.key)) {
    // One span per group so a narrow screen wraps between groups, not inside them.
    const groups = room.key.match(/.{4}/g);
    groups.forEach((g, i) => plate.append(el("span", "", g + (i < groups.length - 1 ? "-" : ""))));
  } else {
    plate.textContent = room.key;
  }
  plate.classList.toggle("custom", !isStandardKey(room.key));
  const people = $("people");
  people.replaceChildren();
  if (room.sid) {
    const names = [...room.people.entries()].map(([u, n]) => (u === me.uid ? "You" : n));
    people.append(el("strong", "", "In the room now"), document.createTextNode(names.join(", ")));
  }
  $("native-share").hidden = !navigator.share;
  $("share-dialog").showModal();
}

async function copyText(text, btn, done) {
  try {
    await navigator.clipboard.writeText(text);
  } catch {
    const ta = el("textarea", "", text);
    ta.style.position = "fixed";
    ta.style.opacity = "0";
    btn.closest("dialog").append(ta);
    ta.select();
    document.execCommand("copy");
    ta.remove();
  }
  const label = btn.textContent;
  btn.textContent = done;
  setTimeout(() => (btn.textContent = label), 1600);
}

$("copy-link").addEventListener("click", (e) => copyText(inviteLink(), e.currentTarget, "Link copied"));
$("copy-key").addEventListener("click", (e) => copyText(displayKey(room.key), e.currentTarget, "Key copied"));
$("native-share").addEventListener("click", async () => {
  try {
    await navigator.share({
      title: "Join my room on Adda",
      text: `Join my chat room on Adda. Room key: ${displayKey(room.key)}`,
      url: inviteLink(),
    });
  } catch {}
});
$("share-btn").addEventListener("click", () => openShare(false));
$("empty-share").addEventListener("click", () => openShare(false));
$("presence").addEventListener("click", () => openShare(false));

// ----------------------------------------------------------------- menu

const menu = $("menu");
const menuBtn = $("menu-btn");
function setMenu(open) {
  menu.hidden = !open;
  menuBtn.setAttribute("aria-expanded", String(open));
  if (open) menu.querySelector("button").focus();
}
menuBtn.addEventListener("click", (e) => {
  e.stopPropagation();
  setMenu(menu.hidden);
});
document.addEventListener("click", (e) => {
  if (!menu.hidden && !menu.contains(e.target)) setMenu(false);
});
document.addEventListener("keydown", (e) => {
  if (e.key === "Escape" && !menu.hidden) {
    setMenu(false);
    menuBtn.focus();
  }
});

menu.addEventListener("click", async (e) => {
  const action = e.target.closest("button")?.dataset.action;
  if (!action || !room) return;
  setMenu(false);
  const r = room;

  if (action === "rename") {
    const d = $("rename-dialog");
    $("rename-input").value = r.label;
    d.returnValue = "";
    d.showModal();
    d.addEventListener(
      "close",
      () => {
        const label = $("rename-input").value.replace(/\s+/g, " ").trim().slice(0, 40);
        if (d.returnValue !== "ok" || !label || room !== r) return;
        r.label = label;
        saveRecent(r.key, { label });
        $("room-name").textContent = label;
        setTitle();
      },
      { once: true }
    );
  }

  if (action === "clear") {
    const ok = await confirmBox(
      "Clear history for everyone?",
      "This deletes every message in this room for all members. It can't be undone.",
      "Clear history"
    );
    if (ok && r.ws && r.ws.readyState === 1) r.ws.send(JSON.stringify({ t: "clear" }));
    else if (ok) toast("Not connected. Try again in a moment.");
  }

  if (action === "forget") {
    const ok = await confirmBox(
      "Leave and forget this room?",
      "This removes the room from this device. You can rejoin later with the key.",
      "Forget room"
    );
    if (!ok) return;
    recents = recents.filter((x) => x.key !== r.key);
    store.set("rooms", recents);
    showHome();
  }
});

$("back-btn").addEventListener("click", showHome);

function confirmBox(title, body, okLabel) {
  return new Promise((resolve) => {
    const d = $("confirm-dialog");
    $("confirm-title").textContent = title;
    $("confirm-body").textContent = body;
    $("confirm-ok").textContent = okLabel;
    d.returnValue = "";
    d.showModal();
    d.addEventListener("close", () => resolve(d.returnValue === "ok"), { once: true });
  });
}

// --------------------------------------------------------------- helpers

function el(tag, cls, text) {
  const n = document.createElement(tag);
  if (cls) n.className = cls;
  if (text != null) n.textContent = text;
  return n;
}

function linkify(node, text) {
  const re = /\bhttps?:\/\/[^\s<>"']+/gi;
  let last = 0;
  for (const match of text.matchAll(re)) {
    let url = match[0].replace(/[.,;:!?)\]]+$/, "");
    const start = match.index;
    if (start > last) node.append(text.slice(last, start));
    const a = el("a", "", url);
    a.href = url;
    a.target = "_blank";
    a.rel = "noopener noreferrer nofollow";
    node.append(a);
    last = start + url.length;
  }
  if (last < text.length) node.append(text.slice(last));
}

const NAME_HUES = [160, 20, 280, 205, 340, 95, 45, 240, 0, 185];
function hueFor(uid) {
  let h = 0;
  for (const c of uid) h = (h * 31 + c.charCodeAt(0)) >>> 0;
  return String(NAME_HUES[h % NAME_HUES.length]);
}

function fmtTime(d) {
  return d.toLocaleTimeString(undefined, { hour: "numeric", minute: "2-digit" });
}

function dayLabel(d) {
  const today = new Date();
  const y = new Date(today);
  y.setDate(today.getDate() - 1);
  if (d.toDateString() === today.toDateString()) return "Today";
  if (d.toDateString() === y.toDateString()) return "Yesterday";
  return d.toLocaleDateString(undefined, {
    weekday: "short",
    day: "numeric",
    month: "short",
    year: d.getFullYear() === today.getFullYear() ? undefined : "numeric",
  });
}

function relTime(ts) {
  const s = Math.round((Date.now() - ts) / 1000);
  const rtf = new Intl.RelativeTimeFormat(undefined, { numeric: "auto" });
  if (s < 60) return "just now";
  if (s < 3600) return rtf.format(-Math.round(s / 60), "minute");
  if (s < 86400) return rtf.format(-Math.round(s / 3600), "hour");
  return rtf.format(-Math.round(s / 86400), "day");
}

const scroller = $("scroller");
function nearBottom() {
  return scroller.scrollHeight - scroller.scrollTop - scroller.clientHeight < 140;
}
function scrollToBottom() {
  scroller.scrollTop = scroller.scrollHeight;
}

let toastTimer = 0;
function toast(msg) {
  const t = $("toast");
  t.textContent = msg;
  t.classList.add("show");
  clearTimeout(toastTimer);
  toastTimer = setTimeout(() => t.classList.remove("show"), 2600);
}

function setTitle() {
  if (!room) return;
  document.title = (room.unread ? `(${room.unread}) ` : "") + `${room.label} – Adda`;
}

document.addEventListener("visibilitychange", () => {
  if (document.hidden || !room) return;
  room.unread = 0;
  setTitle();
  // Phones often drop sockets in the background; reconnect right away.
  if (room.aes && (!room.ws || room.ws.readyState > 1)) {
    room.retry = 0;
    connect(room);
  }
});
window.addEventListener("online", () => {
  if (room && room.aes && (!room.ws || room.ws.readyState > 1)) {
    room.retry = 0;
    connect(room);
  }
});

// ------------------------------------------------------------------ init

function keyFromHash() {
  const m = location.hash.match(/^#k=(.+)$/);
  return m ? normalizeKey(safeDecode(m[1])) : "";
}

$("create-btn").addEventListener("click", () => {
  homeError("");
  if (!takeName()) return;
  openRoom(generateKey(), { created: true });
});

$("home-form").addEventListener("submit", (e) => {
  e.preventDefault();
  homeError("");
  if (!takeName()) return;
  const key = normalizeKey($("key-input").value);
  if (!key) return homeError("Enter a room key to join.", $("key-input"));
  if (!isStandardKey(key) && key.length < 8) {
    return homeError("That key is too short. Room keys have 20 characters.", $("key-input"));
  }
  $("invite-note").hidden = true;
  $("key-input").value = "";
  openRoom(key);
});

window.addEventListener("hashchange", () => {
  const k = keyFromHash();
  if (k && (!room || room.key !== k) && me.name) openRoom(k);
});

(function init() {
  const src = document.querySelector('meta[name="adda-source"]')?.content;
  if (src) {
    $("source-link").href = src;
    $("source-link").hidden = false;
  }
  $("name-input").value = me.name;

  if (!window.isSecureContext || !crypto.subtle) {
    showHome();
    homeError("This page must be opened over https to encrypt messages.");
    $("create-btn").disabled = true;
    $("join-btn").disabled = true;
    return;
  }

  const k = keyFromHash();
  if (k && me.name) return openRoom(k);
  showHome();
  if (k) {
    $("key-input").value = displayKey(k);
    $("invite-note").hidden = false;
    $("name-input").focus();
  }
})();
