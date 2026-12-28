// Guts & Blackpowder server (Node.js 18+, no npm dependencies).
//
// Environment variables:
//   DISCORD_CLIENT_ID       Discord application ID
//   DISCORD_CLIENT_SECRET   Discord application secret (never sent to the browser)
//   BLOXLINK_API_KEY        Bloxlink API key (server-side only)
//   PUBLIC_URL              Public address of this site, e.g. https://guts.example.com
//                           (defaults to http://localhost:PORT). Must match the Discord redirect URI.
//   GUILD_ID                Optional. Your Discord server ID, for server-scoped Bloxlink lookups.
//   SESSION_SECRET          Recommended. Signs the login session cookie. If unset, a random one is
//                           generated on start, so everyone must verify again after a restart.
//   SUPABASE_URL            Recommended on Render. Your Supabase project URL, e.g. https://xyz.supabase.co
//   SUPABASE_SERVICE_KEY    Recommended on Render. Supabase service_role key. Server-only, never in public/.
//                           If both Supabase settings are set, registrations are saved there instead of recruits.json.
//   DATA_DIR                Optional. Where recruits.json is saved when Supabase is not set (default ./data).
//   PORT                    Optional. Defaults to 3000.
//   ADMIN_USERNAMES         Optional. Comma-separated Discord usernames allowed into /admin.
//                           Defaults to the organizer list in this file.
//
// Discord redirect URI to register: <PUBLIC_URL>/auth/discord/callback

const http = require("http");
const fs = require("fs");
const path = require("path");
const crypto = require("crypto");
const { findCountry } = require("./countries");

const PORT = process.env.PORT || 3000;
const PUBLIC_URL = (process.env.PUBLIC_URL || `http://localhost:${PORT}`).replace(/\/+$/, "");
const SECURE = PUBLIC_URL.startsWith("https://");
const REDIRECT_URI = `${PUBLIC_URL}/auth/discord/callback`;

const DISCORD_CLIENT_ID = process.env.DISCORD_CLIENT_ID;
const DISCORD_CLIENT_SECRET = process.env.DISCORD_CLIENT_SECRET;
const BLOXLINK_API_KEY = process.env.BLOXLINK_API_KEY;
const GUILD_ID = process.env.GUILD_ID;
const SESSION_SECRET = process.env.SESSION_SECRET || crypto.randomBytes(32).toString("hex");
const SUPABASE_URL = (process.env.SUPABASE_URL || "").replace(/\/+$/, "");
const SUPABASE_KEY = process.env.SUPABASE_SERVICE_KEY;
const USE_SUPABASE = !!(SUPABASE_URL && SUPABASE_KEY);

const PUBLIC_DIR = path.join(__dirname, "public");
const DATA_FILE = path.join(process.env.DATA_DIR || path.join(__dirname, "data"), "recruits.json");
const EXPERIENCE_LEVELS = ["Beginner", "Intermediate", "Veteran"];
const SESSION_SECONDS = 30 * 60;
const MAX_BODY_BYTES = 64 * 1024;

const MIME = {
  ".html": "text/html; charset=utf-8",
  ".png": "image/png",
  ".jpg": "image/jpeg",
  ".css": "text/css; charset=utf-8",
  ".js": "application/javascript; charset=utf-8",
};

// Errors whose message is safe to show the user
class PublicError extends Error {
  constructor(message, status = 400) {
    super(message);
    this.status = status;
  }
}

// ---------- helpers ----------

function sendJson(res, status, body) {
  res.writeHead(status, { "Content-Type": "application/json; charset=utf-8", "Cache-Control": "no-store" });
  res.end(JSON.stringify(body));
}

function sendFile(res, filePath) {
  fs.readFile(filePath, (err, data) => {
    if (err) {
      res.writeHead(404, { "Content-Type": "text/plain; charset=utf-8" });
      return res.end("Not found");
    }
    res.writeHead(200, {
      "Content-Type": MIME[path.extname(filePath)] || "application/octet-stream",
      "Cache-Control": "no-cache",
    });
    res.end(data);
  });
}

function redirect(res, location) {
  res.writeHead(302, { Location: location, "Cache-Control": "no-store" });
  res.end();
}

function parseCookies(req) {
  const out = {};
  (req.headers.cookie || "").split(";").forEach((part) => {
    const i = part.indexOf("=");
    if (i > 0) out[part.slice(0, i).trim()] = decodeURIComponent(part.slice(i + 1).trim());
  });
  return out;
}

function addCookie(res, name, value, maxAge) {
  const parts = [`${name}=${encodeURIComponent(value)}`, "Path=/", "HttpOnly", "SameSite=Lax", `Max-Age=${maxAge}`];
  if (SECURE) parts.push("Secure");
  const prev = res.getHeader("Set-Cookie") || [];
  res.setHeader("Set-Cookie", [...(Array.isArray(prev) ? prev : [prev]), parts.join("; ")]);
}

function safeEqual(a, b) {
  const x = Buffer.from(a || "");
  const y = Buffer.from(b || "");
  return x.length === y.length && crypto.timingSafeEqual(x, y);
}

function readBody(req) {
  return new Promise((resolve, reject) => {
    const chunks = [];
    let size = 0;
    req.on("data", (chunk) => {
      size += chunk.length;
      if (size > MAX_BODY_BYTES) {
        req.destroy();
        return reject(new PublicError("That form is too large.", 413));
      }
      chunks.push(chunk);
    });
    req.on("end", () => {
      try {
        resolve(JSON.parse(Buffer.concat(chunks).toString("utf8") || "{}"));
      } catch {
        reject(new PublicError("Something was wrong with the form data. Please refresh and try again.", 400));
      }
    });
    req.on("error", reject);
  });
}

// Short-lived cookie so /verification can show a login error.
function storeResult(res, result) {
  addCookie(res, "gb_result", Buffer.from(JSON.stringify(result)).toString("base64url"), 120);
}

// ---------- signed session (set after Discord + Roblox verification) ----------

function signSession(data) {
  const body = Buffer.from(JSON.stringify(data)).toString("base64url");
  const sig = crypto.createHmac("sha256", SESSION_SECRET).update(body).digest("base64url");
  return `${body}.${sig}`;
}

function readSession(req) {
  const raw = parseCookies(req).gb_session;
  if (!raw || !raw.includes(".")) return null;
  const [body, sig] = raw.split(".");
  const expected = crypto.createHmac("sha256", SESSION_SECRET).update(body).digest("base64url");
  if (!safeEqual(sig, expected)) return null;
  try {
    return JSON.parse(Buffer.from(body, "base64url").toString("utf8"));
  } catch {
    return null;
  }
}

// ---------- Discord + Bloxlink (login) ----------

// Exchanges a Discord OAuth code and returns the Discord user (identify scope)
async function discordUserFromCode(code) {
  // 1. Exchange the code for a token (needs the client secret, so this stays on the server)
  const tokenRes = await fetch("https://discord.com/api/oauth2/token", {
    method: "POST",
    headers: { "Content-Type": "application/x-www-form-urlencoded" },
    body: new URLSearchParams({
      client_id: DISCORD_CLIENT_ID,
      client_secret: DISCORD_CLIENT_SECRET,
      grant_type: "authorization_code",
      code,
      redirect_uri: REDIRECT_URI,
    }),
  });
  if (!tokenRes.ok) throw new PublicError("Discord login failed. Please try again.");
  const { access_token } = await tokenRes.json();

  // 2. Read the Discord user (identify scope)
  const userRes = await fetch("https://discord.com/api/users/@me", {
    headers: { Authorization: `Bearer ${access_token}` },
  });
  if (!userRes.ok) throw new PublicError("Could not read your Discord profile. Please try again.");
  return userRes.json();
}

async function verifyAccount(code) {
  const user = await discordUserFromCode(code);

  // 3. Bloxlink: Discord ID -> Roblox ID
  const bloxUrl = GUILD_ID
    ? `https://api.blox.link/v4/public/guilds/${GUILD_ID}/discord-to-roblox/${user.id}`
    : `https://api.blox.link/v4/public/discord-to-roblox/${user.id}`;
  const notLinked = new PublicError(
    "No Roblox account is linked to this Discord account. Run /verify in Discord, then try again."
  );

  const bloxRes = await fetch(bloxUrl, { headers: { Authorization: BLOXLINK_API_KEY } });
  if (bloxRes.status === 404) throw notLinked;
  if (!bloxRes.ok) throw new PublicError("Bloxlink lookup failed. Please try again later.", 502);
  const blox = await bloxRes.json();
  const robloxId = blox.robloxID ?? blox.robloxId;
  if (!robloxId) throw notLinked;

  // 4. Roblox ID -> Roblox username (public endpoint, no key needed)
  const rbxRes = await fetch(`https://users.roblox.com/v1/users/${robloxId}`);
  if (!rbxRes.ok) throw new PublicError("Could not read the Roblox profile. Please try again.", 502);
  const rbx = await rbxRes.json();

  return {
    discord: user.global_name || user.username,
    discordId: String(user.id),
    roblox: rbx.name,
    robloxId: String(robloxId),
    username: user.username,
    avatar: user.avatar || null,
  };
}

// ---------- Discord + Bloxlink (teammates) ----------

async function checkTeamMember(username) {
  // Does this Roblox username exist?
  const idRes = await fetch("https://users.roblox.com/v1/usernames/users", {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify({ usernames: [username], excludeBannedUsers: false }),
  });
  if (!idRes.ok) throw new PublicError("Could not check Roblox usernames right now. Please try again.", 502);
  const { data = [] } = await idRes.json();
  const match = data.find((u) => u.requestedUsername?.toLowerCase() === username.toLowerCase());
  if (!match) throw new PublicError(`"${username}" is not a Roblox username. Use the Roblox name, not Discord.`);

  // Bloxlink: Roblox ID -> Discord ID
  const robloxId = String(match.id);
  const blox = await fetch(`https://api.blox.link/v4/public/roblox-to-discord/${robloxId}`, {
    headers: { Authorization: BLOXLINK_API_KEY },
  });
  // A real Roblox user with no Discord link is a warning, not a blocker.
  const notLinkedWarning = `${match.name} isn't linked to Discord on Bloxlink, so we can't match them automatically. You can still register.`;
  let discordId = null;
  let warning = null;
  if (blox.status === 404) {
    warning = notLinkedWarning;
  } else if (!blox.ok) {
    warning = `We couldn't check ${match.name}'s Discord link right now. You can still register.`;
  } else {
    const info = await blox.json();
    const discordIds = info.discordIDs || (info.discordID ? [info.discordID] : []);
    if (discordIds.length) discordId = String(discordIds[0]);
    else warning = notLinkedWarning;
  }

  return { username: match.name, robloxId, discordId, warning };
}

// ---------- country -> timezones (bundled in countries.js, no external API) ----------

async function lookupTimezones(query) {
  const country = findCountry(query);
  if (!country) throw new PublicError("Country not found. Check the spelling, then press Enter.", 404);
  return { country: country.name, timezones: country.zones };
}

// ---------- recruit storage (saved to recruits.json) ----------

let storeQueue = Promise.resolve();

// Supabase table "recruits" (see setup notes): id, roblox_id (unique), submitted_at, data (jsonb)
// New secret keys (sb_secret_...) go in the apikey header only. Older JWT-style keys also go in Authorization.
function supabaseHeaders(extra = {}) {
  const headers = { apikey: SUPABASE_KEY, ...extra };
  if (!SUPABASE_KEY.startsWith("sb_")) headers.Authorization = `Bearer ${SUPABASE_KEY}`;
  return headers;
}

async function readRecruits() {
  if (USE_SUPABASE) {
    const res = await fetch(`${SUPABASE_URL}/rest/v1/recruits?select=data&order=submitted_at.asc`, {
      headers: supabaseHeaders(),
      signal: AbortSignal.timeout(10000),
    });
    if (!res.ok) throw new Error(`Supabase read failed: ${res.status} ${await res.text()}`);
    return (await res.json()).map((row) => row.data);
  }
  try {
    return JSON.parse(await fs.promises.readFile(DATA_FILE, "utf8"));
  } catch (err) {
    if (err.code === "ENOENT") return [];
    throw err;
  }
}

async function addRecruit(entry) {
  if (USE_SUPABASE) {
    const res = await fetch(`${SUPABASE_URL}/rest/v1/recruits`, {
      method: "POST",
      headers: supabaseHeaders({ "Content-Type": "application/json", Prefer: "return=minimal" }),
      body: JSON.stringify({
        id: entry.id,
        roblox_id: entry.robloxId,
        submitted_at: entry.submittedAt,
        data: entry,
      }),
      signal: AbortSignal.timeout(10000),
    });
    // The unique roblox_id column rejects a second registration for the same account
    if (res.status === 409) throw new PublicError("You're already registered for this event.", 409);
    if (!res.ok) throw new Error(`Supabase write failed: ${res.status} ${await res.text()}`);
    return;
  }
  const job = storeQueue.then(async () => {
    const list = await readRecruits();
    if (list.some((r) => r.robloxId === entry.robloxId)) {
      throw new PublicError("You're already registered for this event.", 409);
    }
    list.push(entry);
    await fs.promises.mkdir(path.dirname(DATA_FILE), { recursive: true });
    const tmp = `${DATA_FILE}.tmp`;
    await fs.promises.writeFile(tmp, JSON.stringify(list, null, 2));
    await fs.promises.rename(tmp, DATA_FILE);
  });
  storeQueue = job.catch(() => {});
  return job;
}

// ---------- route handlers ----------

// flow: null for verification, "admin" for the admin log sign-in
function sendToDiscord(res, flow) {
  if (!DISCORD_CLIENT_ID || !DISCORD_CLIENT_SECRET || !BLOXLINK_API_KEY) {
    console.error("Missing DISCORD_CLIENT_ID, DISCORD_CLIENT_SECRET or BLOXLINK_API_KEY");
    return sendJson(res, 500, { error: "Sign-in is not configured yet." });
  }
  const state = crypto.randomBytes(24).toString("base64url");
  addCookie(res, "gb_state", state, 600);
  addCookie(res, "gb_flow", flow || "", flow ? 600 : 0);

  const params = new URLSearchParams({
    client_id: DISCORD_CLIENT_ID,
    redirect_uri: REDIRECT_URI,
    response_type: "code",
    scope: "identify",
    state,
  });
  redirect(res, `https://discord.com/oauth2/authorize?${params.toString()}`);
}

function handleDiscordStart(req, res) {
  return sendToDiscord(res, null);
}

async function handleDiscordCallback(req, res, url) {
  const cookies = parseCookies(req);
  const expectedState = cookies.gb_state;
  const isAdminFlow = cookies.gb_flow === "admin";
  addCookie(res, "gb_state", "", 0); // one-time use
  addCookie(res, "gb_flow", "", 0);

  if (isAdminFlow) return handleAdminCallback(res, url, expectedState);

  if (url.searchParams.get("error")) {
    storeResult(res, { ok: false, error: "Discord login was cancelled." });
    return redirect(res, "/verification");
  }

  const code = url.searchParams.get("code");
  const state = url.searchParams.get("state");
  if (!code || !state || !expectedState || !safeEqual(state, expectedState)) {
    storeResult(res, { ok: false, error: "This login link has expired. Please press the button again." });
    return redirect(res, "/verification");
  }

  try {
    const identity = await verifyAccount(code);
    addCookie(res, "gb_session", signSession(identity), SESSION_SECONDS);
    return redirect(res, "/form");
  } catch (err) {
    if (!(err instanceof PublicError)) console.error("Verification failed:", err);
    const message = err instanceof PublicError ? err.message : "Something went wrong. Please try again.";
    storeResult(res, { ok: false, error: message });
    return redirect(res, "/verification");
  }
}

function handleVerifyResult(req, res) {
  const raw = parseCookies(req).gb_result;
  addCookie(res, "gb_result", "", 0); // show once
  if (!raw) return sendJson(res, 200, { ok: null });
  try {
    return sendJson(res, 200, JSON.parse(Buffer.from(raw, "base64url").toString("utf8")));
  } catch {
    return sendJson(res, 200, { ok: null });
  }
}

function handleSession(req, res) {
  const s = readSession(req);
  if (!s) return sendJson(res, 401, { error: "Verify your accounts first." });
  return sendJson(res, 200, { discord: s.discord, roblox: s.roblox });
}

async function handleTimezones(req, res, url) {
  const query = (url.searchParams.get("country") || "").trim().slice(0, 80);
  if (!query) return sendJson(res, 400, { error: "Enter your country first." });
  try {
    return sendJson(res, 200, await lookupTimezones(query));
  } catch (err) {
    if (!(err instanceof PublicError)) console.error("Timezone lookup failed:", err);
    return sendJson(res, err instanceof PublicError ? err.status : 502, {
      error: err instanceof PublicError ? err.message : "Could not load timezones.",
    });
  }
}

async function handleRegister(req, res) {
  const session = readSession(req);
  if (!session) return sendJson(res, 401, { ok: false, error: "Verify your accounts first." });

  const body = await readBody(req);
  const errors = {};
  const warnings = {};

  // Experience: at least one known level
  const experience = Array.isArray(body.experience)
    ? [...new Set(body.experience)].filter((x) => EXPERIENCE_LEVELS.includes(x))
    : [];
  if (!experience.length) errors.experience = "Choose at least one experience level.";

  // Country: re-checked on the server, and its timezone list is fetched again
  const countryQuery = String(body.country || "").trim().slice(0, 80);
  let country = null;
  if (!countryQuery) {
    errors.country = "Enter your country and press Enter.";
  } else {
    try {
      country = await lookupTimezones(countryQuery);
    } catch (err) {
      errors.country = err instanceof PublicError ? err.message : "Could not check your country. Please try again.";
    }
  }

  // Timezone: must be one of that country's options
  const timezone = String(body.timezone || "");
  if (country && !country.timezones.includes(timezone)) {
    errors.timezone = "Choose a timezone from the list.";
  }

  if (body.confirmed !== true) errors.general = "Tick the declaration before registering.";

  // Preferred team: up to three Roblox usernames, each checked on Roblox and Bloxlink
  const teamInputs = Array.isArray(body.team)
    ? body.team.slice(0, 3).map((t) => String(t || "").trim())
    : [];
  const seen = new Set([session.roblox.toLowerCase()]);
  const team = [];
  for (let i = 0; i < teamInputs.length; i++) {
    const name = teamInputs[i];
    if (!name) continue;
    if (!/^[A-Za-z0-9_]{3,20}$/.test(name)) {
      errors[`team${i}`] = "Roblox usernames are 3 to 20 letters, numbers or underscores.";
      continue;
    }
    if (seen.has(name.toLowerCase())) {
      errors[`team${i}`] = "That's a duplicate, or it's your own username.";
      continue;
    }
    seen.add(name.toLowerCase());
    try {
      const member = await checkTeamMember(name);
      team.push({ username: member.username, robloxId: member.robloxId, discordId: member.discordId });
      if (member.warning) warnings[`team${i}`] = member.warning;
    } catch (err) {
      errors[`team${i}`] = err instanceof PublicError ? err.message : "Could not check this username. Please try again.";
    }
  }

  if (Object.keys(errors).length) return sendJson(res, 422, { ok: false, errors });

  await addRecruit({
    id: crypto.randomUUID(),
    submittedAt: new Date().toISOString(),
    discord: session.discord,
    discordId: session.discordId,
    roblox: session.roblox,
    robloxId: session.robloxId,
    username: session.username || null,
    avatar: session.avatar || null,
    experience,
    country: country.country,
    timezone,
    team,
  });
  return sendJson(res, 200, { ok: true, warnings: Object.values(warnings) });
}

// ---------- admin team log ----------

const ADMIN_SECONDS = 2 * 60 * 60;
const TEAM_PAGE_SIZE = 4;
const ADMIN_USERNAMES = new Set(
  (process.env.ADMIN_USERNAMES || "primo29999,sebb1978100,mattoo3842,ldonothavesocialanxietyy")
    .split(",")
    .map((s) => s.trim().toLowerCase())
    .filter(Boolean)
);

function isAdminUsername(name) {
  return !!name && ADMIN_USERNAMES.has(String(name).toLowerCase());
}

// Checks the signed gb_admin cookie. The username list is checked on every request.
function readAdmin(req) {
  const raw = parseCookies(req).gb_admin;
  if (!raw || !raw.includes(".")) return null;
  const [body, sig] = raw.split(".");
  const expected = crypto.createHmac("sha256", SESSION_SECRET).update(body).digest("base64url");
  if (!safeEqual(sig, expected)) return null;
  try {
    const data = JSON.parse(Buffer.from(body, "base64url").toString("utf8"));
    if (data.typ !== "admin" || !(data.exp > Date.now()) || !isAdminUsername(data.username)) return null;
    return data;
  } catch {
    return null;
  }
}

function requireAdmin(req, res) {
  const admin = readAdmin(req);
  if (!admin) {
    sendJson(res, 401, { error: "Sign in with an admin Discord account." });
    return null;
  }
  return admin;
}

async function handleAdminCallback(res, url, expectedState) {
  const code = url.searchParams.get("code");
  const state = url.searchParams.get("state");
  if (url.searchParams.get("error") || !code || !state || !expectedState || !safeEqual(state, expectedState)) {
    return redirect(res, "/admin?denied=1");
  }
  try {
    const user = await discordUserFromCode(code);
    if (!isAdminUsername(user.username)) return redirect(res, "/admin?denied=1");
    addCookie(
      res,
      "gb_admin",
      signSession({ typ: "admin", username: user.username, exp: Date.now() + ADMIN_SECONDS * 1000 }),
      ADMIN_SECONDS
    );
    return redirect(res, "/admin");
  } catch (err) {
    if (!(err instanceof PublicError)) console.error("Admin login failed:", err);
    return redirect(res, "/admin?denied=1");
  }
}

// Discord avatar URL. Members with no custom avatar get Discord's default one.
function discordImage(discordId, avatar) {
  if (!discordId) return null;
  if (avatar) return `https://cdn.discordapp.com/avatars/${discordId}/${avatar}.png?size=256`;
  let index = 0;
  try {
    index = Number((BigInt(discordId) >> 22n) % 6n);
  } catch {
    index = 0;
  }
  return `https://cdn.discordapp.com/embed/avatars/${index}.png`;
}

// Roblox headshot, used for teammates who have not registered (no Discord avatar available).
const headshotCache = new Map();
const HEADSHOT_TTL_MS = 60 * 60 * 1000;

async function robloxHeadshot(robloxId) {
  const hit = headshotCache.get(robloxId);
  if (hit && hit.until > Date.now()) return hit.url;
  try {
    const res = await fetch(
      `https://thumbnails.roblox.com/v1/users/avatar-headshot?userIds=${encodeURIComponent(robloxId)}&size=150x150&format=Png&isCircular=false`,
      { signal: AbortSignal.timeout(5000) }
    );
    if (!res.ok) return null;
    const body = await res.json();
    const url = body.data?.[0]?.imageUrl || null;
    if (url) headshotCache.set(robloxId, { url, until: Date.now() + HEADSHOT_TTL_MS });
    return url;
  } catch {
    return null;
  }
}

// Groups registrations into teams. A team is the set of Roblox IDs a registrant listed
// (themselves plus teammates). Serial numbers follow each team's first registration.
// A member is confirmed when their own list matches the team; a team is confirmed when all its members are.
function buildTeamIndex(recruits) {
  const sorted = [...recruits].sort((a, b) => String(a.submittedAt).localeCompare(String(b.submittedAt)));
  const byId = new Map();
  const nameById = new Map();
  for (const r of sorted) {
    byId.set(String(r.robloxId), r);
    nameById.set(String(r.robloxId), r.roblox);
  }
  for (const r of sorted) {
    for (const t of r.team || []) {
      if (!nameById.has(String(t.robloxId))) nameById.set(String(t.robloxId), t.username);
    }
  }

  const keyOf = (r) =>
    [...new Set([String(r.robloxId), ...(r.team || []).map((t) => String(t.robloxId))])].sort().join(",");

  const teams = new Map();
  for (const r of sorted) {
    const key = keyOf(r);
    if (!teams.has(key)) teams.set(key, { key, ids: key.split(",") });
  }

  return [...teams.values()].map((t, i) => {
    const members = t.ids.map((id) => {
      const rec = byId.get(id);
      return {
        robloxId: id,
        roblox: rec ? rec.roblox : nameById.get(id) || id,
        username: rec ? rec.username || null : null,
        discordId: rec ? rec.discordId : null,
        avatar: rec ? rec.avatar || null : null,
        discord: rec ? rec.discord : null,
        registered: !!rec,
        confirmed: !!rec && keyOf(rec) === t.key,
        verified: !!rec,
        submittedAt: rec ? rec.submittedAt : null,
      };
    });
    return { serial: i + 1, confirmed: members.every((m) => m.confirmed), members };
  });
}

async function handleAdminTeams(req, res, url) {
  if (!requireAdmin(req, res)) return;
  const cards = buildTeamIndex(await readRecruits());
  const pages = Math.max(1, Math.ceil(cards.length / TEAM_PAGE_SIZE));
  const requested = parseInt(url.searchParams.get("page") || "1", 10);
  const page = Math.min(pages, Math.max(1, Number.isFinite(requested) ? requested : 1));
  const slice = cards.slice((page - 1) * TEAM_PAGE_SIZE, page * TEAM_PAGE_SIZE);

  const teams = await Promise.all(
    slice.map(async (team) => ({
      serial: team.serial,
      confirmed: team.confirmed,
      members: await Promise.all(
        team.members.map(async (m) => ({
          robloxId: m.robloxId,
          roblox: m.roblox,
          username: m.username,
          discord: m.discord,
          registered: m.registered,
          confirmed: m.confirmed,
          verified: m.verified,
          submittedAt: m.submittedAt,
          image: m.registered ? discordImage(m.discordId, m.avatar) : await robloxHeadshot(m.robloxId),
        }))
      ),
    }))
  );
  return sendJson(res, 200, { page, pages, total: cards.length, teams });
}

async function handleAdminRecruit(req, res, url) {
  if (!requireAdmin(req, res)) return;
  const id = String(url.searchParams.get("roblox") || "");
  if (!/^\d{1,20}$/.test(id)) return sendJson(res, 400, { error: "Unknown team member." });

  const recruits = await readRecruits();
  const r = recruits.find((x) => String(x.robloxId) === id);
  if (!r) {
    const listed = recruits.flatMap((x) => x.team || []).find((t) => String(t.robloxId) === id);
    return sendJson(res, 200, { registered: false, robloxId: id, roblox: listed ? listed.username : id });
  }
  return sendJson(res, 200, {
    registered: true,
    robloxId: String(r.robloxId),
    roblox: r.roblox,
    record: {
      submittedAt: r.submittedAt,
      username: r.username || null,
      discord: r.discord,
      discordId: r.discordId,
      roblox: r.roblox,
      robloxId: r.robloxId,
      experience: r.experience,
      country: r.country,
      timezone: r.timezone,
      team: r.team || [],
    },
  });
}

// ---------- server ----------

const server = http.createServer(async (req, res) => {
  try {
    const url = new URL(req.url, PUBLIC_URL);
    const pathname = url.pathname.replace(/\/+$/, "") || "/";

    if (req.method === "POST" && pathname === "/api/form/register") return await handleRegister(req, res);
    // HEAD is allowed so uptime monitors (which send HEAD) get a normal answer
    if (req.method !== "GET" && req.method !== "HEAD") return sendJson(res, 405, { error: "Method not allowed" });

    if (pathname === "/") return redirect(res, "/verification");
    if (pathname === "/healthz") {
      res.writeHead(200, { "Content-Type": "text/plain; charset=utf-8", "Cache-Control": "no-store" });
      return res.end("ok");
    }
    if (pathname === "/verification") return sendFile(res, path.join(PUBLIC_DIR, "verification.html"));
    if (pathname === "/form") return sendFile(res, path.join(PUBLIC_DIR, "form.html"));
    if (pathname === "/admin") return sendFile(res, path.join(PUBLIC_DIR, "admin.html"));
    if (pathname === "/admin/logout") {
      addCookie(res, "gb_admin", "", 0);
      return redirect(res, "/admin");
    }

    if (pathname === "/auth/discord") return handleDiscordStart(req, res);
    if (pathname === "/auth/discord/admin") return sendToDiscord(res, "admin");
    if (pathname === "/auth/discord/callback") return await handleDiscordCallback(req, res, url);
    if (pathname === "/api/verify/result") return handleVerifyResult(req, res);

    if (pathname === "/api/form/session") return handleSession(req, res);
    if (pathname === "/api/form/timezones") return await handleTimezones(req, res, url);

    if (pathname === "/api/admin/session") {
      const admin = requireAdmin(req, res);
      if (admin) sendJson(res, 200, { username: admin.username });
      return;
    }
    if (pathname === "/api/admin/teams") return await handleAdminTeams(req, res, url);
    if (pathname === "/api/admin/recruit") return await handleAdminRecruit(req, res, url);

    if (pathname.startsWith("/assets/")) {
      const assetsDir = path.join(PUBLIC_DIR, "assets");
      const safe = path.normalize(path.join(PUBLIC_DIR, pathname));
      if (!safe.startsWith(assetsDir + path.sep)) {
        res.writeHead(403);
        return res.end("Forbidden");
      }
      return sendFile(res, safe);
    }

    res.writeHead(404, { "Content-Type": "text/plain; charset=utf-8" });
    res.end("Not found");
  } catch (err) {
    if (err instanceof PublicError) return sendJson(res, err.status, { ok: false, error: err.message });
    console.error(err);
    if (!res.headersSent) sendJson(res, 500, { ok: false, error: "Server error. Please try again." });
  }
});

server.listen(PORT, () => {
  console.log(`Guts & Blackpowder running at ${PUBLIC_URL}/verification`);
});
