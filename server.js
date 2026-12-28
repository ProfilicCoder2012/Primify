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
//   SUPABASE_SERVICE_KEY    Recommended on Render. Supabase secret key (sb_secret_...). Server-only, never in public/.
//                           If both Supabase settings are set, team data is saved there instead of local files.
//   DATA_DIR                Optional. Local folder for state.json when Supabase is not set (default ./data).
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
const DATA_DIR = process.env.DATA_DIR || path.join(__dirname, "data");
const STATE_FILE = path.join(DATA_DIR, "state.json");
const LEGACY_FILE = path.join(DATA_DIR, "recruits.json"); // old format, read once for migration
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

// ---------- team state (players + teams) ----------
//
// One document holds everything:
//   players: { [robloxId]: { robloxId, roblox, registered, discordId, discord, username, avatar,
//                            experience, country, timezone, submittedAt, picks: [robloxId], teamId } }
//   teams:   [ { id, serial, slots: [robloxId | null, ...], createdAt } ]
//
// A player listed as a teammate but not yet registered is a placeholder (registered: false).
// When they register, their placeholder is filled in place. No second log is created.
// Storage: Supabase table "app_state" (key text primary key, value jsonb), or state.json locally.
// The old "recruits" table/file is read once, the first time the new state is created.

const STATE_KEY = "main";
let stateQueue = Promise.resolve();

// New secret keys (sb_secret_...) go in the apikey header only. Older JWT-style keys also go in Authorization.
function supabaseHeaders(extra = {}) {
  const headers = { apikey: SUPABASE_KEY, ...extra };
  if (!SUPABASE_KEY.startsWith("sb_")) headers.Authorization = `Bearer ${SUPABASE_KEY}`;
  return headers;
}

async function loadStateRaw() {
  if (USE_SUPABASE) {
    const res = await fetch(`${SUPABASE_URL}/rest/v1/app_state?select=value&key=eq.${STATE_KEY}`, {
      headers: supabaseHeaders(),
      signal: AbortSignal.timeout(10000),
    });
    if (!res.ok) throw new Error(`Supabase state read failed: ${res.status} ${await res.text()}`);
    const rows = await res.json();
    return rows[0]?.value || null;
  }
  try {
    return JSON.parse(await fs.promises.readFile(STATE_FILE, "utf8"));
  } catch (err) {
    if (err.code === "ENOENT") return null;
    throw err;
  }
}

async function saveState(state) {
  if (USE_SUPABASE) {
    const res = await fetch(`${SUPABASE_URL}/rest/v1/app_state?on_conflict=key`, {
      method: "POST",
      headers: supabaseHeaders({ "Content-Type": "application/json", Prefer: "resolution=merge-duplicates,return=minimal" }),
      body: JSON.stringify({ key: STATE_KEY, value: state }),
      signal: AbortSignal.timeout(10000),
    });
    if (!res.ok) throw new Error(`Supabase state write failed: ${res.status} ${await res.text()}`);
    return;
  }
  await fs.promises.mkdir(DATA_DIR, { recursive: true });
  const tmp = `${STATE_FILE}.tmp`;
  await fs.promises.writeFile(tmp, JSON.stringify(state, null, 2));
  await fs.promises.rename(tmp, STATE_FILE);
}

// Old registrations, read only for the one-time migration
async function loadLegacyRecords() {
  if (USE_SUPABASE) {
    const res = await fetch(`${SUPABASE_URL}/rest/v1/recruits?select=data&order=submitted_at.asc`, {
      headers: supabaseHeaders(),
      signal: AbortSignal.timeout(10000),
    });
    if (res.status === 404) return [];
    if (!res.ok) throw new Error(`Supabase legacy read failed: ${res.status} ${await res.text()}`);
    return (await res.json()).map((row) => row.data);
  }
  try {
    return JSON.parse(await fs.promises.readFile(LEGACY_FILE, "utf8"));
  } catch (err) {
    if (err.code === "ENOENT") return [];
    throw err;
  }
}

function emptyState() {
  return { players: {}, teams: [] };
}

function findTeam(state, teamId) {
  return state.teams.find((t) => t.id === teamId) || null;
}

function ensurePlayer(state, robloxId, name, discordId) {
  const id = String(robloxId);
  if (!state.players[id]) {
    state.players[id] = {
      robloxId: id,
      roblox: name || id,
      registered: false,
      discordId: discordId || null,
      discord: null,
      username: null,
      avatar: null,
      experience: [],
      country: null,
      timezone: null,
      submittedAt: null,
      picks: [],
      teamId: null,
    };
  } else if (!state.players[id].discordId && discordId) {
    state.players[id].discordId = discordId;
  }
  return state.players[id];
}

const TEAM_SIZE = 4;

// Every team always has TEAM_SIZE slots. Unfilled ones are null (shown as "?").
function padSlots(team) {
  const slots = [...team.slots];
  while (slots.length < TEAM_SIZE) slots.push(null);
  team.slots = slots;
}

function createTeam(state, ids) {
  const serial = state.teams.reduce((max, t) => Math.max(max, t.serial), 0) + 1;
  const team = { id: crypto.randomUUID(), serial, slots: [...ids], createdAt: new Date().toISOString() };
  padSlots(team);
  state.teams.push(team);
  for (const id of ids) state.players[id].teamId = team.id;
  return team;
}

// Puts a registrant into a team, following the rules:
// - Already in a team (as a placeholder)? Stay there and fill in listed teammates who have no team.
// - Listed teammates all in one team with a free slot? Join that team.
// - Otherwise start a new team with the registrant and any listed teammates who have no team.
// Teammates already in another team are never moved; the registrant gets a warning instead.
function placeRegistrant(state, player, listedIds, warnings) {
  const listed = listedIds.filter((id) => state.players[id]);
  let team = player.teamId ? findTeam(state, player.teamId) : null;

  if (!team) {
    const owners = [...new Set(listed.map((id) => state.players[id].teamId).filter(Boolean))]
      .map((tid) => findTeam(state, tid))
      .filter(Boolean);

    if (owners.length === 1 && owners[0].slots.includes(null)) {
      team = owners[0];
      team.slots[team.slots.indexOf(null)] = player.robloxId;
      player.teamId = team.id;
    } else {
      const fresh = listed.filter((id) => !state.players[id].teamId).slice(0, 3);
      team = createTeam(state, [player.robloxId, ...fresh]);
      for (const id of listed) {
        const p = state.players[id];
        if (p.teamId && p.teamId !== team.id) warnings.push(`${p.roblox} is already in another team, so they were not moved.`);
      }
      return;
    }
  }

  for (const id of listed) {
    const p = state.players[id];
    if (p.teamId === team.id) continue;
    if (p.teamId) {
      warnings.push(`${p.roblox} is already in another team, so they were not moved.`);
      continue;
    }
    const free = team.slots.indexOf(null);
    if (free !== -1) {
      team.slots[free] = id;
      p.teamId = team.id;
    } else {
      createTeam(state, [id]); // the team is full, so this teammate starts their own team
    }
  }
}

// Compares a registrant's picks with the team they already sit in (someone listed them earlier).
// Returns null when there is no clash.
//  - entire: none of the existing teammates are in the picks (a completely different team)
//  - differing: existing teammates the registrant did not pick
function findConflict(state, player, pickIds) {
  const team = player.teamId ? findTeam(state, player.teamId) : null;
  if (!team || !pickIds.length) return null;
  const others = team.slots.filter((id) => id && id !== player.robloxId);
  const picks = new Set(pickIds);
  const differing = others.filter((id) => !picks.has(id));
  if (!differing.length) return null;
  return {
    team,
    others,
    differing,
    entire: differing.length === others.length,
  };
}

// Rules for a clash:
//  - 2 or 3 people differ (not an entire-team clash): registration is Pending for an admin to fix.
//  - 1 person differs: that person is removed from the team (left with no team), and the picks join.
//  - entire team differs: the registrant leaves the old team and starts a new one from their picks.
// choice "existing" keeps the registrant in their current team and adds nothing from the picks.
// choice "chosen" applies the rules above.
function resolveConflict(state, player, listedIds, conflict, choice, warnings) {
  const { team, differing, entire } = conflict;

  if (!entire && differing.length >= 2) {
    player.pending = true;
    player.pendingNote = `Picks clash with Team #${team.serial}`;
    warnings.push(`Your registration is Pending because your picks clash with Team #${team.serial}. An organizer will sort it out.`);
    return;
  }

  if (choice === "existing") {
    warnings.push(`You stayed in Team #${team.serial}, so your other picks were not added.`);
    return;
  }

  if (entire) {
    team.slots[team.slots.indexOf(player.robloxId)] = null;
    player.teamId = null;
  } else {
    const removedId = differing[0];
    const removed = state.players[removedId];
    team.slots[team.slots.indexOf(removedId)] = null;
    if (removed) {
      removed.teamId = null;
      if (!removed.registered) delete state.players[removedId]; // same rule as the admin remove
      warnings.push(`${removed.roblox} was removed from Team #${team.serial}.`);
    }
  }
  placeRegistrant(state, player, listedIds, warnings);
}

// Applies one registration to the state. Used for new sign-ups and for the one-time migration.
// choice is "existing" or "chosen" when the registrant clashes with a team (see resolveConflict).
function applyRegistration(state, reg, warnings, choice) {
  const id = String(reg.robloxId);
  const player = ensurePlayer(state, id, reg.roblox, reg.discordId);
  Object.assign(player, {
    roblox: reg.roblox,
    registered: true,
    discordId: reg.discordId || null,
    discord: reg.discord || null,
    username: reg.username || null,
    avatar: reg.avatar || null,
    experience: reg.experience || [],
    country: reg.country || null,
    timezone: reg.timezone || null,
    submittedAt: reg.submittedAt,
    picks: (reg.team || []).map((t) => String(t.robloxId)),
    pending: false,
    pendingNote: null,
  });

  const listedIds = [];
  for (const t of reg.team || []) {
    const tid = String(t.robloxId);
    ensurePlayer(state, tid, t.username, t.discordId);
    listedIds.push(tid);
  }

  const conflict = findConflict(state, player, listedIds);
  if (conflict) return resolveConflict(state, player, listedIds, conflict, choice || "existing", warnings);
  placeRegistrant(state, player, listedIds, warnings);
}

// A team member is confirmed when they registered and listed every other filled member.
// A team is confirmed when every slot is filled and every member is confirmed.
// (An empty slot after a removal means the team is not complete, so it is not confirmed.)
function teamStatus(state, team) {
  const filled = team.slots.filter(Boolean).map((id) => state.players[id]).filter(Boolean);
  const members = filled.map((p) => ({
    p,
    confirmed: p.registered && !p.pending && filled.every((o) => o === p || p.picks.includes(o.robloxId)),
  }));
  const full = team.slots.every(Boolean) && filled.length === TEAM_SIZE;
  return { members, confirmed: full && members.every((m) => m.confirmed) };
}

// Duplicate and consistency check. Runs on start-up, every hour, and after admin changes.
// - A player may sit in one slot only (the earliest team keeps them).
// - Slots must point at existing players; empty teams are removed.
// - Team links are rebuilt from the slots, so they always agree.
// - Unregistered placeholders with no team are removed.
// - Registered accounts sharing a Discord ID are reported (not deleted, since that is a registration).
function dedupeState(state) {
  for (const team of state.teams) {
    team.slots = team.slots.map((id) => (id && state.players[id] ? id : null));
    padSlots(team);
  }

  const seen = new Set();
  for (const team of [...state.teams].sort((a, b) => a.serial - b.serial)) {
    team.slots = team.slots.map((id) => {
      if (!id || seen.has(id)) return null;
      seen.add(id);
      return id;
    });
  }

  state.teams = state.teams.filter((t) => t.slots.some(Boolean));

  const linked = new Map();
  for (const team of state.teams) for (const id of team.slots) if (id) linked.set(id, team.id);
  for (const p of Object.values(state.players)) p.teamId = linked.get(p.robloxId) || null;

  for (const [id, p] of Object.entries(state.players)) {
    if (!p.registered && !p.teamId) delete state.players[id];
  }

  const perDiscord = new Map();
  for (const p of Object.values(state.players)) {
    if (p.registered && p.discordId) perDiscord.set(p.discordId, (perDiscord.get(p.discordId) || 0) + 1);
  }
  for (const [discordId, n] of perDiscord) {
    if (n > 1) console.warn(`Duplicate check: Discord ${discordId} has ${n} registrations.`);
  }
}

// In-memory copy of the state. Only one server process runs, so this copy is the source of truth
// between saves. Supabase is read once at startup (and again only after a failed save or change),
// so the whole document is not downloaded on every request.
let cachedState = null;

async function loadState() {
  if (!cachedState) cachedState = await loadStateFromStore();
  return cachedState;
}

// Loads the state from storage, creating it from the old registrations on first run
async function loadStateFromStore() {
  const existing = await loadStateRaw();
  if (existing) return existing;

  const state = emptyState();
  const legacy = (await loadLegacyRecords()).sort((a, b) =>
    String(a.submittedAt).localeCompare(String(b.submittedAt))
  );
  for (const rec of legacy) {
    applyRegistration(
      state,
      {
        robloxId: rec.robloxId,
        roblox: rec.roblox,
        discordId: rec.discordId,
        discord: rec.discord,
        username: rec.username,
        avatar: rec.avatar,
        experience: rec.experience,
        country: rec.country,
        timezone: rec.timezone,
        submittedAt: rec.submittedAt,
        team: rec.team || [],
      },
      []
    );
  }
  dedupeState(state);
  await saveState(state);
  if (legacy.length) console.log(`Migrated ${legacy.length} registrations into the team state.`);
  return state;
}

// Runs fn on the state one job at a time. The state is saved only if fn changed it.
function withState(fn) {
  const job = stateQueue.then(async () => {
    const state = await loadState();
    const before = JSON.stringify(state);
    let result;
    try {
      result = await fn(state);
    } catch (err) {
      // A failed change may have been half-applied to the copy in memory, so reload it from storage next time
      cachedState = null;
      throw err;
    }
    if (JSON.stringify(state) !== before) {
      try {
        await saveState(state);
      } catch (err) {
        cachedState = null; // the save did not happen, so do not keep the unsaved copy
        throw err;
      }
    }
    return result;
  });
  stateQueue = job.catch(() => {});
  return job;
}

// Hourly duplicate check (also runs shortly after start-up)
async function runDedupe() {
  try {
    await withState((state) => {
      const before = JSON.stringify(state);
      dedupeState(state);
      if (JSON.stringify(state) !== before) console.log("Duplicate check: fixed duplicates in the team state.");
    });
  } catch (err) {
    console.error("Duplicate check failed:", err);
  }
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

  const robloxId = String(session.robloxId);
  const body = await readBody(req);
  const errors = {};
  const warnings = {};

  // Fast check: already registered? (Re-checked inside the locked write below.)
  const early = await withState((state) => state.players[robloxId]?.registered === true);
  if (early) return sendJson(res, 409, { ok: false, error: "You're already registered for this event." });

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
      if (String(member.robloxId) === robloxId) {
        errors[`team${i}`] = "That's a duplicate, or it's your own username.";
        continue;
      }
      team.push({ username: member.username, robloxId: member.robloxId, discordId: member.discordId });
      if (member.warning) warnings[`team${i}`] = member.warning;
    } catch (err) {
      errors[`team${i}`] = err instanceof PublicError ? err.message : "Could not check this username. Please try again.";
    }
  }

  if (Object.keys(errors).length) return sendJson(res, 422, { ok: false, errors });

  const placementWarnings = [];
  const resolve = body.resolve === "existing" || body.resolve === "chosen" ? body.resolve : null;
  const outcome = await withState((state) => {
    if (state.players[robloxId]?.registered) {
      throw new PublicError("You're already registered for this event.", 409);
    }
    if (Object.values(state.players).some((p) => p.registered && p.discordId === session.discordId)) {
      throw new PublicError("This Discord account is already registered for this event.", 409);
    }

    // Clash with a team someone already put them in? Ask first, and change nothing yet.
    const placeholder = state.players[robloxId];
    const conflict = placeholder ? findConflict(state, placeholder, team.map((t) => t.robloxId)) : null;
    if (conflict && !resolve) {
      return { conflict: conflictView(state, conflict, team) };
    }

    applyRegistration(
      state,
      {
        robloxId,
        roblox: session.roblox,
        discordId: session.discordId,
        discord: session.discord,
        username: session.username || null,
        avatar: session.avatar || null,
        experience,
        country: country.country,
        timezone,
        submittedAt: new Date().toISOString(),
        team,
      },
      placementWarnings,
      resolve
    );
    return { ok: true };
  });

  if (outcome.conflict) return sendJson(res, 409, { ok: false, conflict: outcome.conflict });
  return sendJson(res, 200, {
    ok: true,
    warnings: [...Object.values(warnings), ...placementWarnings],
  });
}

// What the conflict popup needs. Names only, no IDs.
function conflictView(state, conflict, team) {
  const name = (id) => state.players[id]?.roblox || team.find((t) => t.robloxId === id)?.username || id;
  const picks = team.map((t) => t.robloxId);
  const pending = !conflict.entire && conflict.differing.length >= 2;
  return {
    teamSerial: conflict.team.serial,
    members: conflict.others.map(name),
    picks: picks.map(name),
    entire: conflict.entire,
    pending,
    removed: !conflict.entire && !pending ? name(conflict.differing[0]) : null,
  };
}

// Teammate preview: checks one typed name and returns the avatar card details
async function handleTeammate(req, res, url) {
  if (!readSession(req)) return sendJson(res, 401, { ok: false, error: "Verify your accounts first." });
  const name = String(url.searchParams.get("name") || "").trim();
  if (!/^[A-Za-z0-9_]{3,20}$/.test(name)) {
    return sendJson(res, 422, { ok: false, error: "Roblox usernames are 3 to 20 letters, numbers or underscores." });
  }
  const member = await checkTeamMember(name);
  const headshot = await robloxHeadshot(member.robloxId);
  return sendJson(res, 200, {
    ok: true,
    username: member.username,
    robloxId: member.robloxId,
    headshot,
    warning: member.warning || null,
  });
}

// Roblox username search for the red-cross option on the teammate card
async function handleTeammateSearch(req, res, url) {
  if (!readSession(req)) return sendJson(res, 401, { ok: false, error: "Verify your accounts first." });
  const q = String(url.searchParams.get("q") || "").trim();
  if (q.length < 3 || q.length > 20 || !/^[A-Za-z0-9_]+$/.test(q)) return sendJson(res, 200, { ok: true, results: [] });

  let users = [];
  try {
    const r = await fetch(
      `https://users.roblox.com/v1/users/search?keyword=${encodeURIComponent(q)}&limit=10`,
      { signal: AbortSignal.timeout(5000) }
    );
    if (!r.ok) throw new Error(`Roblox search returned ${r.status}`);
    users = ((await r.json()).data || []).slice(0, 10);
  } catch (err) {
    console.error("Roblox search failed:", err.message);
    return sendJson(res, 502, { ok: false, error: "Roblox search is unavailable right now. Type the exact username instead." });
  }

  // One request for all the headshots
  const heads = new Map();
  if (users.length) {
    try {
      const ids = users.map((u) => String(u.id)).join(",");
      const r = await fetch(
        `https://thumbnails.roblox.com/v1/users/avatar-headshot?userIds=${ids}&size=150x150&format=Png&isCircular=false`,
        { signal: AbortSignal.timeout(5000) }
      );
      if (r.ok) for (const d of (await r.json()).data || []) if (d.imageUrl) heads.set(String(d.targetId), d.imageUrl);
    } catch {
      // headshots are optional; the list still works without them
    }
  }

  return sendJson(res, 200, {
    ok: true,
    results: users.map((u) => ({
      robloxId: String(u.id),
      username: u.name,
      displayName: u.displayName || null,
      headshot: heads.get(String(u.id)) || null,
    })),
  });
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

// Roblox headshot, used for players who have not registered (no Discord avatar available).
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

async function memberImage(p) {
  return p.registered ? discordImage(p.discordId, p.avatar) : await robloxHeadshot(p.robloxId);
}

function memberView(p, confirmed, image) {
  return {
    robloxId: p.robloxId,
    roblox: p.roblox,
    username: p.username,
    discord: p.discord,
    registered: p.registered,
    verified: p.registered,
    confirmed,
    pending: !!p.pending,
    pendingNote: p.pendingNote || null,
    submittedAt: p.submittedAt,
    experience: p.experience,
    country: p.country,
    timezone: p.timezone,
    image,
  };
}

async function handleAdminTeams(req, res, url) {
  if (!requireAdmin(req, res)) return;
  const state = await withState((s) => s);
  const teams = [...state.teams].sort((a, b) => a.serial - b.serial);
  const pages = Math.max(1, Math.ceil(teams.length / TEAM_PAGE_SIZE));
  const requested = parseInt(url.searchParams.get("page") || "1", 10);
  const page = Math.min(pages, Math.max(1, Number.isFinite(requested) ? requested : 1));
  const slice = teams.slice((page - 1) * TEAM_PAGE_SIZE, page * TEAM_PAGE_SIZE);

  const out = await Promise.all(
    slice.map(async (team) => {
      const status = teamStatus(state, team);
      const confirmedById = new Map(status.members.map((m) => [m.p.robloxId, m.confirmed]));
      const slots = await Promise.all(
        team.slots.map(async (id) => {
          const p = id ? state.players[id] : null;
          if (!p) return null;
          return memberView(p, confirmedById.get(id) || false, await memberImage(p));
        })
      );
      return { id: team.id, serial: team.serial, confirmed: status.confirmed, slots: slots.slice(0, TEAM_SIZE) };
    })
  );
  return sendJson(res, 200, { page, pages, total: teams.length, teams: out });
}

// Every player, for the + menu
async function handleAdminPlayers(req, res) {
  if (!requireAdmin(req, res)) return;
  const state = await withState((s) => s);
  const serialOf = new Map(state.teams.map((t) => [t.id, t.serial]));
  const list = Object.values(state.players)
    .sort((a, b) => a.roblox.localeCompare(b.roblox))
    .map((p) => ({
      robloxId: p.robloxId,
      roblox: p.roblox,
      username: p.username,
      registered: p.registered,
      experience: p.experience,
      country: p.country,
      timezone: p.timezone,
      teamId: p.teamId,
      teamSerial: p.teamId ? serialOf.get(p.teamId) ?? null : null,
      image: p.registered ? discordImage(p.discordId, p.avatar) : null,
    }));
  return sendJson(res, 200, { players: list });
}

async function handleAdminRecruit(req, res, url) {
  if (!requireAdmin(req, res)) return;
  const id = String(url.searchParams.get("roblox") || "");
  if (!/^\d{1,20}$/.test(id)) return sendJson(res, 400, { error: "Unknown team member." });

  const state = await withState((s) => s);
  const p = state.players[id];
  if (!p) return sendJson(res, 200, { registered: false, robloxId: id, roblox: id });
  if (!p.registered) return sendJson(res, 200, { registered: false, robloxId: id, roblox: p.roblox });

  return sendJson(res, 200, {
    registered: true,
    robloxId: p.robloxId,
    roblox: p.roblox,
    record: {
      pending: !!p.pending,
      pendingNote: p.pendingNote || null,
      submittedAt: p.submittedAt,
      username: p.username,
      discord: p.discord,
      discordId: p.discordId,
      roblox: p.roblox,
      robloxId: p.robloxId,
      experience: p.experience,
      country: p.country,
      timezone: p.timezone,
      team: p.picks.map((pid) => {
        const o = state.players[pid];
        return { username: o ? o.roblox : pid, robloxId: pid, discordId: o ? o.discordId : null };
      }),
    },
  });
}

// Remove a player from a slot, or add an unassigned player to an empty slot
async function handleAdminAction(req, res, pathname) {
  if (!requireAdmin(req, res)) return;
  const body = await readBody(req);
  const teamId = String(body.teamId || "");
  const robloxId = String(body.robloxId || "");

  if (pathname === "/api/admin/team/remove") {
    await withState((state) => {
      const team = findTeam(state, teamId);
      const idx = team ? team.slots.indexOf(robloxId) : -1;
      if (idx === -1) throw new PublicError("That player is no longer in this team. Refresh and try again.", 404);
      team.slots[idx] = null;
      const p = state.players[robloxId];
      if (p) {
        p.teamId = null;
        if (!p.registered) delete state.players[robloxId];
      }
      dedupeState(state);
    });
    return sendJson(res, 200, { ok: true });
  }

  // Clears the Pending mark once an organizer has sorted the team out
  if (pathname === "/api/admin/player/resolve") {
    await withState((state) => {
      const p = state.players[robloxId];
      if (!p) throw new PublicError("That player doesn't exist any more.", 404);
      p.pending = false;
      p.pendingNote = null;
    });
    return sendJson(res, 200, { ok: true });
  }

  if (pathname === "/api/admin/team/add") {
    const slotIndex = Number(body.slotIndex);
    await withState((state) => {
      const team = findTeam(state, teamId);
      if (!team) throw new PublicError("That team no longer exists. Refresh and try again.", 404);
      if (!Number.isInteger(slotIndex) || slotIndex < 0 || slotIndex >= team.slots.length) {
        throw new PublicError("That slot doesn't exist.", 400);
      }
      if (team.slots[slotIndex]) throw new PublicError("That slot is already filled. Refresh and try again.", 409);
      const p = state.players[robloxId];
      if (!p) throw new PublicError("That player doesn't exist any more.", 404);
      if (p.teamId) throw new PublicError(`${p.roblox} is already in a team.`, 409);
      team.slots[slotIndex] = robloxId;
      p.teamId = team.id;
    });
    return sendJson(res, 200, { ok: true });
  }

  return sendJson(res, 404, { error: "Unknown admin action." });
}

// ---------- server ----------

const server = http.createServer(async (req, res) => {
  try {
    const url = new URL(req.url, PUBLIC_URL);
    const pathname = url.pathname.replace(/\/+$/, "") || "/";

    if (req.method === "POST" && pathname === "/api/form/register") return await handleRegister(req, res);
    if (req.method === "POST" && pathname.startsWith("/api/admin/")) return await handleAdminAction(req, res, pathname);
    if (req.method === "POST" && pathname.startsWith("/api/form/")) {
      return sendJson(res, 404, { ok: false, error: "Not found" });
    }
    // HEAD is allowed so uptime monitors (which send HEAD) get a normal answer
    if (req.method !== "GET" && req.method !== "HEAD") return sendJson(res, 405, { error: "Method not allowed" });

    if (pathname === "/") return redirect(res, "/instructions");
    if (pathname === "/instructions") return sendFile(res, path.join(PUBLIC_DIR, "instructions.html"));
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
    if (pathname === "/api/form/teammate") return await handleTeammate(req, res, url);
    if (pathname === "/api/form/search") return await handleTeammateSearch(req, res, url);

    if (pathname === "/api/admin/session") {
      const admin = requireAdmin(req, res);
      if (admin) sendJson(res, 200, { username: admin.username });
      return;
    }
    if (pathname === "/api/admin/teams") return await handleAdminTeams(req, res, url);
    if (pathname === "/api/admin/players") return await handleAdminPlayers(req, res);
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

const DEDUPE_EVERY_MS = 60 * 60 * 1000;
setTimeout(runDedupe, 5000).unref();
setInterval(runDedupe, DEDUPE_EVERY_MS).unref();

server.listen(PORT, () => {
  console.log(`Guts & Blackpowder running at ${PUBLIC_URL}/verification`);
});
