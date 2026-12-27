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
//   DATA_DIR                Optional. Where recruits.json is saved (default ./data).
//   PORT                    Optional. Defaults to 3000.
//
// Discord redirect URI to register: <PUBLIC_URL>/auth/discord/callback

const http = require("http");
const fs = require("fs");
const path = require("path");
const crypto = require("crypto");

const PORT = process.env.PORT || 3000;
const PUBLIC_URL = (process.env.PUBLIC_URL || `http://localhost:${PORT}`).replace(/\/+$/, "");
const SECURE = PUBLIC_URL.startsWith("https://");
const REDIRECT_URI = `${PUBLIC_URL}/auth/discord/callback`;

const DISCORD_CLIENT_ID = process.env.DISCORD_CLIENT_ID;
const DISCORD_CLIENT_SECRET = process.env.DISCORD_CLIENT_SECRET;
const BLOXLINK_API_KEY = process.env.BLOXLINK_API_KEY;
const GUILD_ID = process.env.GUILD_ID;
const SESSION_SECRET = process.env.SESSION_SECRET || crypto.randomBytes(32).toString("hex");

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

async function verifyAccount(code) {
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
  const user = await userRes.json();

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
  if (blox.status === 404) throw new PublicError(`${match.name} has no Discord account linked on Bloxlink.`);
  if (!blox.ok) throw new PublicError("Bloxlink lookup failed for a teammate. Please try again.", 502);
  const info = await blox.json();
  const discordIds = info.discordIDs || (info.discordID ? [info.discordID] : []);
  if (!discordIds.length) throw new PublicError(`${match.name} has no Discord account linked on Bloxlink.`);

  return { username: match.name, robloxId, discordId: String(discordIds[0]) };
}

// ---------- country -> timezones (restcountries) ----------

const countryCache = new Map();

async function lookupTimezones(query) {
  const key = query.toLowerCase();
  if (countryCache.has(key)) return countryCache.get(key);

  const res = await fetch(
    `https://restcountries.com/v3.1/name/${encodeURIComponent(query)}?fields=name,timezones`
  );
  if (res.status === 404) throw new PublicError("Country not found. Check the spelling, then press Enter.", 404);
  if (!res.ok) throw new PublicError("Could not load timezones right now. Please try again.", 502);

  const matches = await res.json();
  if (!Array.isArray(matches) || matches.length === 0) {
    throw new PublicError("Country not found. Check the spelling, then press Enter.", 404);
  }

  const exact = matches.find(
    (c) => c.name?.common?.toLowerCase() === key || c.name?.official?.toLowerCase() === key
  );
  const pick = exact || matches[0];

  const timezones = pick.timezones || [];
  if (!timezones.length) throw new PublicError("No timezones are listed for that country.", 404);

  const out = { country: pick.name.common, timezones };
  countryCache.set(key, out);
  return out;
}

// ---------- recruit storage (saved to recruits.json) ----------

let storeQueue = Promise.resolve();

async function readRecruits() {
  try {
    return JSON.parse(await fs.promises.readFile(DATA_FILE, "utf8"));
  } catch (err) {
    if (err.code === "ENOENT") return [];
    throw err;
  }
}

function addRecruit(entry) {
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

function handleDiscordStart(req, res) {
  if (!DISCORD_CLIENT_ID || !DISCORD_CLIENT_SECRET || !BLOXLINK_API_KEY) {
    console.error("Missing DISCORD_CLIENT_ID, DISCORD_CLIENT_SECRET or BLOXLINK_API_KEY");
    return sendJson(res, 500, { error: "Verification is not configured yet." });
  }
  const state = crypto.randomBytes(24).toString("base64url");
  addCookie(res, "gb_state", state, 600);

  const params = new URLSearchParams({
    client_id: DISCORD_CLIENT_ID,
    redirect_uri: REDIRECT_URI,
    response_type: "code",
    scope: "identify",
    state,
  });
  redirect(res, `https://discord.com/oauth2/authorize?${params.toString()}`);
}

async function handleDiscordCallback(req, res, url) {
  const expectedState = parseCookies(req).gb_state;
  addCookie(res, "gb_state", "", 0); // one-time use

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
      team.push(await checkTeamMember(name));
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
    experience,
    country: country.country,
    timezone,
    team,
  });
  return sendJson(res, 200, { ok: true });
}

// ---------- server ----------

const server = http.createServer(async (req, res) => {
  try {
    const url = new URL(req.url, PUBLIC_URL);
    const pathname = url.pathname.replace(/\/+$/, "") || "/";

    if (req.method === "POST" && pathname === "/api/form/register") return await handleRegister(req, res);
    if (req.method !== "GET") return sendJson(res, 405, { error: "Method not allowed" });

    if (pathname === "/") return redirect(res, "/verification");
    if (pathname === "/verification") return sendFile(res, path.join(PUBLIC_DIR, "verification.html"));
    if (pathname === "/form") return sendFile(res, path.join(PUBLIC_DIR, "form.html"));

    if (pathname === "/auth/discord") return handleDiscordStart(req, res);
    if (pathname === "/auth/discord/callback") return await handleDiscordCallback(req, res, url);
    if (pathname === "/api/verify/result") return handleVerifyResult(req, res);

    if (pathname === "/api/form/session") return handleSession(req, res);
    if (pathname === "/api/form/timezones") return await handleTimezones(req, res, url);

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
