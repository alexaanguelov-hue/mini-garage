// @ts-nocheck
// Mini дневник — сървърна част.
// Всички данни са в Supabase (Postgres). Браузърът никога не говори директно с базата:
// той пита само двата маршрута /api/state и /api/act, а те проверяват сесията и входните данни.
import { createHash, createHmac, randomBytes, scrypt, timingSafeEqual } from "node:crypto";
import { promisify } from "node:util";

const scryptAsync = promisify(scrypt);

const COOKIE = "mini_session";
const MAX_AGE = 60 * 60 * 24 * 30; // 30 дни
const MAX_FAILS = 8;
const LOCK_MS = 5 * 60 * 1000;
const MAX_NEW_USERS = 60; // най-много нови профили на час (общо)
const MAX_NEW_PER_IP = 6; // най-много нови профили на час от една и съща връзка
const MAX_CARS = 8;
const MAX_ENTRIES = 1000; // на потребител (Supabase връща най-много 1000 реда наведнъж)
const MAX_PLANS = 200; // предстоящи ремонти на потребител
const MAX_PHOTOS_ENTRY = 3; // снимки към един запис
const MAX_PHOTOS_USER = 40; // снимки на потребител
const MAX_PHOTO_B64 = 500000; // най-много ~370 КБ на снимка (телефонът я смалява преди качване)

const GENS = ["classic", "r50_53", "r52", "r55", "r56", "r57", "r58", "r59", "r60", "r61", "f54", "f55", "f56", "f57", "f60", "f66", "other"];
const VARIANTS = ["one", "one_d", "cooper", "cooper_d", "cooper_s", "cooper_sd", "jcw", "se", "other"];
const TYPES = ["oil", "engine", "part", "service", "tires", "repair", "mod", "inspect", "other"];
const NOPOS = ["oil", "inspect", "engine"]; // за тези видове няма предно/задно колело
const PRIOS = ["high", "mid", "low"]; // спешно, важно, когато може
const POS = ["fl", "fr", "rl", "rr"]; // колело/ъгъл: предно ляво, предно дясно, задно ляво, задно дясно

class ApiError extends Error {
  constructor(code, status = 400) {
    super(code);
    this.code = code;
    this.status = status;
  }
}

/* ---------------- таблици: създават се сами при първа заявка ---------------- */

const SCHEMA_SQL = `
select pg_advisory_xact_lock(827362);

create table if not exists mini_users (
  id bigint generated always as identity primary key,
  username text not null unique,
  name text not null,
  pw_salt text not null,
  pw_hash text not null,
  token_version int not null default 0,
  fails int not null default 0,
  locked_until timestamptz,
  reg_ip text,
  created_at timestamptz not null default now()
);

create table if not exists mini_cars (
  id bigint generated always as identity primary key,
  user_id bigint not null references mini_users(id) on delete cascade,
  gen text not null,
  variant text not null,
  year int,
  nick text not null default '',
  km int not null default 0,
  oil_km int not null default 10000,
  oil_months int not null default 12,
  created_at timestamptz not null default now()
);

create table if not exists mini_entries (
  id bigint generated always as identity primary key,
  user_id bigint not null references mini_users(id) on delete cascade,
  car_id bigint not null references mini_cars(id) on delete cascade,
  type text not null,
  title text not null,
  day date not null,
  km int,
  price numeric,
  notes text not null default '',
  oil text not null default '',
  litres numeric,
  pos text not null default '',
  created_at timestamptz not null default now()
);

create table if not exists mini_photos (
  id bigint generated always as identity primary key,
  user_id bigint not null references mini_users(id) on delete cascade,
  entry_id bigint not null references mini_entries(id) on delete cascade,
  mime text not null,
  data text not null,
  created_at timestamptz not null default now()
);

create table if not exists mini_plans (
  id bigint generated always as identity primary key,
  user_id bigint not null references mini_users(id) on delete cascade,
  car_id bigint not null references mini_cars(id) on delete cascade,
  type text not null default 'part',
  title text not null,
  prio text not null default 'mid',
  due_km int,
  due_day date,
  est_price numeric,
  notes text not null default '',
  pos text not null default '',
  done_day date,
  created_at timestamptz not null default now()
);

alter table mini_entries add column if not exists pos text not null default '';
alter table mini_plans add column if not exists done_day date;

create index if not exists mini_users_created on mini_users (created_at);
create index if not exists mini_photos_user on mini_photos (user_id);
create index if not exists mini_photos_entry on mini_photos (entry_id);
create index if not exists mini_cars_user on mini_cars (user_id);
create index if not exists mini_entries_user on mini_entries (user_id, id desc);
create index if not exists mini_entries_car on mini_entries (car_id);
create index if not exists mini_plans_user on mini_plans (user_id);
create index if not exists mini_plans_car on mini_plans (car_id);

-- Защита: таблиците са заключени за всички, освен за сървъра на приложението.
-- (Без политики няма достъп през публичния ключ; сървърът ползва служебния ключ.)
alter table mini_users enable row level security;
alter table mini_cars enable row level security;
alter table mini_entries enable row level security;
alter table mini_photos enable row level security;
alter table mini_plans enable row level security;
`;

let migrating = null;
async function migrateOnce() {
  const urls = [process.env.POSTGRES_URL_NON_POOLING, process.env.POSTGRES_URL, process.env.DATABASE_URL].filter(Boolean);
  if (!urls.length) throw new ApiError("no_tables", 503);
  const mod = globalThis.__miniPg || (await import("pg"));
  const Client = (mod.default && mod.default.Client) || mod.Client;
  for (const raw of urls) {
    let cs = raw;
    try {
      const u = new URL(raw);
      u.searchParams.delete("sslmode");
      u.searchParams.delete("supa");
      cs = u.toString();
    } catch (e) {}
    const client = new Client({ connectionString: cs, ssl: { rejectUnauthorized: false }, connectionTimeoutMillis: 8000 });
    try {
      await client.connect();
      await client.query(SCHEMA_SQL);
      await client.query("notify pgrst, 'reload schema'");
      await client.end();
      return;
    } catch (e) {
      console.error("migrate failed", e && e.message);
      try { await client.end(); } catch (e2) {}
    }
  }
  throw new ApiError("no_tables", 503);
}
function migrate() {
  if (!migrating) migrating = migrateOnce().finally(() => { migrating = null; });
  return migrating;
}
const sleep = (ms) => new Promise((r) => setTimeout(r, ms));

/* ---------------- връзка с базата (Supabase REST) ---------------- */

function cfg() {
  const url = (process.env.SUPABASE_URL || process.env.NEXT_PUBLIC_SUPABASE_URL || "").replace(/\/+$/, "");
  const key = process.env.SUPABASE_SERVICE_ROLE_KEY || process.env.SUPABASE_SECRET_KEY || "";
  return { url, key };
}

async function rest(method, path, body, prefer, attempt = 0) {
  const { url, key } = cfg();
  if (!url || !key) throw new ApiError("no_db", 503);
  const headers = { apikey: key, "Content-Type": "application/json" };
  if (key.startsWith("eyJ")) headers.Authorization = "Bearer " + key;
  if (prefer) headers.Prefer = prefer;
  let res;
  try {
    res = await fetch(url + "/rest/v1/" + path, {
      method,
      headers,
      body: body === undefined ? undefined : JSON.stringify(body),
      cache: "no-store",
    });
  } catch (e) {
    throw new ApiError("db_unreachable", 503);
  }
  const text = await res.text();
  let data = null;
  try {
    data = text ? JSON.parse(text) : null;
  } catch (e) {
    data = null;
  }
  if (!res.ok) {
    const code = data && data.code;
    if (code === "23505") throw new ApiError("conflict", 409);
    if (code === "PGRST002" && attempt < 5) {
      await sleep(900);
      return rest(method, path, body, prefer, attempt + 1);
    }
    if (code === "42P01" || code === "42703" || code === "PGRST205" || code === "PGRST204") {
      if (attempt >= 5) throw new ApiError("no_tables", 503);
      if (attempt === 0) await migrate();
      else await sleep(900);
      return rest(method, path, body, prefer, attempt + 1);
    }
    console.error("db error", method, path.split("?")[0], res.status, code, data && data.message);
    const err = new ApiError("db_error", 502);
    err.info = { status: res.status, code: code || null, msg: String((data && (data.message || data.error)) || text || "").slice(0, 160) };
    throw err;
  }
  return data;
}

const q = (v) => encodeURIComponent(String(v));

const db = {
  select: (table, query) => rest("GET", table + "?" + query),
  insert: async (table, rows) => {
    const r = await rest("POST", table, rows, "return=representation");
    return Array.isArray(r) ? r : [r];
  },
  update: async (table, filter, patch) => {
    const r = await rest("PATCH", table + "?" + filter, patch, "return=representation");
    return Array.isArray(r) ? r : [];
  },
  remove: (table, filter) => rest("DELETE", table + "?" + filter, undefined, "return=minimal"),
};

// Проверява (веднъж за всеки сървърен процес), че базата е с последната схема; ако не е, я създава сама.
let schemaChecked = false;
async function ensureSchema() {
  if (schemaChecked) return;
  await db.select("mini_users", "select=id,reg_ip,locked_until&limit=1");
  await db.select("mini_cars", "select=id,oil_months&limit=1");
  await db.select("mini_entries", "select=id,litres,pos&limit=1");
  await db.select("mini_plans", "select=id,prio,pos,done_day&limit=1");
  await db.select("mini_photos", "select=id,mime&limit=1");
  schemaChecked = true;
}

/* ---------------- пароли и сесии ---------------- */

async function hashPw(pw, salt) {
  const buf = await scryptAsync(pw, salt, 64);
  return buf.toString("hex");
}

async function checkPw(pw, salt, hash) {
  const a = Buffer.from(await hashPw(pw, salt), "hex");
  const b = Buffer.from(String(hash), "hex");
  return a.length === b.length && timingSafeEqual(a, b);
}

function secret() {
  if (process.env.SESSION_SECRET) return process.env.SESSION_SECRET;
  return createHash("sha256").update("mini-session|" + cfg().key).digest("hex");
}

function mac(body) {
  return createHmac("sha256", secret()).update(body).digest("base64url");
}

function signToken(payload) {
  const body = Buffer.from(JSON.stringify(payload)).toString("base64url");
  return body + "." + mac(body);
}

function verifyToken(tok) {
  if (!tok || tok.indexOf(".") < 0) return null;
  const i = tok.indexOf(".");
  const body = tok.slice(0, i);
  const given = tok.slice(i + 1);
  const a = Buffer.from(given);
  const b = Buffer.from(mac(body));
  if (a.length !== b.length || !timingSafeEqual(a, b)) return null;
  try {
    const p = JSON.parse(Buffer.from(body, "base64url").toString());
    if (!p || !Number.isInteger(p.u) || typeof p.e !== "number" || p.e < Date.now()) return null;
    return p;
  } catch (e) {
    return null;
  }
}

function getCookie(req, name) {
  const h = req.headers.get("cookie") || "";
  for (const p of h.split(/;\s*/)) {
    const i = p.indexOf("=");
    if (i > 0 && p.slice(0, i) === name) return p.slice(i + 1);
  }
  return "";
}

function isHttps(req) {
  try {
    if (new URL(req.url).protocol === "https:") return true;
  } catch (e) {}
  return req.headers.get("x-forwarded-proto") === "https";
}

function sessionCookie(req, user) {
  const tok = signToken({ u: user.id, v: user.token_version, e: Date.now() + MAX_AGE * 1000 });
  return COOKIE + "=" + tok + "; Path=/; HttpOnly; SameSite=Lax; Max-Age=" + MAX_AGE + (isHttps(req) ? "; Secure" : "");
}

function clearCookie(req) {
  return COOKIE + "=; Path=/; HttpOnly; SameSite=Lax; Max-Age=0" + (isHttps(req) ? "; Secure" : "");
}

async function authUser(req) {
  const p = verifyToken(getCookie(req, COOKIE));
  if (!p) return null;
  const r = await db.select("mini_users", "select=*&id=eq." + q(p.u) + "&limit=1");
  const u = r[0];
  if (!u || u.token_version !== p.v) return null;
  return u;
}

function checkOrigin(req) {
  const ct = req.headers.get("content-type") || "";
  if (!/application\/json/i.test(ct)) throw new ApiError("forbidden", 403);
  const o = req.headers.get("origin");
  if (!o) return;
  const host = req.headers.get("x-forwarded-host") || req.headers.get("host");
  let oh = "";
  try {
    oh = new URL(o).host;
  } catch (e) {
    throw new ApiError("forbidden", 403);
  }
  if (host && oh !== host) throw new ApiError("forbidden", 403);
}

// Връзката на посетителя се пази само като нечетим отпечатък (за ограничение на масовите регистрации).
function ipHash(req) {
  const xf = req.headers.get("x-forwarded-for") || req.headers.get("x-real-ip") || "";
  const ip = String(xf).split(",")[0].trim();
  if (!ip) return null;
  return createHmac("sha256", secret()).update("ip|" + ip).digest("hex").slice(0, 24);
}

/* ---------------- проверка на входни данни ---------------- */

const blank = (v) => v === undefined || v === null || (typeof v === "string" && v.trim() === "");
const bad = () => new ApiError("bad_input", 400);

function str(v, min, max) {
  if (typeof v === "object" && v !== null) throw bad();
  const s = String(v == null ? "" : v).trim();
  if (s.length < min || s.length > max || /[\u0000-\u0008\u000b-\u001f]/.test(s)) throw bad();
  return s;
}
function int(v, min, max) {
  if (blank(v) || typeof v === "boolean" || typeof v === "object") throw bad();
  const n = Number(v);
  if (!Number.isInteger(n) || n < min || n > max) throw bad();
  return n;
}
function num(v, min, max) {
  if (blank(v) || typeof v === "boolean" || typeof v === "object") throw bad();
  const n = Number(v);
  if (!Number.isFinite(n) || n < min || n > max) throw bad();
  return n;
}
const optInt = (v, min, max, dflt) => (blank(v) ? dflt : int(v, min, max));
const optNum = (v, min, max) => (blank(v) ? null : Math.round(num(v, min, max) * 100) / 100);
function uname(v) {
  const s = String(v == null ? "" : v).trim().toLowerCase();
  if (s.length < 3 || s.length > 30 || !/^[\p{L}\p{N}._-]+$/u.test(s)) throw bad();
  return s;
}
function pass(v) {
  if (typeof v !== "string" || v.length < 8 || v.length > 200) throw bad();
  return v;
}
function oneOf(v, list) {
  if (typeof v !== "string" || list.indexOf(v) < 0) throw bad();
  return v;
}
function dayStr(v) {
  const s = String(v == null ? "" : v);
  const m = /^(\d{4})-(\d{2})-(\d{2})$/.exec(s);
  if (!m) throw bad();
  const t = Date.UTC(+m[1], +m[2] - 1, +m[3]);
  const d = new Date(t);
  if (d.getUTCFullYear() !== +m[1] || d.getUTCMonth() !== +m[2] - 1 || d.getUTCDate() !== +m[3]) throw bad();
  if (t < Date.UTC(1959, 0, 1) || t > Date.now() + 2 * 86400000) throw bad();
  return s;
}

// Позиция на частта: подмножество на четирите колела/ъгъла, пази се като "fl,fr" (винаги в един и същ ред).
function posField(v) {
  if (blank(v)) return "";
  const list = Array.isArray(v) ? v : typeof v === "string" ? v.split(",") : null;
  if (!list || list.length > 4) throw bad();
  const set = new Set(list.map((x) => oneOf(String(x).trim(), POS)));
  return POS.filter((x) => set.has(x)).join(",");
}

function carFields(b) {
  if (!b || typeof b !== "object") throw bad();
  return {
    gen: oneOf(b.gen, GENS),
    variant: oneOf(b.variant, VARIANTS),
    year: optInt(b.year, 1959, new Date().getUTCFullYear() + 1, null),
    nick: blank(b.nick) ? "" : str(b.nick, 0, 30),
    km: optInt(b.km, 0, 2000000, 0),
    oil_km: optInt(b.oilKm, 1000, 50000, 10000),
    oil_months: optInt(b.oilMonths, 1, 36, 12),
  };
}

function entryFields(b) {
  const type = oneOf(b.type, TYPES);
  return {
    type,
    title: str(b.title, 1, 80),
    day: dayStr(b.day),
    km: optInt(b.km, 0, 2000000, null),
    price: optNum(b.price, 0, 1000000),
    notes: blank(b.notes) ? "" : str(b.notes, 0, 1000),
    oil: blank(b.oil) ? "" : str(b.oil, 0, 30),
    litres: optNum(b.litres, 0.1, 30),
    pos: NOPOS.indexOf(type) >= 0 ? "" : posField(b.pos),
  };
}

function planDay(v) {
  const s = String(v == null ? "" : v);
  const m = /^(\d{4})-(\d{2})-(\d{2})$/.exec(s);
  if (!m) throw bad();
  const t = Date.UTC(+m[1], +m[2] - 1, +m[3]);
  const d = new Date(t);
  if (d.getUTCFullYear() !== +m[1] || d.getUTCMonth() !== +m[2] - 1 || d.getUTCDate() !== +m[3]) throw bad();
  if (t < Date.UTC(2000, 0, 1) || t > Date.now() + 15 * 365 * 86400000) throw bad();
  return s;
}

function planFields(b) {
  if (!b || typeof b !== "object") throw bad();
  const type = oneOf(b.type, TYPES);
  return {
    type,
    title: str(b.title, 1, 80),
    prio: oneOf(b.prio, PRIOS),
    due_km: optInt(b.dueKm, 0, 2000000, null),
    due_day: blank(b.dueDay) ? null : planDay(b.dueDay),
    est_price: optNum(b.estPrice, 0, 1000000),
    notes: blank(b.notes) ? "" : str(b.notes, 0, 1000),
    pos: NOPOS.indexOf(type) >= 0 ? "" : posField(b.pos),
  };
}

/* ---------------- превръщане на редове в формата на приложението ---------------- */

const toCar = (r) => ({ id: r.id, gen: r.gen, variant: r.variant, year: r.year == null ? null : Number(r.year), nick: r.nick || "", km: Number(r.km) || 0, oilKm: r.oil_km, oilMonths: r.oil_months });
const toEntry = (r, photos) => ({
  id: r.id, car: r.car_id, type: r.type, title: r.title, day: String(r.day).slice(0, 10),
  km: r.km == null ? null : Number(r.km), price: r.price == null ? null : Number(r.price),
  notes: r.notes || "", oil: r.oil || "", litres: r.litres == null ? null : Number(r.litres), pos: r.pos || "",
  photos: (photos && photos[r.id]) || [],
});
const toPlan = (r) => ({
  id: r.id, car: r.car_id, type: r.type, title: r.title, prio: r.prio,
  dueKm: r.due_km == null ? null : Number(r.due_km), dueDay: r.due_day ? String(r.due_day).slice(0, 10) : null,
  estPrice: r.est_price == null ? null : Number(r.est_price), notes: r.notes || "", pos: r.pos || "",
  done: r.done_day ? String(r.done_day).slice(0, 10) : null,
});

function finish(st) {
  st.rev = createHash("sha1").update(JSON.stringify(st)).digest("hex").slice(0, 12);
  return st;
}

async function stateFor(user) {
  if (!user) return finish({ me: null });
  const uid = q(user.id);
  const cars = await db.select("mini_cars", "select=*&user_id=eq." + uid + "&order=id.asc&limit=" + MAX_CARS);
  const entries = await db.select("mini_entries", "select=*&user_id=eq." + uid + "&order=id.desc&limit=" + MAX_ENTRIES);
  // самите снимки не се връщат тук (тежки са): само номерата им, а браузърът ги зарежда от /api/photo
  const plans = await db.select("mini_plans", "select=*&user_id=eq." + uid + "&order=id.asc&limit=" + MAX_PLANS);
  const pics = await db.select("mini_photos", "select=id,entry_id&user_id=eq." + uid + "&order=id.asc&limit=1000");
  const byEntry = {};
  pics.forEach((p) => { (byEntry[p.entry_id] = byEntry[p.entry_id] || []).push(p.id); });
  return finish({
    me: { id: user.id, name: user.name, user: user.username },
    cars: cars.map(toCar),
    entries: entries.map((e) => toEntry(e, byEntry)),
    plans: plans.map(toPlan),
  });
}

// Снимка от телефона: data:image/...;base64,... — само jpeg/png/webp и само ако началото на файла е наистина такова.
function parsePhoto(v) {
  if (typeof v !== "string" || v.length > MAX_PHOTO_B64 + 40) throw bad();
  const m = /^data:(image\/(?:jpeg|png|webp));base64,([A-Za-z0-9+\/]+={0,2})$/.exec(v);
  if (!m || m[2].length < 100 || m[2].length > MAX_PHOTO_B64) throw bad();
  const head = Buffer.from(m[2].slice(0, 24), "base64");
  const good =
    m[1] === "image/jpeg" ? head[0] === 0xff && head[1] === 0xd8 && head[2] === 0xff
    : m[1] === "image/png" ? head[0] === 0x89 && head.slice(1, 4).toString("latin1") === "PNG"
    : head.slice(0, 4).toString("latin1") === "RIFF" && head.slice(8, 12).toString("latin1") === "WEBP";
  if (!good) throw bad();
  return { mime: m[1], b64: m[2] };
}

/* ---------------- помощни действия ---------------- */

async function createUser(o) {
  const salt = randomBytes(16).toString("hex");
  const hash = await hashPw(o.pw, salt);
  try {
    return (await db.insert("mini_users", { username: o.username, name: o.name, pw_salt: salt, pw_hash: hash, reg_ip: o.ip || null }))[0];
  } catch (e) {
    if (e instanceof ApiError && e.code === "conflict") throw new ApiError("taken", 409);
    throw e;
  }
}

// Грешна парола: брои се и след няколко опита профилът се заключва за кратко.
async function wrongPw(u) {
  const fails = (u.fails || 0) + 1;
  const patch = fails >= MAX_FAILS ? { fails: 0, locked_until: new Date(Date.now() + LOCK_MS).toISOString() } : { fails };
  await db.update("mini_users", "id=eq." + q(u.id), patch);
}
function checkLock(u) {
  if (u.locked_until && new Date(u.locked_until).getTime() > Date.now()) throw new ApiError("locked", 429);
}

async function ownCar(user, id) {
  const car = (await db.select("mini_cars", "select=*&id=eq." + q(id) + "&user_id=eq." + q(user.id) + "&limit=1"))[0];
  if (!car) throw new ApiError("not_found", 404);
  return car;
}

async function raiseKm(car, km) {
  if (km != null && km > (car.km || 0)) await db.update("mini_cars", "id=eq." + q(car.id) + "&user_id=eq." + q(car.user_id), { km });
}

/* ---------------- действията ---------------- */

const open = {
  // Нов профил (по желание веднага и с колата).
  async register(c) {
    const username = uname(c.body.user);
    const name = str(c.body.name, 1, 40);
    const pw = pass(c.body.pw);
    const car = c.body.car ? carFields(c.body.car) : null;
    const since = new Date(Date.now() - 3600 * 1000).toISOString();
    const recent = await db.select("mini_users", "select=id,reg_ip&created_at=gte." + q(since) + "&limit=" + (MAX_NEW_USERS + 1));
    if (recent.length >= MAX_NEW_USERS) throw new ApiError("too_many", 429);
    const ip = ipHash(c.req);
    if (ip && recent.filter((r) => r.reg_ip === ip).length >= MAX_NEW_PER_IP) throw new ApiError("too_many", 429);
    const user = await createUser({ username, name, pw, ip });
    try {
      if (car) await db.insert("mini_cars", { ...car, user_id: user.id });
    } catch (e) {
      try { await db.remove("mini_users", "id=eq." + q(user.id)); } catch (e2) {}
      throw e;
    }
    c.user = user;
    c.cookies.push(sessionCookie(c.req, user));
  },

  async login(c) {
    const username = String(c.body.user == null ? "" : c.body.user).trim().toLowerCase().slice(0, 60);
    const pw = String(c.body.pw == null ? "" : c.body.pw).slice(0, 200);
    const u = username ? (await db.select("mini_users", "select=*&username=eq." + q(username) + "&limit=1"))[0] : null;
    if (!u) {
      await hashPw(pw, "x"); // да не личи по времето дали има такъв потребител
      throw new ApiError("login", 401);
    }
    checkLock(u);
    if (!(await checkPw(pw, u.pw_salt, u.pw_hash))) {
      await wrongPw(u);
      throw new ApiError("login", 401);
    }
    if (u.fails || u.locked_until) await db.update("mini_users", "id=eq." + q(u.id), { fails: 0, locked_until: null });
    c.user = u;
    c.cookies.push(sessionCookie(c.req, u));
  },

  async logout(c) {
    c.user = null;
    c.cookies.push(clearCookie(c.req));
  },
};

const secured = {
  async addcar(c) {
    const have = await db.select("mini_cars", "select=id&user_id=eq." + q(c.user.id) + "&limit=" + (MAX_CARS + 1));
    if (have.length >= MAX_CARS) throw new ApiError("limit", 409);
    const row = (await db.insert("mini_cars", { ...carFields(c.body), user_id: c.user.id }))[0];
    c.extra.id = row.id;
  },
  async editcar(c) {
    const car = await ownCar(c.user, int(c.body.id, 1, 1e15));
    const f = carFields(c.body);
    // километрите на колата не се връщат назад от тук, ако има по-нови записи в дневника
    const rows = await db.select("mini_entries", "select=km&car_id=eq." + q(car.id) + "&user_id=eq." + q(c.user.id) + "&km=not.is.null&order=km.desc&limit=1");
    const top = rows[0] && rows[0].km != null ? Number(rows[0].km) : 0;
    f.km = Math.max(f.km, top);
    await db.update("mini_cars", "id=eq." + q(car.id) + "&user_id=eq." + q(c.user.id), f);
  },
  async delcar(c) {
    const car = await ownCar(c.user, int(c.body.id, 1, 1e15));
    await db.remove("mini_cars", "id=eq." + q(car.id) + "&user_id=eq." + q(c.user.id));
  },

  async addentry(c) {
    const car = await ownCar(c.user, int(c.body.car, 1, 1e15));
    const have = await db.select("mini_entries", "select=id&user_id=eq." + q(c.user.id) + "&limit=" + MAX_ENTRIES);
    if (have.length >= MAX_ENTRIES) throw new ApiError("limit", 409);
    const f = entryFields(c.body);
    const row = (await db.insert("mini_entries", { ...f, car_id: car.id, user_id: c.user.id }))[0];
    await raiseKm(car, f.km);
    c.extra.id = row.id;
  },
  async editentry(c) {
    const id = int(c.body.id, 1, 1e15);
    const old = (await db.select("mini_entries", "select=id,car_id&id=eq." + q(id) + "&user_id=eq." + q(c.user.id) + "&limit=1"))[0];
    if (!old) throw new ApiError("not_found", 404);
    const f = entryFields(c.body);
    await db.update("mini_entries", "id=eq." + q(id) + "&user_id=eq." + q(c.user.id), f);
    const car = (await db.select("mini_cars", "select=*&id=eq." + q(old.car_id) + "&limit=1"))[0];
    if (car) await raiseKm(car, f.km);
  },
  async delentry(c) {
    await db.remove("mini_entries", "id=eq." + q(int(c.body.id, 1, 1e15)) + "&user_id=eq." + q(c.user.id));
  },

  async addplan(c) {
    const car = await ownCar(c.user, int(c.body.car, 1, 1e15));
    const have = await db.select("mini_plans", "select=id&user_id=eq." + q(c.user.id) + "&limit=" + MAX_PLANS);
    if (have.length >= MAX_PLANS) throw new ApiError("limit", 409);
    const row = (await db.insert("mini_plans", { ...planFields(c.body), car_id: car.id, user_id: c.user.id }))[0];
    c.extra.id = row.id;
  },
  async editplan(c) {
    const id = int(c.body.id, 1, 1e15);
    const rows = await db.update("mini_plans", "id=eq." + q(id) + "&user_id=eq." + q(c.user.id), planFields(c.body));
    if (!rows[0]) throw new ApiError("not_found", 404);
  },
  async plantick(c) {
    const id = int(c.body.id, 1, 1e15);
    const patch = { done_day: c.body.done === false || c.body.done === "0" ? null : (blank(c.body.day) ? new Date().toISOString().slice(0, 10) : planDay(c.body.day)) };
    const rows = await db.update("mini_plans", "id=eq." + q(id) + "&user_id=eq." + q(c.user.id), patch);
    if (!rows[0]) throw new ApiError("not_found", 404);
  },
  async delplan(c) {
    await db.remove("mini_plans", "id=eq." + q(int(c.body.id, 1, 1e15)) + "&user_id=eq." + q(c.user.id));
  },

  async addphoto(c) {
    const entryId = int(c.body.entry, 1, 1e15);
    const e = (await db.select("mini_entries", "select=id&id=eq." + q(entryId) + "&user_id=eq." + q(c.user.id) + "&limit=1"))[0];
    if (!e) throw new ApiError("not_found", 404);
    const photo = parsePhoto(c.body.data);
    const mine = await db.select("mini_photos", "select=id,entry_id&user_id=eq." + q(c.user.id) + "&limit=1000");
    if (mine.length >= MAX_PHOTOS_USER || mine.filter((x) => x.entry_id === entryId).length >= MAX_PHOTOS_ENTRY) throw new ApiError("limit", 409);
    const row = (await db.insert("mini_photos", { user_id: c.user.id, entry_id: entryId, mime: photo.mime, data: photo.b64 }))[0];
    c.extra.id = row.id;
  },
  async delphoto(c) {
    await db.remove("mini_photos", "id=eq." + q(int(c.body.id, 1, 1e15)) + "&user_id=eq." + q(c.user.id));
  },

  async setname(c) {
    await db.update("mini_users", "id=eq." + q(c.user.id), { name: str(c.body.name, 1, 40) });
    c.user = (await db.select("mini_users", "select=*&id=eq." + q(c.user.id) + "&limit=1"))[0];
  },
  async changepw(c) {
    const pw = pass(c.body.pw);
    checkLock(c.user);
    if (!(await checkPw(String(c.body.old == null ? "" : c.body.old).slice(0, 200), c.user.pw_salt, c.user.pw_hash))) {
      await wrongPw(c.user);
      throw new ApiError("bad_old", 403);
    }
    const salt = randomBytes(16).toString("hex");
    const hash = await hashPw(pw, salt);
    // новата парола изкарва от профила всички други устройства; това устройство остава влязло
    const rows = await db.update("mini_users", "id=eq." + q(c.user.id), { pw_salt: salt, pw_hash: hash, token_version: c.user.token_version + 1, fails: 0, locked_until: null });
    if (!rows[0]) throw new ApiError("not_found", 404);
    c.user = rows[0];
    c.cookies.push(sessionCookie(c.req, rows[0]));
  },
  async delaccount(c) {
    checkLock(c.user);
    if (!(await checkPw(String(c.body.pw == null ? "" : c.body.pw).slice(0, 200), c.user.pw_salt, c.user.pw_hash))) {
      await wrongPw(c.user);
      throw new ApiError("bad_old", 403);
    }
    await db.remove("mini_users", "id=eq." + q(c.user.id));
    c.user = null;
    c.cookies.push(clearCookie(c.req));
  },
};

/* ---------------- отговори ---------------- */

function json(obj, status, cookies) {
  const h = new Headers({ "Content-Type": "application/json", "Cache-Control": "no-store" });
  (cookies || []).forEach((c) => h.append("Set-Cookie", c));
  return new Response(JSON.stringify(obj), { status: status || 200, headers: h });
}

function failure(e) {
  if (e instanceof ApiError && e.code === "no_db") {
    const { url, key } = cfg();
    return json({ ok: false, error: "no_db", have: { url: !!url, key: !!key } }, e.status);
  }
  if (e instanceof ApiError) return json({ ok: false, error: e.code, info: e.info }, e.status);
  console.error("unexpected", e);
  return json({ ok: false, error: "server" }, 500);
}

export async function handleState(req) {
  try {
    checkOrigin(req);
    await ensureSchema();
    const user = await authUser(req);
    return json({ ok: true, state: await stateFor(user) });
  } catch (e) {
    return failure(e);
  }
}

// Снимка по номер — само за собственика ѝ (бисквитката идва сама със заявката от <img>).
export async function handlePhoto(req) {
  try {
    await ensureSchema();
    const user = await authUser(req);
    if (!user) return new Response(null, { status: 401, headers: { "Cache-Control": "no-store" } });
    const id = Number(new URL(req.url).searchParams.get("id"));
    if (!Number.isInteger(id) || id < 1) return new Response(null, { status: 400 });
    const r = (await db.select("mini_photos", "select=mime,data&id=eq." + q(id) + "&user_id=eq." + q(user.id) + "&limit=1"))[0];
    if (!r) return new Response(null, { status: 404 });
    return new Response(Buffer.from(r.data, "base64"), {
      status: 200,
      headers: {
        "Content-Type": r.mime,
        "Cache-Control": "private, max-age=31536000, immutable",
        "X-Content-Type-Options": "nosniff",
        "Content-Security-Policy": "default-src 'none'; sandbox",
      },
    });
  } catch (e) {
    return failure(e);
  }
}

export async function handleAct(req) {
  let user = null;
  try {
    checkOrigin(req);
    await ensureSchema();
    let body;
    try {
      body = await req.json();
    } catch (e) {
      throw new ApiError("bad_input", 400);
    }
    if (!body || typeof body !== "object" || Array.isArray(body)) throw new ApiError("bad_input", 400);
    user = await authUser(req);
    const action = String(body.action || "");
    const c = { req, body, user, cookies: [], extra: {} };
    try {
      if (open[action]) {
        await open[action](c);
      } else if (secured[action]) {
        if (!user) throw new ApiError("auth", 401);
        await secured[action](c);
      } else {
        throw new ApiError("bad_input", 400);
      }
    } catch (e) {
      user = c.user;
      throw e;
    }
    return json({ ok: true, ...c.extra, state: await stateFor(c.user) }, 200, c.cookies);
  } catch (e) {
    const res = failure(e);
    // след неуспешно действие връщаме пресни данни, за да не остане екранът остарял
    if (user && e instanceof ApiError && e.status < 500) {
      try {
        const st = await stateFor(user);
        return json({ ok: false, error: e.code, state: st }, e.status);
      } catch (e2) {}
    }
    return res;
  }
}
