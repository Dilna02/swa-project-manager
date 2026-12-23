"use strict";
// Express app for both Vercel (api/[...path].js) and local/Render (server.js).
const path = require("path"), fs = require("fs"), crypto = require("crypto");
const express = require("express"), bcrypt = require("bcryptjs"), { Pool } = require("pg");

const ROOT = path.join(__dirname, "..");
const PUBLIC = path.join(ROOT, "public");
const LOCAL_UP = path.join(process.env.DATA_DIR || path.join(ROOT, "data"), "uploads");
const BLOB = !!(process.env.BLOB_STORE_ID || process.env.BLOB_READ_WRITE_TOKEN);   // set automatically when a Vercel Blob store is connected
const SEED = (() => { try { return require("../seed.json"); } catch (e) { return null; } })();

if (!process.env.DATABASE_URL) console.warn("DATABASE_URL is not set. The app cannot store data until it is.");
let connectionString = process.env.DATABASE_URL;
if (connectionString) {
  const databaseUrl = new URL(connectionString);
  const sslMode = databaseUrl.searchParams.get("sslmode");
  if (["prefer", "require", "verify-ca"].includes((sslMode || "").toLowerCase())) {
    databaseUrl.searchParams.set("sslmode", "verify-full");
    connectionString = databaseUrl.toString();
  }
}
const pool = new Pool({
  connectionString,
  max: 3,
  ssl: process.env.PGSSL === "false" ? false : { rejectUnauthorized: true }
});

const rid = n => crypto.randomBytes(n).toString("hex");
const q = (t, p) => pool.query(t, p);

// ---------- schema and first-run setup ----------
let ready = null;
function init() {
  if (!ready) ready = (async () => {
    await q(`
      CREATE TABLE IF NOT EXISTS docs(coll text NOT NULL, id text NOT NULL, data jsonb NOT NULL, PRIMARY KEY(coll, id));
      CREATE TABLE IF NOT EXISTS project_files(id text PRIMARY KEY, data bytea NOT NULL);
      CREATE TABLE IF NOT EXISTS users(id text PRIMARY KEY, name text NOT NULL, role text NOT NULL, hash text,
        legacy_salt text, legacy_hash text, no_login boolean NOT NULL DEFAULT false, created text);
      ALTER TABLE users ADD COLUMN IF NOT EXISTS email text;
      CREATE TABLE IF NOT EXISTS sessions(token text PRIMARY KEY, uid text NOT NULL, created bigint NOT NULL);
      CREATE TABLE IF NOT EXISTS attempts(key text PRIMARY KEY, n int NOT NULL, t bigint NOT NULL);`);
    const n = (await q("SELECT COUNT(*)::int AS n FROM users")).rows[0].n;
    if (!n) await seed();
    await q("DELETE FROM sessions WHERE created < $1", [Date.now() - 30 * 864e5]);
  })().catch(e => { ready = null; throw e; });
  return ready;
}
async function seed() {
  if (SEED) {
    for (const u of SEED.users || [])
      await q("INSERT INTO users(id,name,role,legacy_salt,legacy_hash,no_login,created) VALUES($1,$2,$3,$4,$5,$6,$7) ON CONFLICT (id) DO NOTHING",
        [u.id, u.name, u.role, u.salt || null, u.hash || null, !!u.noLogin, u.createdOn || ""]);
    for (const c of ["projects", "updates", "tasks"])
      for (const d of SEED[c] || []) { const { id, ...rest } = d; await put(c, id, rest); }
    console.log("Imported seed.json");
  } else {
    const au = (process.env.ADMIN_USER || "admin").toLowerCase(), ap = process.env.ADMIN_PASSWORD || "admin1234";
    if (!process.env.ADMIN_PASSWORD) console.warn("ADMIN_PASSWORD is not set; using the default. Set it before going live.");
    await q("INSERT INTO users(id,name,role,hash,created) VALUES($1,$2,$3,$4,$5) ON CONFLICT (id) DO NOTHING",
      [au, "Admin", "admin", await bcrypt.hash(ap, 10), new Date().toISOString().slice(0, 10)]);
    console.log(`Created admin "${au}".`);
  }
}

// ---------- data helpers ----------
async function getAll(c) { return (await q("SELECT id, data FROM docs WHERE coll=$1 ORDER BY id", [c])).rows; }
async function getOne(c, id) { const r = (await q("SELECT data FROM docs WHERE coll=$1 AND id=$2", [c, id])).rows[0]; return r ? r.data : null; }
async function put(c, id, d) {
  await q("INSERT INTO docs(coll,id,data) VALUES($1,$2,$3) ON CONFLICT (coll,id) DO UPDATE SET data=EXCLUDED.data", [c, id, JSON.stringify(d)]);
}
async function del(c, id) { await q("DELETE FROM docs WHERE coll=$1 AND id=$2", [c, id]); }

// ---------- login rate limit (stored in the database so it works across instances) ----------
async function blocked(key) {
  const a = (await q("SELECT n, t FROM attempts WHERE key=$1", [key])).rows[0];
  return !!a && a.n >= 8 && Date.now() - Number(a.t) < 15 * 60e3;
}
async function noteFail(key) {
  const now = Date.now();
  await q(`INSERT INTO attempts(key,n,t) VALUES($1,1,$2)
    ON CONFLICT (key) DO UPDATE SET n = CASE WHEN attempts.t < $3 THEN 1 ELSE attempts.n + 1 END, t = $2`,
    [key, now, now - 15 * 60e3]);
}

// ---------- app ----------
const app = express();
app.set("trust proxy", 1);
app.disable("x-powered-by");
app.use((req, res, next) => {
  res.set({ "X-Content-Type-Options": "nosniff", "X-Frame-Options": "DENY", "Referrer-Policy": "same-origin" });
  next();
});
app.use(express.json({ limit: "1mb" }));

// wraps async handlers so errors become JSON responses
const H = fn => (req, res, next) => Promise.resolve(fn(req, res, next)).catch(e => {
  if (e && e.status) return res.status(e.status).json({ error: e.msg });
  console.error(e);
  res.status(500).json({ error: "Server error. Check the server log." });
});

app.use("/api", H(async (req, res, next) => { await init(); next(); }));

async function sessionUser(req) {
  const m = /(?:^|;\s*)sid=([a-f0-9]{48})/.exec(req.headers.cookie || "");
  if (!m) return null;
  const r = (await q("SELECT u.* FROM sessions s JOIN users u ON u.id=s.uid WHERE s.token=$1 AND s.created>$2",
    [m[1], Date.now() - 30 * 864e5])).rows[0];
  if (r) req.token = m[1];
  return r || null;
}
const needAuth = H(async (req, res, next) => {
  const u = await sessionUser(req);
  if (!u) return res.status(401).json({ error: "Not signed in" });
  // The page says who it was opened for. If someone else has signed in since, in another tab, it must not get their data.
  const page = req.get("X-Page-User");
  if (page && page !== encodeURIComponent(u.id)) return res.status(409).json({ error: "Someone else signed in on this browser.", switched: true });
  req.user = u; next();
});
const needAdmin = (req, res, next) => req.user.role === "admin" ? next() : res.status(403).json({ error: "Admin only" });
const pub = u => ({ id: u.id, name: u.name, role: u.role });

async function sha(s) { return crypto.createHash("sha256").update(s).digest("hex"); }
async function verify(u, pw) {
  if (u.no_login) return false;
  if (u.hash) return bcrypt.compare(pw, u.hash);
  if (u.legacy_hash) {   // account imported from the earlier prototype: check once, then upgrade to bcrypt
    const h = await sha((u.legacy_salt || "") + pw);
    const ok = h.length === u.legacy_hash.length && crypto.timingSafeEqual(Buffer.from(h), Buffer.from(u.legacy_hash));
    if (ok) await q("UPDATE users SET hash=$1, legacy_hash=NULL, legacy_salt=NULL WHERE id=$2", [await bcrypt.hash(pw, 10), u.id]);
    return ok;
  }
  return false;
}

// ---------- auth ----------
app.post("/api/login", H(async (req, res) => {
  const username = String((req.body || {}).username || "").trim().toLowerCase(), pw = String((req.body || {}).password || "");
  const key = req.ip + "|" + username;
  if (await blocked(key)) return res.status(429).json({ error: "Too many attempts. Try again in 15 minutes." });
  // The username or the email address. A username always wins, so an email can never take over another account.
  const u = username && (await q("SELECT * FROM users WHERE id=$1 OR email=$1 ORDER BY (id=$1) DESC LIMIT 1", [username])).rows[0];
  if (!u || !(await verify(u, pw))) { await noteFail(key); return res.status(401).json({ error: "Wrong username or password." }); }
  await q("DELETE FROM attempts WHERE key=$1", [key]);
  const token = rid(24);
  await q("INSERT INTO sessions(token,uid,created) VALUES($1,$2,$3)", [token, u.id, Date.now()]);
  res.cookie("sid", token, { httpOnly: true, sameSite: "lax", secure: req.secure, maxAge: 30 * 864e5, path: "/" });
  res.json(pub(u));
}));
app.post("/api/logout", H(async (req, res) => {
  if (await sessionUser(req)) await q("DELETE FROM sessions WHERE token=$1", [req.token]);
  res.clearCookie("sid", { path: "/" }); res.json({ ok: true });
}));
app.get("/api/me", needAuth, (req, res) => res.json(pub(req.user)));
app.post("/api/password", needAuth, H(async (req, res) => {
  const pw = String((req.body || {}).password || "");
  if (pw.length < 4) return res.status(400).json({ error: "Use at least 4 characters." });
  await q("UPDATE users SET hash=$1, legacy_hash=NULL, legacy_salt=NULL, no_login=false WHERE id=$2", [await bcrypt.hash(pw, 10), req.user.id]);
  await q("DELETE FROM sessions WHERE uid=$1 AND token<>$2", [req.user.id, req.token]);   // sign out other devices
  res.json({ ok: true });
}));

// ---------- developer accounts (admin) ----------
app.post("/api/users", needAuth, needAdmin, H(async (req, res) => {
  const b = req.body || {}, name = String(b.name || "").trim(), pw = String(b.password || "");
  let id = String(b.username || "").trim().toLowerCase();
  if (!name) return res.status(400).json({ error: "Enter the developer’s name." });
  if (!id) id = name.toLowerCase().replace(/[^a-z0-9]+/g, "-").replace(/^-|-$/g, "");
  if (!/^[a-z0-9._@-]{1,80}$/.test(id)) return res.status(400).json({ error: "Username can use letters, numbers and . _ @ - only." });
  if ((await q("SELECT 1 FROM users WHERE id=$1 OR email=$1", [id])).rows[0]) return res.status(409).json({ error: "That username already exists." });
  if (pw && pw.length < 4) return res.status(400).json({ error: "Use at least 4 characters for the password." });
  await q("INSERT INTO users(id,name,role,hash,no_login,created) VALUES($1,$2,$3,$4,$5,$6)",
    [id, name, "developer", pw ? await bcrypt.hash(pw, 10) : null, !pw, new Date().toISOString().slice(0, 10)]);
  res.json({ id, login: !!pw });
}));
app.post("/api/users/:id/password", needAuth, needAdmin, H(async (req, res) => {
  const pw = String((req.body || {}).password || "");
  const u = (await q("SELECT * FROM users WHERE id=$1", [req.params.id])).rows[0];
  if (!u || u.role !== "developer") return res.status(404).json({ error: "Developer not found" });
  if (pw.length < 4) return res.status(400).json({ error: "Use at least 4 characters." });
  await q("UPDATE users SET hash=$1, legacy_hash=NULL, legacy_salt=NULL, no_login=false WHERE id=$2", [await bcrypt.hash(pw, 10), u.id]);
  await q("DELETE FROM sessions WHERE uid=$1", [u.id]);
  res.json({ ok: true });
}));
app.patch("/api/users/:id", needAuth, needAdmin, H(async (req, res) => {
  const name = String((req.body || {}).name || "").trim();
  if (!name || name.length > 100) return res.status(400).json({ error: "Enter a name." });
  let email = null;   // null keeps the saved address
  if (typeof (req.body || {}).email === "string") {
    email = req.body.email.trim().toLowerCase();
    if (email && (email.length > 120 || !/^[^\s@]+@[^\s@]+\.[^\s@]+$/.test(email))) return res.status(400).json({ error: "Enter a valid email address." });
    if (email && (await q("SELECT 1 FROM users WHERE id<>$2 AND (id=$1 OR email=$1)", [email, req.params.id])).rows[0]) return res.status(409).json({ error: "Another account already uses that email address." });
  }
  const n = (await q("UPDATE users SET name=$1, email=COALESCE($3, email) WHERE id=$2 AND (role='developer' OR id=$4)", [name, req.params.id, email, req.user.id])).rowCount;
  if (!n) return res.status(404).json({ error: "Developer not found" });
  res.json({ ok: true });
}));
app.delete("/api/users/:id", needAuth, needAdmin, H(async (req, res) => {
  const u = (await q("SELECT * FROM users WHERE id=$1", [req.params.id])).rows[0];
  if (!u || u.role !== "developer") return res.status(404).json({ error: "Developer not found" });
  await q("DELETE FROM sessions WHERE uid=$1", [u.id]);
  await q("DELETE FROM users WHERE id=$1", [u.id]);
  await q("UPDATE docs SET data = data || '{\"assignee\":null}'::jsonb WHERE coll IN ('projects','bugs') AND data->>'assignee'=$1", [u.id]);
  await q("UPDATE docs SET data = jsonb_set(data, '{team}', (data->'team') - $1::text) WHERE coll='projects' AND jsonb_typeof(data->'team')='array'", [u.id]);
  res.json({ ok: true });
}));

// ---------- data collections ----------
const COLL = ["projects", "updates", "tasks", "users", "meetings", "bugs"];
const MEET_FIELDS = ["projectId", "date", "mom"];
const TASK_DEV_FIELDS = ["status", "doneOn", "priority", "note", "pendingReason", "due", "updatedTs"];
const ADMIN_TASK_FIELDS = ["title", "projectId", "assignee", "status", "doneOn", "priority", "note", "pendingReason", "due", "updatedTs", "images"];
const NEW_TASK_FIELDS = [...ADMIN_TASK_FIELDS, "createdOn"];
const UPD_FIELDS = ["projectId", "date", "ts", "task", "status", "dev", "qa", "blocker", "reason", "next", "nextDate", "finalDate", "remark"];
const pick = (o, keys) => Object.fromEntries(keys.filter(k => k in o).map(k => [k, o[k]]));
const TASK_STATUS = ["To Do", "In Progress", "Done", "Pending"], PRIORITY = ["High", "Medium", "Low"], GROUPS = ["SWA", "Octopus", "Others"];
const BUG_STATUS = ["Waiting", "Open", "In progress", "Fixed/Done", "Ready for Testing", "Closed", "Won't Do"];
const BUG_PRIORITY = ["Emergency", "Urgent", "High", "Normal", "Low"], BUG_LABEL = ["Bug", "Enhancement", "Task"];
const BUG_REPORT_FIELDS = ["title", "priority", "label", "steps", "actualResult", "expectedResult", "images"];   // the reporter may change these
const BUG_FIELDS = [...BUG_REPORT_FIELDS, "projectId", "assignee", "status", "fixNote"];
const PROJECT_STATUS = ["Not Started", "In Development", "Ready for QA", "QA In Progress", "Bug Fixing", "Blocked / On Hold", "Released"];
const DATE_FIELDS = ["due", "doneOn", "createdOn", "date", "nextDate", "finalDate", "committed", "actual", "baseline"];
const TEXT_FIELDS = ["title", "name", "note", "pendingReason", "task", "blocker", "reason", "next", "remark", "mom", "devLabel", "summary", "documentation", "credentials", "projectUrl", "steps", "actualResult", "expectedResult", "fixNote"];

// Checks the values the page sends, so bad data can never reach another person's screen.
function check(c, d) {
  const bad = m => { throw { status: 400, msg: m }; };
  for (const [k, v] of Object.entries(d)) {
    if (v === undefined || v === null) continue;
    if (DATE_FIELDS.includes(k) && v !== "" && !(typeof v === "string" && /^[12]\d{3}-\d{2}-\d{2}$/.test(v))) bad("Enter a valid date.");
    if (TEXT_FIELDS.includes(k) && (typeof v !== "string" || v.length > 50000)) bad("Text is not valid or is too long.");
  }
  if ("title" in d && !String(d.title || "").trim()) bad(c === "bugs" ? "Enter a title." : "Enter the task name.");
  if ("name" in d && !String(d.name || "").trim()) bad("Project name is required.");
  if ("priority" in d && !(c === "bugs" ? BUG_PRIORITY : PRIORITY).includes(d.priority)) bad("Choose a valid priority.");
  if ("group" in d && !GROUPS.includes(d.group)) bad("Choose a valid group.");
  if (c === "tasks" && "status" in d && !TASK_STATUS.includes(d.status)) bad("Choose a valid status.");
  if (c === "bugs" && "status" in d && !BUG_STATUS.includes(d.status)) bad("Choose a valid status.");
  if (c === "bugs" && "label" in d && !BUG_LABEL.includes(d.label)) bad("Choose a valid label.");
  if ((c === "projects" || c === "updates") && "status" in d && !PROJECT_STATUS.includes(d.status)) bad("Choose a valid status.");
  for (const k of ["dev", "qa"])
    if (k in d && d[k] !== "" && d[k] !== null && !(typeof d[k] === "number" && d[k] >= 0 && d[k] <= 100)) bad("Dev % and QA % must be between 0 and 100.");
  if (d.projectUrl && !/^https?:\/\//i.test(d.projectUrl)) bad("Enter a valid http or https project URL.");
  if ("images" in d && !(Array.isArray(d.images) && d.images.length <= 10 && d.images.every(i => typeof i === "string" && /^(https:\/\/|[a-f0-9]{24}\.)/.test(i)))) bad("Images are not valid.");
  if ("testCases" in d && !(Array.isArray(d.testCases) && d.testCases.every(f => isObj(f) && typeof f.id === "string"))) bad("Test-case files are not valid.");
}
const isObj = o => o && typeof o === "object" && !Array.isArray(o);

// A project has a main developer ("assignee") and can have more developers ("team"). All of them work on it in the same way.
const teamOf = p => [...new Set([p.assignee, ...(Array.isArray(p.team) ? p.team : [])].filter(Boolean))];
const worksOn = (p, uid) => teamOf(p).includes(uid);

// A developer works only with bugs assigned to them. A bug they reported stays visible until someone else gets it.
const reportedBy = (b, me) => b.createdBy === me.id && (!b.assignee || b.assignee === me.id);
const seesBug = (b, me) => b.assignee === me.id || reportedBy(b, me);

// Projects where this person has a task or a bug, even if the project itself is assigned to someone else.
async function linkedProjects(me, load = getAll) {
  const tasks = (await load("tasks")).filter(t => t.data.assignee === me.id);
  const bugs = (await load("bugs")).filter(b => seesBug(b.data, me));
  return new Set([...tasks, ...bugs].map(x => x.data.projectId));
}
// The items of one collection that this person may see. "load" returns all items of a collection.
async function visible(c, me, load = getAll) {
  const admin = me.role === "admin";
  if (c === "users") {
    const rows = (await q("SELECT id,name,role,no_login,created,email FROM users" + (admin ? "" : " WHERE id=$1"), admin ? [] : [me.id])).rows;
    return rows.map(u => ({ id: u.id, data: { name: u.name, role: u.role, noLogin: !!u.no_login, createdOn: u.created, email: u.email || "" } }));
  }
  let rows = await load(c);
  if (!admin && c === "projects") {
    // A developer sees their own projects in full. For other projects where they only have a task or bug, send just the name.
    const taskProjects = await linkedProjects(me, load);
    const names = Object.fromEntries((await q("SELECT id, name FROM users")).rows.map(u => [u.id, u.name]));
    rows = rows.filter(r => worksOn(r.data, me.id) || taskProjects.has(r.id)).map(r => worksOn(r.data, me.id)
      ? { id: r.id, data: { ...r.data, teamNames: teamOf(r.data).map(u => names[u]).filter(Boolean) } }
      : { id: r.id, data: { ...pick(r.data, ["name", "group", "order", "status"]), assignee: null, taskOnly: true } });
  } else if (!admin && c === "meetings") {
    const mine = new Set((await load("projects")).filter(p => worksOn(p.data, me.id)).map(p => p.id));
    rows = rows.filter(r => mine.has(r.data.projectId));
  } else if (c === "bugs") {
    // Names are added because they cannot list other users.
    const names = Object.fromEntries((await q("SELECT id, name FROM users")).rows.map(u => [u.id, u.name]));
    rows = rows.filter(r => admin || seesBug(r.data, me))
      .map(r => ({ id: r.id, data: { ...r.data, assigneeName: names[r.data.assignee] || "", reporterName: names[r.data.createdBy] || "Removed user" } }));
  } else if (!admin) {
    rows = rows.filter(r => (c === "updates" ? r.data.userId : r.data.assignee) === me.id);
  }
  if (c === "updates") rows.sort((a, b) => String(b.data.date).localeCompare(String(a.data.date)) || (b.data.ts || 0) - (a.data.ts || 0));
  return rows;
}
app.get("/api/c/:coll", needAuth, H(async (req, res) => {
  if (!COLL.includes(req.params.coll)) return res.status(404).json({ error: "Unknown collection" });
  res.json(await visible(req.params.coll, req.user));
}));
// Everything the page shows, in one request. The page asks for this regularly, so it is kept to a few queries.
app.get("/api/all", needAuth, H(async (req, res) => {
  const all = {}, out = {};
  for (const x of (await q("SELECT coll, id, data FROM docs WHERE coll = ANY($1) ORDER BY coll, id", [COLL])).rows) (all[x.coll] = all[x.coll] || []).push({ id: x.id, data: x.data });
  for (const c of COLL) out[c] = await visible(c, req.user, async n => (all[n] || []).slice());
  res.set("Cache-Control", "private, no-cache").json(out);
}));

// Returns the document to store ("update" returns only the changed fields), or throws {status,msg}.
async function authorise(me, c, op, id, body) {
  const admin = me.role === "admin", fail = (s, m) => { throw { status: s, msg: m }; };
  if (!COLL.includes(c) || c === "users") fail(404, "Unknown collection");
  if (op !== "delete" && !isObj(body)) fail(400, "Bad data");
  const ex = op === "add" ? null : await getOne(c, id);
  if (op === "update" && !ex) fail(404, "This item no longer exists. It may have been deleted.");
  if (op !== "delete") check(c, body);
  const project = async pid => (typeof pid === "string" && await getOne("projects", pid)) || fail(400, "Choose a project.");
  const ownProject = async pid => { if (!worksOn(await project(pid), me.id)) fail(403, "That project is not assigned to you"); };
  const person = async uid => { if (!(await q("SELECT 1 FROM users WHERE id=$1", [String(uid || "")])).rows[0]) fail(400, "Choose a developer."); };

  if (c === "projects") {
    if (!admin) fail(403, "Admin only");
    if (op === "delete") {
      const n = (await q("SELECT COUNT(*)::int AS n FROM docs WHERE coll IN ('tasks','bugs') AND data->>'projectId'=$1", [id])).rows[0].n;
      if (n) fail(409, `This project still has ${n} task(s) or bug(s). Move or delete them first.`);
      return null;
    }
    if (op !== "update" && !body.name) fail(400, "Project name is required.");
    if (body.assignee) await person(body.assignee);
    if ("team" in body) {
      const old = (ex && teamOf(ex)) || [];
      if (!Array.isArray(body.team) || body.team.length > 50 || body.team.some(u => typeof u !== "string")) fail(400, "Choose developers from the list.");
      for (const u of body.team) if (!old.includes(u)) await person(u);
    }
    return body;
  }
  if (c === "meetings") {
    if (op === "add") {
      await (admin ? project : ownProject)(body.projectId);
      return { ...pick(body, MEET_FIELDS), createdBy: me.id, createdTs: Date.now() };
    }
    if (!admin && (!ex || ex.createdBy !== me.id)) fail(403, "Not your meeting");
    if (op === "delete") return null;
    if ("projectId" in body) await (admin ? project : ownProject)(body.projectId);
    return op === "set" ? { ...(ex || {}), ...pick(body, MEET_FIELDS) } : pick(body, MEET_FIELDS);
  }
  if (c === "updates") {
    if (admin) {
      if (op === "delete") return null;
      if (op !== "update") { await project(body.projectId); await person(body.userId); }
      return body;
    }
    if (op === "delete") fail(403, "Not allowed");
    const d = pick(body, UPD_FIELDS);
    await ownProject(d.projectId);
    if (ex && ex.userId !== me.id) fail(403, "Not your update");
    // One update a day for each developer. Older ids have no developer in them.
    const uid = d.projectId + "_" + d.date;
    if (!d.date || (id !== uid && id !== uid + "_" + me.id)) fail(400, "Bad update id");
    return { ...d, userId: me.id, ts: Date.now() };
  }
  if (c === "bugs") {
    if (op === "add") {
      if (!body.title) fail(400, "Enter a title.");
      const proj = await project(body.projectId);
      if (!admin && !worksOn(proj, me.id) && !(await linkedProjects(me)).has(body.projectId)) fail(403, "You do not work on that project.");
      if (admin && body.assignee) await person(body.assignee);
      return { priority: "Normal", label: "Bug", steps: "", actualResult: "", expectedResult: "", images: [], ...pick(body, BUG_REPORT_FIELDS),
        projectId: body.projectId, assignee: (admin && body.assignee) || (!admin && worksOn(proj, me.id) && teamOf(proj).length > 1 ? me.id : teamOf(proj)[0]) || null, status: "Open", fixNote: "",
        no: await nextBugNo(body.projectId), comments: [], createdBy: me.id, createdTs: Date.now(), updatedTs: Date.now(), history: [{ status: "Open", by: me.name, ts: Date.now() }] };
    }
    const mine = ex && ex.assignee === me.id, reported = ex && reportedBy(ex, me);
    if (!admin && !mine && !reported) fail(403, "Not your bug");
    if (op === "delete") {
      if (!admin && !(reported && ex.status === "Open")) fail(403, "Only the admin can delete this bug");
      return null;
    }
    if (op !== "update") fail(400, "Bad data");
    const d = pick(body, admin ? BUG_FIELDS : ["status", ...(reported ? BUG_REPORT_FIELDS : []), ...(mine ? ["fixNote"] : [])]);
    if (d.projectId && d.projectId !== ex.projectId) { await project(d.projectId); d.no = await nextBugNo(d.projectId); }
    const history = [...(ex.history || [])];
    if ("assignee" in d && (d.assignee || null) !== (ex.assignee || null)) {
      if (d.assignee) await person(d.assignee);
      const to = d.assignee ? (await q("SELECT name FROM users WHERE id=$1", [d.assignee])).rows[0].name : "nobody";
      history.push({ assigned: to, by: me.name, ts: Date.now() });
    }
    if (d.status && d.status !== ex.status) {
      const allowed = [...(mine ? ["Waiting", "Open", "In progress", "Fixed/Done", "Ready for Testing"] : []), ...(reported ? ["Open", "Closed", "Won't Do"] : [])];
      if (!admin && !allowed.includes(d.status)) fail(403, "Only the admin or the person who reported it can close it.");
      history.push({ status: d.status, by: me.name, ts: Date.now() });
    }
    if (history.length > (ex.history || []).length) d.history = history;
    if ("comment" in body) {
      const text = typeof body.comment === "string" ? body.comment.trim() : "";
      const images = body.commentImages || [];
      check("bugs", { images });
      if ((!text && !images.length) || text.length > 5000) fail(400, "Write a comment or add a screenshot first.");
      d.comments = [...(ex.comments || []), { text, images, by: me.name, ts: Date.now() }];
    }
    return { ...d, updatedTs: Date.now() };
  }
  // tasks
  if (op === "add") {
    if (!body.title) fail(400, "Enter the task name.");
    if (admin) { await project(body.projectId); await person(body.assignee); } else await ownProject(body.projectId);
    return { priority: "Medium", status: "To Do", createdOn: new Date().toISOString().slice(0, 10), ...pick(body, NEW_TASK_FIELDS),
      assignee: admin ? body.assignee : me.id, createdBy: me.id, createdByRole: admin ? "admin" : "developer" };
  }
  if (!admin && (!ex || ex.assignee !== me.id)) fail(403, "Not your task");
  if (op === "delete") {
    if (!admin && ex.createdByRole !== "developer") fail(403, "Only the admin can delete this task");
    return null;
  }
  if (!ex) fail(404, "This task no longer exists.");
  const d = pick(body, admin ? ADMIN_TASK_FIELDS : ex.createdByRole === "developer" ? [...TASK_DEV_FIELDS, "title"] : TASK_DEV_FIELDS);
  // Unchanged values are allowed even when that project or developer was removed later.
  if ("projectId" in d && d.projectId !== ex.projectId) await project(d.projectId);
  if ("assignee" in d && d.assignee !== ex.assignee) await person(d.assignee);
  if (d.status && d.status !== ex.status)
    d.statusHistory = [...(ex.statusHistory || []), { status: d.status, by: me.id, ts: Date.now() }];
  return op === "set" ? { ...ex, ...d } : d;
}
// Each project has its own counter, increased by the database, so two bugs never get the same number.
async function nextBugNo(pid) {
  return (await q(`INSERT INTO docs(coll,id,data) VALUES('bugNo',$1,'{"n":1}')
    ON CONFLICT (coll,id) DO UPDATE SET data = jsonb_build_object('n', (docs.data->>'n')::int + 1) RETURNING (data->>'n')::int AS n`, [pid])).rows[0].n;
}
async function run(req, res, op) {
  const c = req.params.coll, id = op === "add" ? rid(10) : req.params.id;
  try {
    const doc = await authorise(req.user, c, op, id, req.body);
    const before = op === "add" ? [] : await filesIn(c, id);
    if (op === "delete") await del(c, id);
    // Merge inside the database, so two people saving different fields do not overwrite each other.
    else if (op === "update") await q("UPDATE docs SET data = data || $3::jsonb WHERE coll=$1 AND id=$2", [c, id, JSON.stringify(doc)]);
    else await put(c, id, doc);
    if (before.length) await removeUnused(before);
    res.json({ id });
  } catch (e) {
    if (e && e.status) return res.status(e.status).json({ error: e.msg });
    console.error(`Could not save ${c} data:`, e);
    res.status(500).json({ error: `Could not save ${c} data. Check the server log and database connection.` });
  }
}
// Uploaded files an item uses: screenshots, screenshots in comments and project files.
async function filesIn(c, id) {
  const row = (await q("SELECT data FROM docs WHERE coll=$1 AND id=$2", [c, id])).rows[0], d = row ? row.data : {};
  return [...(d.images || []), ...(d.comments || []).flatMap(x => x.images || []), ...(d.testCases || []).map(f => f.id)]
    .filter(f => /^[a-f0-9]{24}\.[a-z]+$/.test(f));
}
// Frees the space of files that nothing uses any more. A file still used by another item is kept.
async function removeUnused(files) {
  try {
    const gone = [];
    for (const f of new Set(files))
      if (!(await q("SELECT 1 FROM docs WHERE strpos(data::text, $1) > 0 LIMIT 1", [f])).rows.length) gone.push(f);
    if (!gone.length) return;
    const inDb = (await q("DELETE FROM project_files WHERE id = ANY($1) RETURNING id", [gone])).rows.map(x => x.id);
    const inStore = gone.filter(f => !inDb.includes(f));
    if (BLOB && inStore.length) await require("@vercel/blob").del(inStore.map(f => "swa/" + f));
  } catch (e) { console.error("Could not remove unused files:", e.message); }   // the item itself is already saved or deleted
}
app.post("/api/c/:coll", needAuth, H((req, res) => run(req, res, "add")));
app.put("/api/c/:coll/:id", needAuth, H((req, res) => run(req, res, "set")));
app.patch("/api/c/:coll/:id", needAuth, H((req, res) => run(req, res, "update")));
app.delete("/api/c/:coll/:id", needAuth, H((req, res) => run(req, res, "delete")));

// ---------- files ----------
// Vercel rejects requests over 4.5 MB, so uploads are limited to 4 MB.
// Files go to the private Vercel Blob store, or to the database when there is no store or it cannot be reached.
// They are only served through this app, to people who are signed in.
async function saveFile(id, data, type) {
  if (BLOB) {
    try {
      await require("@vercel/blob").put("swa/" + id, data, { access: "private", contentType: type, addRandomSuffix: false });
      return;
    } catch (e) { console.error("Blob store upload failed, saving the file in the database instead:", e.message); }
  }
  await q("INSERT INTO project_files(id,data) VALUES($1,$2)", [id, data]);
}
async function readFile(id) {
  const row = (await q("SELECT data FROM project_files WHERE id=$1", [id])).rows[0];
  if (row) return row.data;
  const old = path.join(LOCAL_UP, id);   // files saved on disk by earlier local versions
  if (fs.existsSync(old)) return fs.readFileSync(old);
  if (!BLOB) return null;
  const r = await require("@vercel/blob").get("swa/" + id, { access: "private" });
  return r && r.stream ? Buffer.from(await new Response(r.stream).arrayBuffer()) : null;
}
const EXT = { "image/png": "png", "image/jpeg": "jpg", "image/gif": "gif", "image/webp": "webp" };
app.post("/api/upload", needAuth, express.raw({ type: Object.keys(EXT), limit: "4mb" }), H(async (req, res) => {
  const type = (req.headers["content-type"] || "").split(";")[0], ext = EXT[type];
  if (!ext || !Buffer.isBuffer(req.body) || !req.body.length) return res.status(400).json({ error: "Only PNG, JPG, GIF or WEBP images." });
  const id = rid(12) + "." + ext;
  await saveFile(id, req.body, type);
  res.json({ id });
}));
app.get("/api/blob/:id", needAuth, H(async (req, res) => {
  const m = /^[a-f0-9]{24}\.(png|jpg|gif|webp)$/.exec(req.params.id), data = m && await readFile(req.params.id);
  if (!data) return res.status(404).end();
  res.set({ "Cache-Control": "private, max-age=86400", "Content-Type": Object.keys(EXT).find(t => EXT[t] === m[1]), "X-Content-Type-Options": "nosniff" }).send(data);
}));

const PROJECT_FILE_TYPES = {
  ".csv": "text/csv",
  ".doc": "application/msword",
  ".docx": "application/vnd.openxmlformats-officedocument.wordprocessingml.document",
  ".feature": "text/plain",
  ".json": "application/json",
  ".pdf": "application/pdf",
  ".txt": "text/plain",
  ".xls": "application/vnd.ms-excel",
  ".xlsx": "application/vnd.openxmlformats-officedocument.spreadsheetml.sheet",
  ".zip": "application/zip"
};
app.post("/api/project-files/upload", needAuth, needAdmin, express.raw({ type: "*/*", limit: "4mb" }), H(async (req, res) => {
  const rawName = String(req.headers["x-file-name"] || "");
  let name;
  try { name = decodeURIComponent(rawName); }
  catch (_) { return res.status(400).json({ error: "Invalid file name." }); }
  name = path.basename(name.replace(/\\/g, "/")).slice(0, 180);
  const ext = path.extname(name).toLowerCase(), type = PROJECT_FILE_TYPES[ext];
  if (!type || !Buffer.isBuffer(req.body) || !req.body.length) {
    return res.status(400).json({ error: "Upload a non-empty PDF, Word, Excel, CSV, TXT, JSON, FEATURE or ZIP file." });
  }
  try {
    const id = rid(12) + ext;
    await saveFile(id, req.body, type);
    res.json({ file: { id, name, type, size: req.body.length } });
  } catch (e) {
    console.error("Project file upload failed:", e);
    res.status(500).json({ error: "Could not store the project file. Check the server log, database connection and file-storage configuration." });
  }
}));
app.get("/api/project-files/:id", needAuth, H(async (req, res) => {
  if (!/^[a-f0-9]{24}\.(csv|doc|docx|feature|json|pdf|txt|xls|xlsx|zip)$/.test(req.params.id)) return res.status(404).end();
  const projects = await getAll("projects");
  const file = projects
    .filter(p => req.user.role === "admin" || worksOn(p.data, req.user.id))
    .flatMap(p => Array.isArray(p.data.testCases) ? p.data.testCases : [])
    .find(f => f && f.id === req.params.id);
  if (!file) return res.status(404).end();
  const filename = String(file.name || "test-case" + path.extname(req.params.id)).replace(/[\r\n"]/g, "_");
  const data = await readFile(req.params.id);
  if (!data) return res.status(404).end();
  res.set({
    "Cache-Control": "private, max-age=86400",
    "Content-Type": PROJECT_FILE_TYPES[path.extname(req.params.id).toLowerCase()],
    "Content-Disposition": `attachment; filename*=UTF-8''${encodeURIComponent(filename)}`
  }).send(data);
}));

app.use("/api", (req, res) => res.status(404).json({ error: "Not found" }));
app.use("/api", (err, req, res, next) => {   // bad JSON, file too large and similar
  const status = err.status || 500;
  if (status >= 500) console.error(err);
  res.status(status).json({ error: status === 413 ? "The file is too large. The limit is 4 MB." : status < 500 ? "The request is not valid." : "Server error. Check the server log." });
});
app.use(express.static(PUBLIC, { index: "index.html" }));   // Vercel serves public/ directly; this is for local runs
module.exports = app;
