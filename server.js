const express = require("express");
const fs = require("fs");
const path = require("path");
const crypto = require("crypto");
const Database = require("better-sqlite3");

const PORT = process.env.PORT || 3000;
const DATA = process.env.DATA_DIR || path.join(__dirname, "data");
const UPLOADS = path.join(DATA, "uploads");
fs.mkdirSync(UPLOADS, { recursive: true });

const db = new Database(path.join(DATA, "grc.db"));
db.pragma("journal_mode = WAL");
db.exec(`
create table if not exists users(id integer primary key, email text unique, name text, role text, hash text);
create table if not exists sessions(token text primary key, user_id integer, expires integer);
create table if not exists controls(id text primary key, title text, dept text, status text, iso text, nist text, cis text, due text);
create table if not exists risks(id integer primary key, title text, likelihood integer, impact integer, dept text, status text, control_id text);
create table if not exists findings(id integer primary key, audit text, finding text, severity text, status text, assignee text, found text);
create table if not exists evidence(id integer primary key, control_id text, filename text, stored text, size integer, uploader text, created text);
`);

const DEPTS = ["IT", "Security", "HR", "Legal", "Operations", "Finance"];
const ROLES = ["admin", "manager", "viewer"];
const today = () => new Date().toISOString().slice(0, 10);

// Sample controls: [title, department, status (I/P/N/A), ISO 27001, NIST CSF, CIS Controls]
const seed=[
["Access control policy","Security","I","A.5.15","PR.AC-1","6.1"],
["Privileged access review","IT","N","A.8.2","PR.AC-4","5.4"],
["Multi-factor authentication","IT","P","A.8.5","PR.AC-7","6.3"],
["Security awareness training","HR","I","A.6.3","PR.AT-1","14.1"],
["Hardware asset inventory","IT","P","A.5.9","ID.AM-1","1.1"],
["Software inventory","IT","N","A.5.9","ID.AM-2","2.1"],
["Risk assessment process","Security","P","6.1.2","ID.RA-1",""],
["Logging and monitoring","Security","N","A.8.15","DE.CM-1","8.2"],
["Incident response plan","Security","I","A.5.24","RS.RP-1","17.4"],
["Backup and recovery","IT","I","A.8.13","PR.IP-4","11.2"],
["Change management","Operations","P","A.8.32","PR.IP-3","4.1"],
["Vulnerability scanning","IT","P","A.8.8","DE.CM-8","7.5"],
["Encryption at rest","IT","I","A.8.24","PR.DS-1","3.11"],
["Supplier security reviews","Legal","N","A.5.19","ID.SC-2","15.1"],
["Background screening","HR","I","A.6.1","PR.IP-11",""],
["Physical access control","Operations","I","A.7.2","PR.AC-2",""],
["Secure configuration baseline","IT","P","A.8.9","PR.IP-1","4.2"],
["Network segmentation","IT","N","A.8.22","PR.AC-5","12.2"],
["Data retention policy","Legal","I","A.5.33","PR.IP-6","3.4"],
["Management commitment","Finance","I","A.5.4","ID.GV-2",""],
["Cloud exit plan","Operations","A","A.5.23","",""]
];

if (!db.prepare("select count(*) c from controls").get().c) {
  db.transaction(() => {
    seed.forEach((s, i) => db.prepare("insert into controls values (?,?,?,?,?,?,?,?)").run(
      "CTL-" + String(i + 1).padStart(3, "0"), s[0], s[1], s[2], s[3], s[4], s[5],
      "2026-" + String(1 + (i * 5) % 12).padStart(2, "0") + "-" + String(10 + (i * 7) % 18)));
    [["Ransomware attack on file servers", 4, 5, "IT"], ["Privileged account misuse", 3, 5, "Security"],
     ["Third-party data breach", 3, 4, "Legal"], ["Unpatched critical vulnerabilities", 4, 4, "IT"],
     ["Insider data leakage", 2, 4, "HR"], ["Loss of backup integrity", 2, 5, "IT"],
     ["Phishing credential theft", 5, 3, "Security"], ["Regulatory fines for non-compliance", 2, 3, "Legal"],
     ["Data center power outage", 1, 4, "Operations"], ["Weak change control causes outage", 3, 2, "Operations"]]
      .forEach((r, i) => db.prepare("insert into risks(title,likelihood,impact,dept,status,control_id) values(?,?,?,?,?,'')")
        .run(r[0], r[1], r[2], r[3], i === 9 ? "Closed" : i % 3 === 0 ? "Mitigating" : "Open"));
    [["ISO 27001:2022 Internal Audit", "Access review not performed for privileged accounts", "High", "Open", "Jamie Smith", "2026-11-20"],
     ["SOC 2 Type II Audit", "Incomplete evidence for CC6.1 control", "Medium", "In Progress", "Taylor Johnson", "2026-11-22"],
     ["NIST CSF Assessment", "Risk assessment not updated annually", "Medium", "Open", "Jordan Lee", "2026-11-24"],
     ["ISO 27001:2022 Internal Audit", "Logging not enabled for all critical systems", "High", "Open", "Casey Brown", "2026-11-26"],
     ["SOC 2 Type II Audit", "Change management approvals not documented", "Low", "Closed", "Morgan Davis", "2026-11-28"]]
      .forEach((f) => db.prepare("insert into findings(audit,finding,severity,status,assignee,found) values(?,?,?,?,?,?)").run(...f));
  })();
}

const hash = (p, s = crypto.randomBytes(16).toString("hex")) => s + ":" + crypto.scryptSync(p, s, 32).toString("hex");
const check = (p, h) => { const [s, k] = h.split(":"); return crypto.timingSafeEqual(Buffer.from(k, "hex"), crypto.scryptSync(p, s, 32)); };

if (!db.prepare("select count(*) c from users").get().c) {
  const pw = process.env.ADMIN_PASSWORD || "admin123";
  db.prepare("insert into users(email,name,role,hash) values(?,?,?,?)").run("admin@grc.local", "Alex Morgan", "admin", hash(pw));
  console.log(`First run: sign in as admin@grc.local with password "${pw}" and change it.`);
}

// ---- tables exposed through the generic CRUD routes ----
const T = {
  controls: { f: ["title", "dept", "status", "iso", "nist", "cis", "due"], req: "title",
    def: { dept: "IT", status: "N", iso: "", nist: "", cis: "", due: "2026-12-31" }, st: ["I", "P", "N", "A"] },
  risks: { f: ["title", "likelihood", "impact", "dept", "status", "control_id"], req: "title",
    def: { likelihood: 3, impact: 3, dept: "IT", status: "Open", control_id: "" }, st: ["Open", "Mitigating", "Closed"] },
  findings: { f: ["audit", "finding", "severity", "status", "assignee", "found"], req: "finding",
    def: { audit: "ISO 27001:2022 Internal Audit", severity: "Medium", status: "Open", assignee: "" }, st: ["Open", "In Progress", "Closed"] },
};
function pick(t, b) {
  const o = {};
  for (const k of T[t].f) {
    if (b[k] === undefined) continue;
    let v = b[k];
    if (k === "likelihood" || k === "impact") { v = +v; if (!(v >= 1 && v <= 5)) throw Error(k + " must be 1 to 5"); }
    else v = String(v).trim().slice(0, 300);
    if (k === "dept" && !DEPTS.includes(v)) throw Error("Unknown department");
    if (k === "status" && !T[t].st.includes(v)) throw Error("Unknown status");
    if (k === "severity" && !["High", "Medium", "Low"].includes(v)) throw Error("Unknown severity");
    o[k] = v;
  }
  return o;
}

const app = express();
const tries = {};
const h = (fn) => (q, r) => { try { fn(q, r); } catch (e) { r.status(400).json({ error: /UNIQUE/.test(e.message) ? "That email already exists" : e.message }); } };
const need = (...roles) => (q, r, n) => !q.user ? r.status(401).json({ error: "Login required" })
  : roles.length && !roles.includes(q.user.role) ? r.status(403).json({ error: "Your role cannot do this" }) : n();
const R = need(), W = need("admin", "manager"), A = need("admin");

app.disable("x-powered-by");
app.use((q, r, n) => { r.setHeader("X-Content-Type-Options", "nosniff"); n(); });
app.use(express.json());
app.use((q, r, n) => {
  const sid = Object.fromEntries((q.headers.cookie || "").split(";").map((x) => x.trim().split("=")))["sid"];
  q.user = sid && db.prepare("select u.id,u.email,u.name,u.role from sessions s join users u on u.id=s.user_id where s.token=? and s.expires>?").get(sid, Date.now());
  q.sid = sid; n();
});
app.use(express.static(path.join(__dirname, "public")));

// ---- auth ----
app.post("/api/login", (q, r) => {
  const t = (tries[q.ip] = (tries[q.ip] || []).filter((x) => Date.now() - x < 9e5));
  if (t.length >= 10) return r.status(429).json({ error: "Too many attempts. Try again in 15 minutes." });
  const u = db.prepare("select * from users where email=?").get(String(q.body.email || "").toLowerCase().trim());
  if (!u || !check(String(q.body.password || ""), u.hash)) { t.push(Date.now()); return r.status(401).json({ error: "Invalid email or password" }); }
  const token = crypto.randomBytes(32).toString("hex");
  db.prepare("insert into sessions values(?,?,?)").run(token, u.id, Date.now() + 288e5);
  r.setHeader("Set-Cookie", `sid=${token}; HttpOnly; SameSite=Lax; Path=/; Max-Age=28800`);
  r.json({ ok: true });
});
app.post("/api/logout", (q, r) => {
  db.prepare("delete from sessions where token=?").run(q.sid || "");
  r.setHeader("Set-Cookie", "sid=; HttpOnly; Path=/; Max-Age=0"); r.json({ ok: true });
});
app.get("/api/me", R, (q, r) => r.json(q.user));
app.post("/api/password", R, h((q, r) => {
  const u = db.prepare("select * from users where id=?").get(q.user.id);
  if (!check(String(q.body.current || ""), u.hash)) return r.status(400).json({ error: "Current password is wrong" });
  if (String(q.body.next || "").length < 8) throw Error("New password must be 8 or more characters");
  db.prepare("update users set hash=? where id=?").run(hash(q.body.next), u.id); r.json({ ok: true });
}));

// ---- users (admin) ----
app.get("/api/users", A, (q, r) => r.json(db.prepare("select id,email,name,role from users order by id").all()));
app.post("/api/users", A, h((q, r) => {
  const { email, name, role, password } = q.body;
  if (!/^\S+@\S+$/.test(email || "") || !name || !ROLES.includes(role) || String(password || "").length < 8)
    throw Error("Enter a valid email, name, role and a password of 8 or more characters");
  db.prepare("insert into users(email,name,role,hash) values(?,?,?,?)").run(email.toLowerCase().trim(), String(name).trim(), role, hash(password));
  r.status(201).json({ ok: true });
}));
app.delete("/api/users/:id", A, h((q, r) => {
  if (+q.params.id === q.user.id) throw Error("You cannot delete your own account");
  db.prepare("delete from sessions where user_id=?").run(q.params.id);
  db.prepare("delete from users where id=?").run(q.params.id); r.json({ ok: true });
}));

// ---- controls, risks, findings ----
for (const t of Object.keys(T)) {
  app.get(`/api/${t}`, R, (q, r) => r.json(db.prepare(`select * from ${t} order by ${t === "findings" ? "id desc" : "id"}`).all()));
  app.post(`/api/${t}`, W, h((q, r) => {
    const o = { ...T[t].def, ...(t === "findings" ? { found: today() } : {}), ...pick(t, q.body) };
    if (!o[T[t].req]) throw Error("Required field missing: " + T[t].req);
    if (t === "controls") o.id = "CTL-" + String(db.prepare("select coalesce(max(cast(substr(id,5) as integer)),0)+1 n from controls").get().n).padStart(3, "0");
    const ks = Object.keys(o);
    const i = db.prepare(`insert into ${t}(${ks}) values(${ks.map(() => "?")})`).run(...ks.map((k) => o[k]));
    r.status(201).json(db.prepare(`select * from ${t} where id=?`).get(t === "controls" ? o.id : i.lastInsertRowid));
  }));
  app.patch(`/api/${t}/:id`, W, h((q, r) => {
    const o = pick(t, q.body), ks = Object.keys(o);
    if (!ks.length) throw Error("Nothing to update");
    const x = db.prepare(`update ${t} set ${ks.map((k) => k + "=?").join(",")} where id=?`).run(...ks.map((k) => o[k]), q.params.id);
    if (!x.changes) return r.status(404).json({ error: "Not found" });
    r.json(db.prepare(`select * from ${t} where id=?`).get(q.params.id));
  }));
  app.delete(`/api/${t}/:id`, W, (q, r) => {
    if (!db.prepare(`delete from ${t} where id=?`).run(q.params.id).changes) return r.status(404).json({ error: "Not found" });
    r.json({ ok: true });
  });
}

// ---- evidence files ----
app.get("/api/evidence", R, (q, r) => r.json(db.prepare("select id,control_id,filename,size,uploader,created from evidence order by id desc").all()));
app.post("/api/evidence/:cid", W, express.raw({ type: () => true, limit: "15mb" }), h((q, r) => {
  if (!db.prepare("select 1 from controls where id=?").get(q.params.cid)) return r.status(404).json({ error: "Control not found" });
  if (!Buffer.isBuffer(q.body) || !q.body.length) throw Error("The file is empty");
  const name = decodeURIComponent(q.headers["x-filename"] || "file").replace(/[^\w.\- ]/g, "_").slice(0, 100);
  const stored = crypto.randomUUID();
  fs.writeFileSync(path.join(UPLOADS, stored), q.body);
  const i = db.prepare("insert into evidence(control_id,filename,stored,size,uploader,created) values(?,?,?,?,?,?)").run(q.params.cid, name, stored, q.body.length, q.user.name, today());
  r.status(201).json({ id: i.lastInsertRowid });
}));
app.get("/api/evidence/:id/download", R, (q, r) => {
  const e = db.prepare("select * from evidence where id=?").get(q.params.id);
  if (!e) return r.status(404).json({ error: "Not found" });
  r.download(path.join(UPLOADS, e.stored), e.filename);
});
app.delete("/api/evidence/:id", W, (q, r) => {
  const e = db.prepare("select * from evidence where id=?").get(q.params.id);
  if (!e) return r.status(404).json({ error: "Not found" });
  try { fs.unlinkSync(path.join(UPLOADS, e.stored)); } catch {}
  db.prepare("delete from evidence where id=?").run(e.id); r.json({ ok: true });
});

// ---- CSV reports ----
app.get("/api/export/:t.csv", R, (q, r) => {
  const t = q.params.t;
  if (!T[t]) return r.status(404).json({ error: "Unknown report" });
  const rows = db.prepare(`select * from ${t}`).all();
  const cols = rows.length ? Object.keys(rows[0]) : ["id", ...T[t].f];
  const cell = (v) => { v = String(v ?? ""); if (/^[=+\-@]/.test(v)) v = "'" + v; return '"' + v.replace(/"/g, '""') + '"'; };
  r.type("text/csv").attachment(t + ".csv").send([cols, ...rows.map((x) => cols.map((c) => x[c]))].map((x) => x.map(cell).join(",")).join("\n"));
});

app.listen(PORT, () => console.log(`GRC Ops running at http://localhost:${PORT}`));
