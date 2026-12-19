require("dotenv").config();
const express = require("express");
const session = require("express-session");
const PgSession = require("connect-pg-simple")(session);
const { Pool } = require("pg");
const bcrypt = require("bcryptjs");
const helmet = require("helmet");
const rateLimit = require("express-rate-limit");

const app = express();
const port = process.env.PORT || 3000;
if (!process.env.DATABASE_URL || !process.env.SESSION_SECRET) {
  console.error("Faltan DATABASE_URL o SESSION_SECRET.");
  process.exit(1);
}
const pool = new Pool({
  connectionString: process.env.DATABASE_URL,
  ssl: process.env.DATABASE_SSL === "true" ? { rejectUnauthorized: false } : undefined
});
app.set("trust proxy", 1);
app.set("view engine", "ejs");
app.set("views", __dirname + "/views");
app.use(helmet({ contentSecurityPolicy: false }));
app.use(express.urlencoded({ extended: false, limit: "30kb" }));
app.use(express.static("public"));
app.use(session({
  store: new PgSession({ pool, tableName: "user_sessions", createTableIfMissing: true }),
  secret: process.env.SESSION_SECRET,
  resave: false,
  saveUninitialized: false,
  cookie: { httpOnly: true, sameSite: "lax", secure: process.env.NODE_ENV === "production", maxAge: 1000 * 60 * 60 * 8 }
}));
app.use(rateLimit({ windowMs: 15 * 60 * 1000, limit: 120, standardHeaders: "draft-7", legacyHeaders: false }));
app.use((req, res, next) => { res.locals.admin = req.session.admin || null; next(); });

async function initDb() {
  await pool.query(`
    CREATE TABLE IF NOT EXISTS applications (
      id BIGSERIAL PRIMARY KEY,
      created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
      ic_name VARCHAR(80) NOT NULL,
      discord_user VARCHAR(80) NOT NULL,
      age INTEGER NOT NULL CHECK (age BETWEEN 13 AND 99),
      level INTEGER NOT NULL CHECK (level BETWEEN 1 AND 999),
      timezone VARCHAR(80) NOT NULL,
      experience TEXT NOT NULL,
      motivation TEXT NOT NULL,
      scenario TEXT NOT NULL,
      radio_knowledge TEXT NOT NULL DEFAULT '',
      chain_of_command TEXT NOT NULL DEFAULT '',
      roleplay_rules TEXT NOT NULL DEFAULT '',
      availability TEXT NOT NULL DEFAULT '',
      disciplinary_history TEXT NOT NULL DEFAULT '',
      strengths TEXT NOT NULL DEFAULT '',
      status VARCHAR(20) NOT NULL DEFAULT 'Pendiente',
      admin_notes TEXT
    )
  `);
  const migrations = [
    ["radio_knowledge", "TEXT NOT NULL DEFAULT ''"],
    ["chain_of_command", "TEXT NOT NULL DEFAULT ''"],
    ["roleplay_rules", "TEXT NOT NULL DEFAULT ''"],
    ["availability", "TEXT NOT NULL DEFAULT ''"],
    ["disciplinary_history", "TEXT NOT NULL DEFAULT ''"],
    ["strengths", "TEXT NOT NULL DEFAULT ''"]
  ];
  for (const [column, definition] of migrations) await pool.query(`ALTER TABLE applications ADD COLUMN IF NOT EXISTS ${column} ${definition}`);
}
function adminAccounts() {
  try { return JSON.parse(process.env.ADMIN_USERS_JSON || "[]"); }
  catch { return []; }
}
function requireAdmin(req, res, next) {
  if (!req.session.admin) return res.redirect("/admin/login");
  next();
}
app.get("/", (req, res) => res.render("home", { title: "SAPD Recruitment System" }));
app.get("/solicitud", (req, res) => res.render("application", { error: null, values: {} }));
app.post("/solicitud", rateLimit({ windowMs: 60 * 60 * 1000, limit: 3, message: "Has alcanzado el límite temporal de solicitudes." }), async (req, res) => {
  const v = {
    ic_name: String(req.body.ic_name || "").trim(),
    discord_user: String(req.body.discord_user || "").trim(),
    age: Number(req.body.age),
    level: Number(req.body.level),
    timezone: String(req.body.timezone || "").trim(),
    experience: String(req.body.experience || "").trim(),
    motivation: String(req.body.motivation || "").trim(),
    scenario: String(req.body.scenario || "").trim(),
    radio_knowledge: String(req.body.radio_knowledge || "").trim(),
    chain_of_command: String(req.body.chain_of_command || "").trim(),
    roleplay_rules: String(req.body.roleplay_rules || "").trim(),
    availability: String(req.body.availability || "").trim(),
    disciplinary_history: String(req.body.disciplinary_history || "").trim(),
    strengths: String(req.body.strengths || "").trim()
  };
  if (!v.ic_name || !v.discord_user || !v.timezone || !v.experience || !v.motivation || !v.scenario ||
      !Number.isInteger(v.age) || v.age < 13 || v.age > 99 || !Number.isInteger(v.level) || v.level < 1 || v.level > 999 ||
      Object.values(v).some(x => typeof x === "string" && x.length > 3000)) {
    return res.status(400).render("application", { error: "Revisa los campos. Todos son obligatorios y deben tener un formato válido.", values: v });
  }
  try {
    const result = await pool.query(
      "INSERT INTO applications (ic_name,discord_user,age,level,timezone,experience,motivation,scenario,radio_knowledge,chain_of_command,roleplay_rules,availability,disciplinary_history,strengths) VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11,$12,$13,$14) RETURNING id",
      [v.ic_name,v.discord_user,v.age,v.level,v.timezone,v.experience,v.motivation,v.scenario,v.radio_knowledge,v.chain_of_command,v.roleplay_rules,v.availability,v.disciplinary_history,v.strengths]
    );
    res.render("submitted", { id: result.rows[0].id });
  } catch (err) {
    console.error(err);
    res.status(500).render("error", { message: "No se pudo guardar la solicitud. Inténtalo más tarde." });
  }
});
app.get("/admin/login", (req, res) => res.render("login", { error: null }));
app.post("/admin/login", rateLimit({ windowMs: 15 * 60 * 1000, limit: 8 }), async (req, res) => {
  const username = String(req.body.username || "").trim().toLowerCase();
  const password = String(req.body.password || "");
  const account = adminAccounts().find(a => String(a.username || "").toLowerCase() === username);
  if (!account || !["Director","Subdirector","Supervisor"].includes(account.role) || !account.passwordHash || !(await bcrypt.compare(password, account.passwordHash))) {
    return res.status(401).render("login", { error: "Credenciales incorrectas." });
  }
  req.session.regenerate(err => {
    if (err) return res.status(500).render("login", { error: "No se pudo iniciar sesión." });
    req.session.admin = { username: account.username, role: account.role };
    res.redirect("/admin");
  });
});
app.post("/admin/logout", requireAdmin, (req, res) => req.session.destroy(() => res.redirect("/")));
app.get("/admin", requireAdmin, async (req, res) => {
  const { rows } = await pool.query("SELECT id,created_at,ic_name,discord_user,age,level,status FROM applications ORDER BY created_at DESC LIMIT 200");
  res.render("admin", { rows });
});
app.get("/admin/solicitud/:id", requireAdmin, async (req, res) => {
  const { rows } = await pool.query("SELECT * FROM applications WHERE id=$1", [req.params.id]);
  if (!rows[0]) return res.status(404).render("error", { message: "Solicitud no encontrada." });
  res.render("review", { item: rows[0], error: null });
});
app.post("/admin/solicitud/:id", requireAdmin, async (req, res) => {
  const status = String(req.body.status || "");
  const notes = String(req.body.admin_notes || "").slice(0, 4000);
  if (!["Pendiente","En revisión","Aprobada","Rechazada"].includes(status)) return res.status(400).render("error", { message: "Estado no válido." });
  await pool.query("UPDATE applications SET status=$1, admin_notes=$2 WHERE id=$3", [status,notes,req.params.id]);
  res.redirect("/admin/solicitud/" + encodeURIComponent(req.params.id));
});
app.use((req, res) => res.status(404).render("error", { message: "Página no encontrada." }));
initDb().then(() => app.listen(port, () => console.log("SAPD Recruitment System activo en puerto " + port)))
  .catch(err => { console.error("Error inicializando PostgreSQL:", err); process.exit(1); });