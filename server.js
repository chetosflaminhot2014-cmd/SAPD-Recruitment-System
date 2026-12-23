require("dotenv").config();
const express = require("express");
const session = require("express-session");
const PgSession = require("connect-pg-simple")(session);
const { Pool } = require("pg");
const bcrypt = require("bcryptjs");
const helmet = require("helmet");
const rateLimit = require("express-rate-limit");
const EXAM_SECTIONS = require("./exam");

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
app.use((req,res,next)=>{res.locals.admin=req.session.admin||null;res.locals.canReview=!!req.session.admin&&["Director","Subdirector"].includes(req.session.admin.role);next();});
const ROLE_PERMISSIONS={Director:["view","review","manage"],Subdirector:["view","review"],Supervisor:["view"]};
function requirePermission(permission){return(req,res,next)=>{if(!req.session.admin)return res.redirect("/admin/login");if(!(ROLE_PERMISSIONS[req.session.admin.role]||[]).includes(permission))return res.status(403).render("error",{message:"Tu cargo administrativo no tiene permiso para realizar esta acción."});next();};}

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
      admin_notes TEXT,
      answers JSONB NOT NULL DEFAULT '{}'::jsonb
    )
  `);
  await pool.query("ALTER TABLE applications ADD COLUMN IF NOT EXISTS answers JSONB NOT NULL DEFAULT '{}'::jsonb");
  await pool.query("CREATE TABLE IF NOT EXISTS application_audit_logs (id BIGSERIAL PRIMARY KEY, application_id BIGINT NOT NULL REFERENCES applications(id) ON DELETE CASCADE, actor_username VARCHAR(80) NOT NULL, actor_role VARCHAR(40) NOT NULL, action VARCHAR(40) NOT NULL, previous_status VARCHAR(20), new_status VARCHAR(20), notes TEXT, created_at TIMESTAMPTZ NOT NULL DEFAULT NOW())");
  await pool.query("CREATE INDEX IF NOT EXISTS idx_application_audit_logs_application_id ON application_audit_logs(application_id, created_at DESC)");
  const migrations = [
    ["experience", "TEXT NOT NULL DEFAULT ''"],
    ["motivation", "TEXT NOT NULL DEFAULT ''"],
    ["scenario", "TEXT NOT NULL DEFAULT ''"],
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
app.get("/", (req, res) => res.render("home", { title: "SAPD · Portal institucional" }));
app.get("/conocenos", (req,res)=>res.render("about",{title:"Conócenos · SAPD"}));
app.get("/estructura", (req,res)=>res.render("structure",{title:"Estructura organizacional · SAPD"}));
app.get("/academia", (req,res)=>res.render("academy",{title:"Academia policial · SAPD"}));
app.get("/comunicados", (req,res)=>res.render("announcements",{title:"Comunicados · SAPD"}));
app.get("/estadisticas", async(req,res)=>{
  const r=await pool.query("SELECT COUNT(*)::int AS total, COUNT(*) FILTER (WHERE status='Aprobada')::int AS approved, COUNT(*) FILTER (WHERE status='En revisión')::int AS reviewing, COUNT(*) FILTER (WHERE status='Pendiente')::int AS pending FROM applications");
  res.render("stats",{title:"Estadísticas · SAPD",stats:r.rows[0]});
});
app.get("/seguimiento",(req,res)=>res.render("tracking",{title:"Seguimiento de solicitud · SAPD",result:null,error:null}));
app.post("/seguimiento",rateLimit({windowMs:3600000,limit:8}),async(req,res)=>{
  const raw=String(req.body.folio||"").trim().toUpperCase();
  const discord=String(req.body.discord_user||"").trim().toLowerCase();
  const id=raw.replace(/^SAPD-/,"");
  if(!/^\d+$/.test(id)||!discord) return res.status(400).render("tracking",{title:"Seguimiento de solicitud · SAPD",result:null,error:"Verifica el folio y el usuario de Discord."});
  const found=await pool.query("SELECT id,created_at,status FROM applications WHERE id=$1 AND LOWER(discord_user)= $2",[id,discord]);
  res.render("tracking",{title:"Seguimiento de solicitud · SAPD",result:found.rows[0]||null,error:found.rows[0]?null:"No encontramos una solicitud con esos datos. Verifica la información."});
});
// Estado del reclutamiento: cambiar a "true" en RECRUITMENT_OPEN para reabrir.
const recruitmentOpen = process.env.RECRUITMENT_OPEN === "true";
app.use("/solicitud", (req, res, next) => {
  if (recruitmentOpen) return next();
  return res.status(req.method === "GET" ? 200 : 403).render("recruitment-closed");
});
app.get("/solicitud",(req,res)=>res.render("application",{error:null,values:{},answers:{},examSections:EXAM_SECTIONS}));
app.post("/solicitud",rateLimit({windowMs:3600000,limit:3,message:"Has alcanzado el límite temporal de solicitudes."}),async(req,res)=>{
const v={ic_name:String(req.body.ic_name||"").trim(),discord_user:String(req.body.discord_user||"").trim(),age:Number(req.body.age),level:Number(req.body.level),timezone:String(req.body.timezone||"").trim(),availability:String(req.body.availability||"").trim()};
const answers={};let n=0;EXAM_SECTIONS.forEach((section,si)=>section[1].forEach((q,qi)=>{const i=EXAM_SECTIONS.slice(0,si).reduce((t,x)=>t+x[1].length,0)+qi+1;const k="q"+String(i).padStart(2,"0");answers[k]=String(req.body[k]||"").trim();if(answers[k].length>=2)n++;}));
const invalid=!v.ic_name||!v.discord_user||!v.timezone||!v.availability||!Number.isInteger(v.age)||v.age<13||v.age>99||!Number.isInteger(v.level)||v.level<1||v.level>999||n!==24||Object.values(answers).some(x=>x.length>3000)||Object.values(v).some(x=>typeof x==="string"&&x.length>3000);
if(invalid)return res.status(400).render("application",{error:"Completa los datos y las 24 respuestas. Cada respuesta debe tener entre 2 y 3,000 caracteres.",values:v,answers,examSections:EXAM_SECTIONS});
try{const r=await pool.query("INSERT INTO applications (ic_name,discord_user,age,level,timezone,availability,experience,motivation,scenario,answers) VALUES ($1,$2,$3,$4,$5,$6,'','','',$7::jsonb) RETURNING id",[v.ic_name,v.discord_user,v.age,v.level,v.timezone,v.availability,JSON.stringify(answers)]);res.render("submitted",{id:r.rows[0].id});}catch(e){console.error(e);res.status(500).render("error",{message:"No se pudo guardar la solicitud. Inténtalo más tarde."});}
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
app.get("/admin", requirePermission("view"), async (req, res) => {
  const allowed = ["Pendiente", "En revisión", "Aprobada", "Rechazada"];
  const status = allowed.includes(String(req.query.status || "")) ? String(req.query.status) : "";
  const search = String(req.query.q || "").trim().slice(0, 80);
  const params = [];
  const where = [];
  if (status) {
    params.push(status);
    where.push("status=$" + params.length);
  }
  if (search) {
    params.push("%" + search + "%");
    where.push("(ic_name ILIKE $" + params.length + " OR discord_user ILIKE $" + params.length + " OR CAST(id AS TEXT) ILIKE $" + params.length + ")");
  }
  const clause = where.length ? " WHERE " + where.join(" AND ") : "";
  const { rows } = await pool.query("SELECT id,created_at,ic_name,discord_user,age,level,status FROM applications" + clause + " ORDER BY created_at DESC LIMIT 200", params);
  const counts = await pool.query("SELECT COUNT(*)::int AS total, COUNT(*) FILTER (WHERE status='Pendiente')::int AS pending, COUNT(*) FILTER (WHERE status='En revisión')::int AS reviewing, COUNT(*) FILTER (WHERE status='Aprobada')::int AS approved, COUNT(*) FILTER (WHERE status='Rechazada')::int AS rejected FROM applications");
  const audit = await pool.query("SELECT application_id,actor_username,actor_role,action,previous_status,new_status,created_at FROM application_audit_logs ORDER BY created_at DESC LIMIT 50");
  res.render("admin", { rows, counts: counts.rows[0], audit: audit.rows, status, search, policeRanks: ["Police Commander","Assistant Police Commander","Police Chief","Police Captain","Police Lieutenant","Police Sergeant","Police Supervisor","Police Detective III","Police Detective II","Police Detective I","Police Detective","Police Officer III+","Police Officer III","Police Officer II","Police Officer I","Cadete"] });
});
app.get("/admin/solicitud/:id", requirePermission("view"), async (req, res) => {
  const { rows } = await pool.query("SELECT * FROM applications WHERE id=$1", [req.params.id]);
  if (!rows[0]) return res.status(404).render("error", { message: "Solicitud no encontrada." });
  const audit = await pool.query("SELECT actor_username,actor_role,action,previous_status,new_status,notes,created_at FROM application_audit_logs WHERE application_id=$1 ORDER BY created_at DESC LIMIT 100", [req.params.id]);
  res.render("review", { item: rows[0], audit: audit.rows, error: null, examSections: EXAM_SECTIONS });
});
app.post("/admin/solicitud/:id", requirePermission("review"), async (req, res) => {
  const status = String(req.body.status || "");
  const notes = String(req.body.admin_notes || "").slice(0, 4000);
  if (!["Pendiente","En revisión","Aprobada","Rechazada"].includes(status)) return res.status(400).render("error", { message: "Estado no válido." });
  const client = await pool.connect();
  try {
    await client.query("BEGIN");
    const current = await client.query("SELECT status FROM applications WHERE id=$1 FOR UPDATE", [req.params.id]);
    if (!current.rows[0]) { await client.query("ROLLBACK"); return res.status(404).render("error", { message: "Solicitud no encontrada." }); }
    const previousStatus = current.rows[0].status;
    await client.query("UPDATE applications SET status=$1, admin_notes=$2 WHERE id=$3", [status,notes,req.params.id]);
    const action = status === "Aprobada" ? "Aprobación" : status === "Rechazada" ? "Rechazo" : status !== previousStatus ? "Cambio de estado" : "Actualización de notas";
    await client.query("INSERT INTO application_audit_logs (application_id,actor_username,actor_role,action,previous_status,new_status,notes) VALUES ($1,$2,$3,$4,$5,$6,$7)", [req.params.id,req.session.admin.username,req.session.admin.role,action,previousStatus,status,notes || null]);
    await client.query("COMMIT");
  } catch (err) {
    await client.query("ROLLBACK"); console.error("Error registrando resolución SAPD:",err);
    return res.status(500).render("error", { message: "No se pudo guardar la resolución. Inténtalo de nuevo." });
  } finally { client.release(); }
  res.redirect("/admin/solicitud/" + encodeURIComponent(req.params.id));
});
app.use((req, res) => res.status(404).render("error", { message: "Página no encontrada." }));
initDb().then(() => app.listen(port, () => console.log("SAPD Recruitment System activo en puerto " + port)))
  .catch(err => { console.error("Error inicializando PostgreSQL:", err); process.exit(1); });