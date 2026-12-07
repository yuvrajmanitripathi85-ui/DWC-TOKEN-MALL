const express = require("express");
const { Pool } = require("pg");
const crypto = require("crypto");
const path = require("path");

const app = express();
const PORT = process.env.PORT || 10000;
const ADMIN_PASSWORD = process.env.ADMIN_PASSWORD || "";
const DATABASE_URL = process.env.DATABASE_URL || "";
if (!DATABASE_URL) { console.error("DATABASE_URL is required"); process.exit(1); }
if (ADMIN_PASSWORD.length < 16) { console.error("Set a strong ADMIN_PASSWORD (min 16 chars)"); process.exit(1); }

const pool = new Pool({
  connectionString: DATABASE_URL,
  ssl: DATABASE_URL.includes("localhost") ? false : { rejectUnauthorized: false },
  max: 5,
  idleTimeoutMillis: 30000,
  connectionTimeoutMillis: 10000
});
app.disable("x-powered-by");
app.use(express.json({ limit: "20kb" }));
app.use(express.static(path.join(__dirname, "public"), { index: false }));

const cookieName = "dwc_sid";
const cookieAttrs = "HttpOnly; Secure; SameSite=Lax; Path=/; Max-Age=604800";
function readCookie(req, name) {
  for (const part of (req.headers.cookie || "").split(";")) {
    const i = part.indexOf("=");
    if (i > 0 && part.slice(0, i).trim() === name) return decodeURIComponent(part.slice(i + 1).trim());
  }
  return "";
}
function setCookie(res, token) { res.setHeader("Set-Cookie", cookieName + "=" + encodeURIComponent(token) + "; " + cookieAttrs); }
function clearCookie(res) { res.setHeader("Set-Cookie", cookieName + "=; HttpOnly; Secure; SameSite=Lax; Path=/; Max-Age=0"); }
function cleanText(v, n) { return String(v || "").trim().replace(/\s+/g, " ").slice(0, n); }
function phoneDigits(v) { return String(v || "").replace(/\D/g, "").replace(/^91(?=\d{10}$)/, ""); }
function publicUser(u) {
  return { memberId: "DWC" + String(u.id).padStart(6, "0"), name: u.name, phone: u.phone,
    referralCode: u.referral_code, status: u.status, balance: Number(u.balance || 0), createdAt: u.created_at };
}
async function makeReferralCode(client) {
  for (let i=0; i<20; i++) {
    const code = "DWC" + crypto.randomBytes(4).toString("hex").toUpperCase();
    const r = await client.query("SELECT 1 FROM users WHERE referral_code=$1", [code]);
    if (!r.rowCount) return code;
  }
  throw new Error("Could not generate referral code");
}
async function setting(key, fallback) {
  const r = await pool.query("SELECT value FROM settings WHERE key=$1", [key]);
  return r.rows[0] ? Number(r.rows[0].value) : fallback;
}
async function tx(client, userId, type, amount, note) {
  await client.query("INSERT INTO transactions(user_id,type,amount,note) VALUES($1,$2,$3,$4)", [userId,type,amount,note]);
}
async function createSession(res, userId, role) {
  const token = crypto.randomBytes(32).toString("hex");
  await pool.query("INSERT INTO sessions(token,user_id,role,expires_at) VALUES($1,$2,$3,NOW()+INTERVAL '7 days')", [token,userId,role]);
  setCookie(res, token);
}
app.use(async (req,res,next)=>{
  try {
    const token = readCookie(req,cookieName);
    if (token) {
      const r = await pool.query("SELECT s.user_id,s.role,u.status FROM sessions s LEFT JOIN users u ON u.id=s.user_id WHERE s.token=$1 AND s.expires_at>NOW()", [token]);
      if (r.rowCount) {
        const s = r.rows[0];
        if (s.role === "admin" || s.status === "active") req.auth = { userId:s.user_id, role:s.role };
      }
    }
    next();
  } catch(e) { next(e); }
});
function memberOnly(req,res,next) {
  if (!req.auth || req.auth.role !== "member") return res.status(401).json({error:"पहले अपना खाता खोलें।"});
  next();
}
function adminOnly(req,res,next) {
  if (!req.auth || req.auth.role !== "admin") return res.status(401).json({error:"Admin login आवश्यक है।"});
  next();
}
const ipHits = new Map();
function rateLimit(req,res,next) {
  const key=req.ip || "unknown", now=Date.now();
  const recent=(ipHits.get(key)||[]).filter(t=>now-t<600000);
  if(recent.length>=8) return res.status(429).json({error:"बहुत अधिक प्रयास हुए। कुछ देर बाद फिर कोशिश करें।"});
  recent.push(now); ipHits.set(key,recent); next();
}

app.get("/health",async(req,res)=>{
  try { await pool.query("SELECT 1"); res.json({ok:true,app:"DWC TOKEN MALL"}); }
  catch { res.status(503).json({ok:false}); }
});
app.post("/api/register",rateLimit,async(req,res,next)=>{
  const name=cleanText(req.body.name,60), phone=phoneDigits(req.body.phone);
  const referral=cleanText(req.body.referralCode,24).toUpperCase();
  if(name.length<2) return res.status(400).json({error:"कृपया अपना सही नाम लिखें।"});
  if(!/^\d{10}$/.test(phone)) return res.status(400).json({error:"10 अंकों का मोबाइल नंबर लिखें।"});
  const client=await pool.connect();
  try {
    await client.query("BEGIN");
    if((await client.query("SELECT 1 FROM users WHERE phone=$1",[phone])).rowCount) {
      await client.query("ROLLBACK"); return res.status(409).json({error:"इस मोबाइल नंबर से खाता पहले से मौजूद है।"});
    }
    let inviter=null;
    if(referral) {
      const inv=await client.query("SELECT id FROM users WHERE referral_code=$1 AND status='active'",[referral]);
      if(!inv.rowCount) { await client.query("ROLLBACK"); return res.status(400).json({error:"Referral code सही नहीं है।"}); }
      inviter=inv.rows[0].id;
    }
    const code=await makeReferralCode(client);
    const made=await client.query("INSERT INTO users(name,phone,referral_code,referred_by) VALUES($1,$2,$3,$4) RETURNING *",[name,phone,code,inviter]);
    const user=made.rows[0], welcome=await setting("welcome_bonus",10);
    if(welcome>0) {
      await client.query("UPDATE users SET balance=balance+$1 WHERE id=$2",[welcome,user.id]);
      await tx(client,user.id,"welcome",welcome,"Welcome bonus");
    }
    if(inviter) {
      const reward=await setting("referral_reward",50);
      if(reward>0) {
        await client.query("UPDATE users SET balance=balance+$1 WHERE id=$2",[reward,inviter]);
        await tx(client,inviter,"referral",reward,"Referral reward for "+name);
      }
    }
    await client.query("COMMIT");
    await createSession(res,user.id,"member");
    const fresh=await pool.query("SELECT * FROM users WHERE id=$1",[user.id]);
    res.status(201).json({ok:true,user:publicUser(fresh.rows[0])});
  } catch(e) {
    await client.query("ROLLBACK").catch(()=>{});
    if(e.code==="23505") return res.status(409).json({error:"यह मोबाइल नंबर पहले से पंजीकृत है।"});
    next(e);
  } finally { client.release(); }
});
app.get("/api/me",memberOnly,async(req,res,next)=>{
  try {
    const u=await pool.query("SELECT * FROM users WHERE id=$1",[req.auth.userId]);
    if(!u.rowCount) return res.status(401).json({error:"खाता नहीं मिला।"});
    const refs=await pool.query("SELECT name,created_at FROM users WHERE referred_by=$1 ORDER BY id DESC LIMIT 20",[req.auth.userId]);
    const transactions=await pool.query("SELECT type,amount,note,created_at FROM transactions WHERE user_id=$1 ORDER BY id DESC LIMIT 30",[req.auth.userId]);
    res.json({user:publicUser(u.rows[0]),referrals:refs.rows,transactions:transactions.rows});
  } catch(e) { next(e); }
});
app.post("/api/logout",async(req,res,next)=>{
  try { const t=readCookie(req,cookieName); if(t) await pool.query("DELETE FROM sessions WHERE token=$1",[t]); clearCookie(res); res.json({ok:true}); }
  catch(e) { next(e); }
});
app.post("/api/admin/login",rateLimit,async(req,res)=>{
  const a=Buffer.from(String(req.body.password||"")), b=Buffer.from(ADMIN_PASSWORD);
  if(a.length!==b.length || !crypto.timingSafeEqual(a,b)) return res.status(401).json({error:"Admin password सही नहीं है।"});
  await createSession(res,null,"admin"); res.json({ok:true});
});
app.get("/api/admin/summary",adminOnly,async(req,res,next)=>{
  try {
    const [stats,settings,members]=await Promise.all([
      pool.query("SELECT COUNT(*)::int AS total,COUNT(*) FILTER(WHERE status='active')::int AS active,COALESCE(SUM(balance),0)::int AS tokens FROM users"),
      pool.query("SELECT key,value FROM settings"),
      pool.query("SELECT * FROM users ORDER BY id DESC LIMIT 100")
    ]);
    res.json({stats:stats.rows[0],settings:Object.fromEntries(settings.rows.map(x=>[x.key,Number(x.value)])),members:members.rows.map(publicUser)});
  } catch(e) { next(e); }
});
app.post("/api/admin/settings",adminOnly,async(req,res,next)=>{
  try {
    for(const key of ["welcome_bonus","referral_reward"]) {
      const v=Number(req.body[key]);
      if(!Number.isInteger(v)||v<0||v>1000000) return res.status(400).json({error:"Bonus 0 से 1000000 के बीच होना चाहिए।"});
      await pool.query("INSERT INTO settings(key,value) VALUES($1,$2) ON CONFLICT(key) DO UPDATE SET value=EXCLUDED.value",[key,String(v)]);
    }
    res.json({ok:true});
  } catch(e) { next(e); }
});
app.post("/api/admin/members",adminOnly,async(req,res,next)=>{
  const name=cleanText(req.body.name,60), phone=phoneDigits(req.body.phone);
  if(name.length<2||!/^\d{10}$/.test(phone)) return res.status(400).json({error:"सही नाम और 10 अंकों का मोबाइल नंबर दें।"});
  const client=await pool.connect();
  try {
    await client.query("BEGIN");
    const code=await makeReferralCode(client);
    const r=await client.query("INSERT INTO users(name,phone,referral_code) VALUES($1,$2,$3) RETURNING *",[name,phone,code]);
    await client.query("COMMIT"); res.status(201).json({ok:true,member:publicUser(r.rows[0])});
  } catch(e) {
    await client.query("ROLLBACK").catch(()=>{});
    if(e.code==="23505") return res.status(409).json({error:"यह मोबाइल नंबर पहले से मौजूद है।"});
    next(e);
  } finally { client.release(); }
});
app.patch("/api/admin/members/:id",adminOnly,async(req,res,next)=>{
  const status=req.body.status;
  if(!["active","suspended"].includes(status)) return res.status(400).json({error:"Invalid status"});
  try {
    const r=await pool.query("UPDATE users SET status=$1 WHERE id=$2 RETURNING id",[status,req.params.id]);
    if(!r.rowCount) return res.status(404).json({error:"Member not found"});
    if(status==="suspended") await pool.query("DELETE FROM sessions WHERE user_id=$1 AND role='member'",[req.params.id]);
    res.json({ok:true});
  } catch(e) { next(e); }
});
app.post("/api/admin/tokens",adminOnly,async(req,res,next)=>{
  const userId=Number(req.body.userId), amount=Math.trunc(Number(req.body.amount));
  const note=cleanText(req.body.note,120)||"Admin adjustment";
  if(!Number.isInteger(userId)||!Number.isInteger(amount)||!amount||Math.abs(amount)>1000000) return res.status(400).json({error:"सही member और token amount दें।"});
  const client=await pool.connect();
  try {
    await client.query("BEGIN");
    const r=await client.query("UPDATE users SET balance=balance+$1 WHERE id=$2 AND balance+$1>=0 RETURNING id",[amount,userId]);
    if(!r.rowCount) { await client.query("ROLLBACK"); return res.status(400).json({error:"Member नहीं मिला या balance शून्य से कम हो जाएगा।"}); }
    await tx(client,userId,amount>0?"admin_credit":"admin_debit",amount,note);
    await client.query("COMMIT"); res.json({ok:true});
  } catch(e) { await client.query("ROLLBACK").catch(()=>{}); next(e); }
  finally { client.release(); }
});
app.get("/api/admin/transactions",adminOnly,async(req,res,next)=>{
  try {
    const r=await pool.query("SELECT t.id,t.type,t.amount,t.note,t.created_at,u.name,u.phone FROM transactions t JOIN users u ON u.id=t.user_id ORDER BY t.id DESC LIMIT 100");
    res.json({transactions:r.rows});
  } catch(e) { next(e); }
});

app.get(["/","/admin"],(req,res)=>res.sendFile(path.join(__dirname,"public","index.html")));
app.use((err,req,res,next)=>{
  console.error(err && (err.stack||err.message) || err);
  if(res.headersSent) return next(err);
  res.status(500).json({error:"Server error. कृपया थोड़ी देर बाद प्रयास करें।"});
});
async function init() {
  const schema =
    "CREATE TABLE IF NOT EXISTS users(id BIGSERIAL PRIMARY KEY,name VARCHAR(60) NOT NULL,phone VARCHAR(10) UNIQUE NOT NULL,referral_code VARCHAR(24) UNIQUE NOT NULL,referred_by BIGINT REFERENCES users(id),status VARCHAR(16) NOT NULL DEFAULT 'active',balance BIGINT NOT NULL DEFAULT 0,created_at TIMESTAMPTZ NOT NULL DEFAULT NOW());" +
    "CREATE TABLE IF NOT EXISTS transactions(id BIGSERIAL PRIMARY KEY,user_id BIGINT NOT NULL REFERENCES users(id),type VARCHAR(32) NOT NULL,amount BIGINT NOT NULL,note VARCHAR(160),created_at TIMESTAMPTZ NOT NULL DEFAULT NOW());" +
    "CREATE TABLE IF NOT EXISTS sessions(token VARCHAR(128) PRIMARY KEY,user_id BIGINT,role VARCHAR(16) NOT NULL,expires_at TIMESTAMPTZ NOT NULL);" +
    "CREATE TABLE IF NOT EXISTS settings(key VARCHAR(40) PRIMARY KEY,value VARCHAR(40) NOT NULL);" +
    "INSERT INTO settings(key,value) VALUES('welcome_bonus','10'),('referral_reward','50') ON CONFLICT(key) DO NOTHING;";
  await pool.query(schema);
  app.listen(PORT,"0.0.0.0",()=>console.log("DWC TOKEN MALL listening on "+PORT));
}
init().catch(err=>{console.error("Startup failed",err);process.exit(1);});
