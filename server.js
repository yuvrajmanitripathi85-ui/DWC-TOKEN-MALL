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
function identifyDevice(ua) {
  const value=String(ua||"");
  const os=/Android/i.test(value)?"Android":/iPhone|iPod/i.test(value)?"iPhone":/iPad/i.test(value)?"iPad":/Macintosh|Mac OS X/i.test(value)?"Mac":/Windows/i.test(value)?"Windows":/Linux/i.test(value)?"Linux":"अनजान डिवाइस";
  const browser=/Edg\//i.test(value)?"Edge":/Firefox\//i.test(value)?"Firefox":/Chrome\//i.test(value)&&!/Edg\//i.test(value)?"Chrome":/Safari\//i.test(value)&&!/Chrome\//i.test(value)?"Safari":"Browser";
  return os+" · "+browser;
}
function validPin(pin) { return /^\d{6}$/.test(String(pin||"")); }
function validPassword(password) { return typeof password==="string" && password.length>=8 && password.length<=128; }
function derivePin(pin,salt) {
  return new Promise((resolve,reject)=>crypto.scrypt(String(pin),Buffer.from(salt,"hex"),64,{N:16384,r:8,p:1,maxmem:64*1024*1024},(err,key)=>err?reject(err):resolve(key)));
}
async function hashPin(pin) {
  const salt=crypto.randomBytes(16).toString("hex");
  const key=await derivePin(pin,salt);
  return "scrypt$16384$8$1$"+salt+"$"+key.toString("hex");
}
async function verifyPin(pin,encoded) {
  try {
    const parts=String(encoded||"").split("$");
    if(parts.length!==6||parts[0]!=="scrypt"||parts[1]!=="16384"||parts[2]!=="8"||parts[3]!=="1"||!/^[0-9a-f]{32}$/i.test(parts[4])||!/^[0-9a-f]{128}$/i.test(parts[5])) return false;
    const actual=await derivePin(pin,parts[4]);
    const expected=Buffer.from(parts[5],"hex");
    return actual.length===expected.length&&crypto.timingSafeEqual(actual,expected);
  } catch { return false; }
}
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
async function createSession(res, userId, role, req) {
  const token = crypto.randomBytes(32).toString("hex");
  const device=identifyDevice(req && req.headers ? req.headers["user-agent"] : "");
  await pool.query("INSERT INTO sessions(token,user_id,role,device_label,expires_at) VALUES($1,$2,$3,$4,NOW()+INTERVAL '7 days')", [token,userId,role,device]);
  setCookie(res, token);
}
app.use(async (req,res,next)=>{
  try {
    const token = readCookie(req,cookieName);
    if (token) {
      const r = await pool.query("SELECT s.user_id,s.role,s.device_label,u.status FROM sessions s LEFT JOIN users u ON u.id=s.user_id WHERE s.token=$1 AND s.expires_at>NOW()", [token]);
      if (r.rowCount) {
        const s = r.rows[0];
        if (s.role === "admin" || s.status === "active") req.auth = { userId:s.user_id, role:s.role, deviceLabel:s.device_label || identifyDevice(req.headers["user-agent"]) };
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
const pinLoginHits = new Map();
function rateLimit(req,res,next) {
  const key=req.ip || "unknown", now=Date.now();
  const recent=(ipHits.get(key)||[]).filter(t=>now-t<600000);
  if(recent.length>=8) return res.status(429).json({error:"बहुत अधिक प्रयास हुए। कुछ देर बाद फिर कोशिश करें।"});
  recent.push(now); ipHits.set(key,recent); next();
}
function pinLoginRateLimit(req,res,next) {
  const key=(req.ip||"unknown")+":"+cleanText(req.body.memberId,24).toUpperCase();
  const now=Date.now(), recent=(pinLoginHits.get(key)||[]).filter(t=>now-t<900000);
  if(recent.length>=6) return res.status(429).json({error:"इस Member ID पर कई प्रयास हो चुके हैं। 15 मिनट बाद फिर कोशिश करें।"});
  recent.push(now); pinLoginHits.set(key,recent); next();
}

app.get("/api/public/stats",async(req,res,next)=>{
  try {
    const r=await pool.query("SELECT COUNT(*)::int AS total_members FROM users");
    res.set("Cache-Control","no-store");
    res.json({totalMembers:r.rows[0].total_members});
  } catch(e) { next(e); }
});

app.get("/health",async(req,res)=>{
  try { await pool.query("SELECT 1"); res.json({ok:true,app:"DWC TOKEN MALL"}); }
  catch { res.status(503).json({ok:false}); }
});
app.post("/api/register",rateLimit,async(req,res,next)=>{
  const name=cleanText(req.body.name,60), phone=phoneDigits(req.body.phone);
  const referral=cleanText(req.body.referralCode,24).toUpperCase();
  const password=String(req.body.password||""), passwordConfirm=String(req.body.passwordConfirm||"");
  if(name.length<2) return res.status(400).json({error:"कृपया अपना सही नाम लिखें।"});
  if(!/^\d{10}$/.test(phone)) return res.status(400).json({error:"10 अंकों का मोबाइल नंबर लिखें।"});
  if(!validPassword(password)||password!==passwordConfirm) return res.status(400).json({error:"कम-से-कम 8 अक्षरों का एक जैसा पासवर्ड दोनों जगह दर्ज करें।"});
  const passwordHash=await hashPin(password);
  const client=await pool.connect();
  try {
    await client.query("BEGIN");
    if((await client.query("SELECT 1 FROM users WHERE phone=$1",[phone])).rowCount) {
      await client.query("ROLLBACK"); return res.status(409).json({error:"इस मोबाइल नंबर से खाता पहले से पंजीकृत है।"});
    }
    let inviter=null;
    if(referral) {
      const inv=await client.query("SELECT id FROM users WHERE referral_code=$1 AND status='active'",[referral]);
      if(!inv.rowCount) { await client.query("ROLLBACK"); return res.status(400).json({error:"Referral Code सही नहीं है।"}); }
      inviter=inv.rows[0].id;
    }
    const code=await makeReferralCode(client);
    const made=await client.query("INSERT INTO users(name,phone,referral_code,referred_by,password_hash) VALUES($1,$2,$3,$4,$5) RETURNING *",[name,phone,code,inviter,passwordHash]);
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
    await client.query("INSERT INTO notifications(user_id,title,message) VALUES($1,$2,$3)",[user.id,"Welcome to DWC TOKEN MALL","आपका सदस्य खाता सफलतापूर्वक बन गया है। Member Dashboard में अपने account tools देखें।"]);
    await client.query("COMMIT");
    await createSession(res,user.id,"member",req);
    const fresh=await pool.query("SELECT * FROM users WHERE id=$1",[user.id]);
    res.status(201).json({ok:true,user:publicUser(fresh.rows[0])});
  } catch(e) {
    await client.query("ROLLBACK").catch(()=>{});
    if(e.code==="23505") return res.status(409).json({error:"यह मोबाइल नंबर पहले से पंजीकृत है।"});
    next(e);
  } finally { client.release(); }
});
const inviteSmsHits = new Map();
app.post("/api/me/invite-sms",memberOnly,async(req,res,next)=>{
  const friendName=cleanText(req.body.friendName,40);
  const phone=phoneDigits(req.body.phone);
  if(friendName.length<2) return res.status(400).json({error:"दोस्त का सही नाम लिखें।"});
  if(!/^\d{10}$/.test(phone)) return res.status(400).json({error:"10 अंकों का मोबाइल नंबर लिखें।"});
  if(req.body.permission!==true) return res.status(400).json({error:"SMS भेजने से पहले दोस्त की अनुमति की पुष्टि करें।"});
  const own=await pool.query("SELECT phone FROM users WHERE id=$1",[req.auth.userId]);
  if(phone===String(own.rows[0]?.phone||"")) return res.status(400).json({error:"अपने ही नंबर पर आमंत्रण नहीं भेज सकते।"});
  const now=Date.now(), recent=(inviteSmsHits.get(req.auth.userId)||[]).filter(t=>now-t<3600000);
  if(recent.length>=5) return res.status(429).json({error:"एक घंटे में अधिकतम 5 आमंत्रण भेजे जा सकते हैं।"});
  if(!process.env.MSG91_AUTHKEY||!process.env.MSG91_TEMPLATE_ID) return res.status(503).json({error:"SMS सेवा अभी कॉन्फ़िगर नहीं है। सेवा की स्वीकृति और सेटिंग पूरी होने पर SMS भेजा जा सकेगा।"});
  try{
    const member=await pool.query("SELECT name,referral_code,id FROM users WHERE id=$1 AND status='active'",[req.auth.userId]);
    if(!member.rowCount) return res.status(404).json({error:"सक्रिय सदस्य खाता नहीं मिला।"});
    const m=member.rows[0], memberId="DWC"+String(m.id).padStart(6,"0");
    const response=await fetch("https://control.msg91.com/api/v5/flow",{
      method:"POST",headers:{accept:"application/json","content-type":"application/json",authkey:process.env.MSG91_AUTHKEY},
      body:JSON.stringify({template_id:process.env.MSG91_TEMPLATE_ID,recipients:[{mobiles:"91"+phone,NAME:friendName,INVITER_DETAILS:memberId+" / "+m.referral_code}]})
    });
    const result=await response.json().catch(()=>({}));
    if(!response.ok||result.type==="error"||result.status==="error"){
      console.error("[DWC invite SMS] Provider rejected request:",response.status);
      return res.status(502).json({error:"SMS सेवा ने अनुरोध स्वीकार नहीं किया। स्वीकृत टेम्पलेट और सेटिंग जाँचें।"});
    }
    recent.push(now);inviteSmsHits.set(req.auth.userId,recent);
    res.json({ok:true,message:"SMS सेवा ने संदेश स्वीकार कर लिया है। वास्तविक डिलीवरी नेटवर्क पर निर्भर है।"});
  }catch(e){next(e);}
});

app.get("/api/me",memberOnly,async(req,res,next)=>{
  try {
    const u=await pool.query("SELECT * FROM users WHERE id=$1",[req.auth.userId]);
    if(!u.rowCount) return res.status(401).json({error:"खाता नहीं मिला।"});
    const refs=await pool.query("SELECT name,created_at FROM users WHERE referred_by=$1 ORDER BY id DESC LIMIT 20",[req.auth.userId]);
    const transactions=await pool.query("SELECT type,amount,note,created_at FROM transactions WHERE user_id=$1 ORDER BY id DESC LIMIT 30",[req.auth.userId]);
    const [welcomeBonus,referralReward]=await Promise.all([setting("welcome_bonus",10),setting("referral_reward",50)]);
    res.json({user:publicUser(u.rows[0]),passwordSet:Boolean(u.rows[0].password_hash),legacyPinSet:Boolean(u.rows[0].pin_hash),deviceLabel:req.auth.deviceLabel||identifyDevice(req.headers["user-agent"]),referrals:refs.rows,transactions:transactions.rows,rewards:{welcomeBonus,referralReward}});
  } catch(e) { next(e); }
});
app.get("/api/me/wallet",memberOnly,async(req,res,next)=>{
  try {
    const [user,summary,history]=await Promise.all([
      pool.query("SELECT balance FROM users WHERE id=$1 AND status='active'",[req.auth.userId]),
      pool.query("SELECT COALESCE(SUM(CASE WHEN amount>0 THEN amount ELSE 0 END),0)::bigint AS total_received,COALESCE(SUM(CASE WHEN amount<0 THEN -amount ELSE 0 END),0)::bigint AS total_used,COUNT(*)::int AS transaction_count FROM transactions WHERE user_id=$1",[req.auth.userId]),
      pool.query("SELECT type,amount,note,created_at FROM transactions WHERE user_id=$1 ORDER BY id DESC LIMIT 20",[req.auth.userId])
    ]);
    if(!user.rowCount) return res.status(404).json({error:"सदस्य खाता नहीं मिला।"});
    res.set("Cache-Control","no-store");
    res.json({balance:Number(user.rows[0].balance||0),totalReceived:Number(summary.rows[0].total_received||0),totalUsed:Number(summary.rows[0].total_used||0),transactionCount:Number(summary.rows[0].transaction_count||0),history:history.rows});
  } catch(e) { next(e); }
});

app.get("/api/me/features",memberOnly,async(req,res,next)=>{
  try{
    const [user,claim,streak,board,earned]=await Promise.all([
      pool.query("SELECT id,name,referral_code,created_at FROM users WHERE id=$1 AND status='active'",[req.auth.userId]),
      pool.query("SELECT 1 FROM daily_reward_claims WHERE user_id=$1 AND claim_date=CURRENT_DATE",[req.auth.userId]),
      pool.query("SELECT COUNT(*)::int AS total FROM daily_reward_claims WHERE user_id=$1",[req.auth.userId]),
      pool.query("SELECT u.name,COUNT(r.id)::int AS referrals FROM users u LEFT JOIN users r ON r.referred_by=u.id AND r.status='active' WHERE u.status='active' GROUP BY u.id,u.name HAVING COUNT(r.id)>0 ORDER BY referrals DESC,u.id ASC LIMIT 10"),
      pool.query("SELECT COALESCE(SUM(CASE WHEN amount>0 THEN amount ELSE 0 END),0)::bigint AS total FROM transactions WHERE user_id=$1",[req.auth.userId])
    ]);
    if(!user.rowCount)return res.status(404).json({error:"सदस्य खाता नहीं मिला।"});
    const total=Number(earned.rows[0].total||0);
    const tiers=[{name:"Bronze Member",badge:"🥉 Bronze",min:0},{name:"Silver Member",badge:"🥈 Silver",min:100},{name:"Gold Member",badge:"🥇 Gold",min:500},{name:"Platinum Member",badge:"💎 Platinum",min:1000}];
    const current=[...tiers].reverse().find(t=>total>=t.min)||tiers[0],next=tiers.find(t=>t.min>total);
    res.set("Cache-Control","no-store");
    res.json({user:{name:user.rows[0].name,memberId:"DWC"+String(user.rows[0].id).padStart(6,"0"),referralCode:user.rows[0].referral_code,createdAt:user.rows[0].created_at},daily:{claimed:!!claim.rowCount,streak:Number(streak.rows[0].total||0),totalClaims:Number(streak.rows[0].total||0)},level:{name:current.name,badge:current.badge,earned:total,next:next?next.min-total:null},leaderboard:board.rows});
  }catch(e){next(e);}
});
app.get("/api/me/qr",memberOnly,async(req,res,next)=>{
  try {
    let r=await pool.query("SELECT qr_token FROM users WHERE id=$1 AND status='active'",[req.auth.userId]);
    if(!r.rowCount) return res.status(404).json({error:"सदस्य खाता नहीं मिला।"});
    let token=r.rows[0].qr_token;
    if(!token) {
      const candidate=crypto.randomBytes(32).toString("hex");
      await pool.query("UPDATE users SET qr_token=$1 WHERE id=$2 AND qr_token IS NULL",[candidate,req.auth.userId]);
      r=await pool.query("SELECT qr_token FROM users WHERE id=$1",[req.auth.userId]);
      token=r.rows[0].qr_token;
    }
    const QRCode=require("qrcode");
    const dataUrl=await QRCode.toDataURL("DWC-MEMBER:"+token,{errorCorrectionLevel:"M",margin:2,width:320,color:{dark:"#101827",light:"#FFFFFF"}});
    res.set("Cache-Control","no-store");
    res.json({qr:dataUrl,memberId:"DWC"+String(req.auth.userId).padStart(6,"0")});
  } catch(e) { next(e); }
});
app.get("/api/members/qr/:token",memberOnly,async(req,res,next)=>{
  const token=String(req.params.token||"");
  if(!/^[0-9a-f]{64}$/i.test(token)) return res.status(400).json({error:"यह DWC Member QR मान्य नहीं है।"});
  try {
    const r=await pool.query(
      "SELECT u.id,u.name,u.status,u.balance,u.created_at,(SELECT COUNT(*)::int FROM users ref WHERE ref.referred_by=u.id AND ref.status='active') AS referral_count,(SELECT COALESCE(SUM(CASE WHEN amount>0 THEN amount ELSE 0 END),0)::bigint FROM transactions t WHERE t.user_id=u.id) AS earned FROM users u WHERE u.qr_token=$1",
      [token]
    );
    if(!r.rowCount||r.rows[0].status!=="active") return res.status(404).json({error:"यह सदस्य QR नहीं मिला या सदस्य सक्रिय नहीं है।"});
    const u=r.rows[0], earned=Number(u.earned||0);
    const tiers=[{name:"Bronze Member",min:0},{name:"Silver Member",min:100},{name:"Gold Member",min:500},{name:"Platinum Member",min:1000}];
    const rank=[...tiers].reverse().find(t=>earned>=t.min)||tiers[0];
    res.set("Cache-Control","no-store");
    res.json({member:{memberId:"DWC"+String(u.id).padStart(6,"0"),name:u.name,rank:rank.name,points:Number(u.balance||0),referrals:Number(u.referral_count||0),status:"Active",memberSince:u.created_at}});
  } catch(e) { next(e); }
});
app.post("/api/me/daily-reward",memberOnly,async(req,res,next)=>{
  const client=await pool.connect();
  try{
    await client.query("BEGIN");
    const inserted=await client.query("INSERT INTO daily_reward_claims(user_id,claim_date) VALUES($1,CURRENT_DATE) ON CONFLICT DO NOTHING RETURNING user_id",[req.auth.userId]);
    if(!inserted.rowCount){await client.query("ROLLBACK");return res.status(409).json({error:"आज का दैनिक रिवॉर्ड पहले ही लिया जा चुका है।"});}
    await client.query("UPDATE users SET balance=balance+5 WHERE id=$1 AND status='active'",[req.auth.userId]);
    await client.query("INSERT INTO transactions(user_id,type,amount,note) VALUES($1,'daily_reward',5,'Daily check-in reward')",[req.auth.userId]);
    await client.query("COMMIT");
    res.json({message:"आज के 5 DWC ऐप-पॉइंट जुड़ गए।"});
  }catch(e){await client.query("ROLLBACK").catch(()=>{});next(e);}finally{client.release();}
});
app.get("/api/me/notifications",memberOnly,async(req,res,next)=>{
  try {
    const r=await pool.query("SELECT id,title,message,read_at,created_at FROM notifications WHERE user_id=$1 ORDER BY id DESC LIMIT 50",[req.auth.userId]);
    res.json({notifications:r.rows});
  } catch(e) { next(e); }
});
app.post("/api/me/notifications/:id/read",memberOnly,async(req,res,next)=>{
  try {
    const r=await pool.query("UPDATE notifications SET read_at=COALESCE(read_at,NOW()) WHERE id=$1 AND user_id=$2 RETURNING id",[req.params.id,req.auth.userId]);
    if(!r.rowCount) return res.status(404).json({error:"Notification नहीं मिला।"});
    res.json({ok:true});
  } catch(e) { next(e); }
});
app.get("/api/me/support-tickets",memberOnly,async(req,res,next)=>{
  try {
    const r=await pool.query("SELECT id,subject,message,status,created_at,updated_at FROM support_tickets WHERE user_id=$1 ORDER BY id DESC LIMIT 50",[req.auth.userId]);
    res.json({tickets:r.rows});
  } catch(e) { next(e); }
});
app.post("/api/me/support-tickets",memberOnly,async(req,res,next)=>{
  const subject=cleanText(req.body.subject,100), message=cleanText(req.body.message,2000);
  if(subject.length<4||message.length<10) return res.status(400).json({error:"विषय कम-से-कम 4 और संदेश कम-से-कम 10 अक्षरों का लिखें।"});
  try {
    const r=await pool.query("INSERT INTO support_tickets(user_id,subject,message) VALUES($1,$2,$3) RETURNING id,subject,message,status,created_at,updated_at",[req.auth.userId,subject,message]);
    res.status(201).json({ok:true,ticket:r.rows[0]});
  } catch(e) { next(e); }
});
app.post("/api/me/sessions/revoke-others",memberOnly,async(req,res,next)=>{
  try {
    const current=readCookie(req,cookieName);
    const r=await pool.query("DELETE FROM sessions WHERE user_id=$1 AND role='member' AND token<>$2",[req.auth.userId,current||""]);
    res.json({ok:true,revoked:r.rowCount,message:r.rowCount+" अन्य लॉगिन सत्र बंद किए गए।"});
  } catch(e) { next(e); }
});

app.post("/api/transfers",memberOnly,async(req,res,next)=>{
  const referralCode=cleanText(req.body.referralCode,24).toUpperCase();
  const amount=Number(req.body.amount);
  const requestId=String(req.body.requestId||"");
  if(!/^DWC[A-F0-9]{8}$/.test(referralCode)) return res.status(400).json({error:"सही Referral Code दर्ज करें।"});
  if(!Number.isSafeInteger(amount)||amount<1||amount>1000000) return res.status(400).json({error:"1 से 1000000 तक पॉइंट भेज सकते हैं।"});
  if(!/^[0-9a-f]{8}-[0-9a-f]{4}-4[0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$/i.test(requestId)) return res.status(400).json({error:"ट्रांसफर अनुरोध सही नहीं है। दोबारा प्रयास करें।"});
  const senderId=Number(req.auth.userId);
  let recipientId=0;
  const client=await pool.connect();
  try {
    await client.query("BEGIN");
    const target=await client.query("SELECT id,referral_code,status FROM users WHERE referral_code=$1",[referralCode]);
    if(!target.rowCount) { await client.query("ROLLBACK"); return res.status(404).json({error:"यह Referral Code किसी सदस्य का नहीं मिला।"}); }
    recipientId=Number(target.rows[0].id);
    if(recipientId===senderId) { await client.query("ROLLBACK"); return res.status(400).json({error:"आप अपने ही खाते में पॉइंट नहीं भेज सकते।"}); }

    const locked=await client.query("SELECT id,name,status,balance FROM users WHERE id=ANY($1::bigint[]) ORDER BY id FOR UPDATE",[[senderId,recipientId]]);
    if(locked.rowCount!==2) { await client.query("ROLLBACK"); return res.status(404).json({error:"सदस्य खाता नहीं मिला।"}); }
    const sender=locked.rows.find(x=>Number(x.id)===senderId);
    const recipient=locked.rows.find(x=>Number(x.id)===recipientId);
    if(!sender||sender.status!=="active"||!recipient||recipient.status!=="active") {
      await client.query("ROLLBACK"); return res.status(400).json({error:"दोनों सदस्य खाते सक्रिय होने चाहिए।"});
    }

    const existing=await client.query("SELECT sender_id,recipient_id,amount FROM transfer_requests WHERE request_id=$1",[requestId]);
    if(existing.rowCount) {
      const old=existing.rows[0];
      await client.query("ROLLBACK");
      if(Number(old.sender_id)===senderId&&Number(old.recipient_id)===recipientId&&Number(old.amount)===amount) return res.json({ok:true,duplicate:true,message:"यह ट्रांसफर पहले ही पूरा हो चुका है।"});
      return res.status(409).json({error:"यह अनुरोध पहले इस्तेमाल हो चुका है।"});
    }
    await client.query("INSERT INTO transfer_requests(request_id,sender_id,recipient_id,amount) VALUES($1,$2,$3,$4)",[requestId,senderId,recipientId,amount]);

    const debit=await client.query("UPDATE users SET balance=balance-$1 WHERE id=$2 AND balance >= $1 RETURNING balance",[amount,senderId]);
    if(!debit.rowCount) { await client.query("ROLLBACK"); return res.status(400).json({error:"आपके खाते में इतने पॉइंट उपलब्ध नहीं हैं।"}); }
    const credit=await client.query("UPDATE users SET balance=balance+$1 WHERE id=$2 RETURNING balance",[amount,recipientId]);
    if(!credit.rowCount) { await client.query("ROLLBACK"); return res.status(400).json({error:"पॉइंट प्राप्त करने वाला खाता उपलब्ध नहीं है।"}); }

    await tx(client,senderId,"transfer_sent",-amount,"पॉइंट भेजे: "+referralCode);
    await tx(client,recipientId,"transfer_received",amount,"पॉइंट प्राप्त: "+(sender.name||"सदस्य"));
    await client.query("COMMIT");
    res.json({ok:true,senderBalance:Number(debit.rows[0].balance),message:amount+" पॉइंट सफलतापूर्वक भेज दिए गए।"});
  } catch(e) {
    await client.query("ROLLBACK").catch(()=>{});
    if(e.code==="23505") {
      const prior=await pool.query("SELECT sender_id,recipient_id,amount FROM transfer_requests WHERE request_id=$1",[requestId]).catch(()=>({rows:[]}));
      if(prior.rows&&prior.rows.length&&Number(prior.rows[0].sender_id)===senderId&&Number(prior.rows[0].recipient_id)===recipientId&&Number(prior.rows[0].amount)===amount) return res.json({ok:true,duplicate:true,message:"यह ट्रांसफर पहले ही पूरा हो चुका है।"});
    }
    next(e);
  } finally { client.release(); }
});
app.post("/api/login",rateLimit,pinLoginRateLimit,async(req,res,next)=>{
  const memberId=String(req.body.memberId||"").trim().toUpperCase();
  const password=String(req.body.password||"");
  const match=memberId.match(/^DWC(\d{1,18})$/);
  if(!match||password.length<6||password.length>128) return res.status(400).json({error:"Member ID और पासवर्ड सही भरें।"});
  const idText=match[1].replace(/^0+(?=\d)/,"");
  try {
    const r=await pool.query("SELECT id,status,password_hash,pin_hash FROM users WHERE id::text=$1",[idText]);
    if(!r.rowCount||r.rows[0].status!=="active") return res.status(401).json({error:"Member ID या पासवर्ड सही नहीं है।"});
    const u=r.rows[0];
    let accepted=false;
    if(u.password_hash) accepted=await verifyPin(password,u.password_hash);
    else if(u.pin_hash&&validPin(password)) accepted=await verifyPin(password,u.pin_hash);
    if(!accepted) return res.status(401).json({error:"Member ID या पासवर्ड सही नहीं है।"});
    await createSession(res,u.id,"member",req);
    res.json({ok:true,passwordSet:Boolean(u.password_hash),needsPasswordUpdate:!u.password_hash});
  } catch(e) { next(e); }
});
app.post("/api/me/password",memberOnly,async(req,res,next)=>{
  const currentPassword=String(req.body.currentPassword||"");
  const newPassword=String(req.body.newPassword||"");
  const confirmPassword=String(req.body.confirmPassword||"");
  if(!validPassword(newPassword)||newPassword!==confirmPassword) return res.status(400).json({error:"कम-से-कम 8 अक्षरों का एक जैसा नया पासवर्ड दोनों जगह दर्ज करें।"});
  try {
    const r=await pool.query("SELECT password_hash,pin_hash FROM users WHERE id=$1",[req.auth.userId]);
    if(!r.rowCount) return res.status(404).json({error:"सदस्य खाता नहीं मिला।"});
    if(r.rows[0].password_hash) {
      if(!(await verifyPin(currentPassword,r.rows[0].password_hash))) return res.status(401).json({error:"मौजूदा पासवर्ड सही नहीं है।"});
    } else if(r.rows[0].pin_hash) {
      if(!validPin(currentPassword)||!(await verifyPin(currentPassword,r.rows[0].pin_hash))) return res.status(401).json({error:"पुराना PIN सही नहीं है।"});
    }
    const passwordHash=await hashPin(newPassword);
    await pool.query("UPDATE users SET password_hash=$1,pin_hash=NULL WHERE id=$2",[passwordHash,req.auth.userId]);
    res.json({ok:true,message:"आपका नया पासवर्ड सुरक्षित रूप से सेव हो गया।"});
  } catch(e) { next(e); }
});
app.post("/api/logout",async(req,res,next)=>{
  try { const t=readCookie(req,cookieName); if(t) await pool.query("DELETE FROM sessions WHERE token=$1",[t]); clearCookie(res); res.json({ok:true}); }
  catch(e) { next(e); }
});
app.post("/api/admin/login",rateLimit,async(req,res)=>{
  const a=Buffer.from(String(req.body.password||"")), b=Buffer.from(ADMIN_PASSWORD);
  if(a.length!==b.length || !crypto.timingSafeEqual(a,b)) return res.status(401).json({error:"Admin password सही नहीं है।"});
  await createSession(res,null,"admin",req); res.json({ok:true});
});
app.get("/api/admin/summary",adminOnly,async(req,res,next)=>{
  try {
    const [stats,settings,members]=await Promise.all([
      pool.query("SELECT COUNT(*)::int AS total,COUNT(*) FILTER(WHERE status='active')::int AS active,COALESCE(SUM(balance),0)::int AS tokens,COUNT(*) FILTER(WHERE created_at>=date_trunc('month',NOW()))::int AS joined_this_month,(SELECT COUNT(*)::int FROM transactions) AS transaction_count FROM users"),
      pool.query("SELECT key,value FROM settings"),
      pool.query("SELECT * FROM users ORDER BY id DESC LIMIT 100")
    ]);
    res.json({stats:stats.rows[0],settings:Object.fromEntries(settings.rows.map(x=>[x.key,Number(x.value)])),members:members.rows.map(publicUser)});
  } catch(e) { next(e); }
});
app.get("/api/admin/support-tickets",adminOnly,async(req,res,next)=>{
  try {
    const r=await pool.query("SELECT t.id,t.subject,t.message,t.status,t.created_at,t.updated_at,u.name,u.phone FROM support_tickets t JOIN users u ON u.id=t.user_id ORDER BY t.id DESC LIMIT 200");
    res.json({tickets:r.rows});
  } catch(e) { next(e); }
});
app.patch("/api/admin/support-tickets/:id",adminOnly,async(req,res,next)=>{
  const status=req.body.status;
  if(!["open","in_progress","resolved"].includes(status)) return res.status(400).json({error:"Ticket status सही नहीं है।"});
  try {
    const r=await pool.query("UPDATE support_tickets SET status=$1,updated_at=NOW() WHERE id=$2 RETURNING user_id,subject",[status,req.params.id]);
    if(!r.rowCount) return res.status(404).json({error:"Ticket नहीं मिला।"});
    const labels={open:"खुला",in_progress:"काम जारी",resolved:"हल हो गया"};
    await pool.query("INSERT INTO notifications(user_id,title,message) VALUES($1,$2,$3)",[r.rows[0].user_id,"Support ticket update","आपके टिकट #"+req.params.id+" (“"+r.rows[0].subject+"”) का स्टेटस: "+labels[status]]);
    res.json({ok:true});
  } catch(e) { next(e); }
});
app.post("/api/admin/notifications",adminOnly,async(req,res,next)=>{
  const title=cleanText(req.body.title,100), message=cleanText(req.body.message,1000);
  if(title.length<3||message.length<5) return res.status(400).json({error:"शीर्षक और संदेश सही लिखें।"});
  try {
    const r=await pool.query("INSERT INTO notifications(user_id,title,message) SELECT id,$1,$2 FROM users WHERE status='active' RETURNING id",[title,message]);
    res.status(201).json({ok:true,recipients:r.rowCount});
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
  const name=cleanText(req.body.name,60), phone=phoneDigits(req.body.phone), password=String(req.body.password||"");
  if(name.length<2||!/^\d{10}$/.test(phone)||!validPassword(password)) return res.status(400).json({error:"सही नाम, 10 अंकों का मोबाइल नंबर और कम-से-कम 8 अक्षरों का पासवर्ड दें।"});
  const passwordHash=await hashPin(password);
  const client=await pool.connect();
  try {
    await client.query("BEGIN");
    const code=await makeReferralCode(client);
    const r=await client.query("INSERT INTO users(name,phone,referral_code,password_hash) VALUES($1,$2,$3,$4) RETURNING *",[name,phone,code,passwordHash]);
    await client.query("COMMIT"); res.status(201).json({ok:true,member:publicUser(r.rows[0])});
  } catch(e) {
    await client.query("ROLLBACK").catch(()=>{});
    if(e.code==="23505") return res.status(409).json({error:"यह मोबाइल नंबर पहले से मौजूद है।"});
    next(e);
  } finally { client.release(); }
});
app.post("/api/admin/members/:id/password",adminOnly,async(req,res,next)=>{
  const password=String(req.body.password||"");
  const userId=Number(req.params.id);
  if(!Number.isSafeInteger(userId)||userId<=0||!validPassword(password)) return res.status(400).json({error:"Member ID और कम-से-कम 8 अक्षरों का पासवर्ड सही दें।"});
  try {
    const passwordHash=await hashPin(password);
    const r=await pool.query("UPDATE users SET password_hash=$1,pin_hash=NULL WHERE id=$2 RETURNING id",[passwordHash,userId]);
    if(!r.rowCount) return res.status(404).json({error:"सदस्य नहीं मिला।"});
    await pool.query("DELETE FROM sessions WHERE user_id=$1 AND role='member'",[userId]);
    res.json({ok:true,message:"पासवर्ड रीसेट हो गया। पुराने लॉगिन सत्र बंद कर दिए गए हैं।"});
  } catch(e) { next(e); }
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

app.get(["/app","/app/"],(req,res)=>res.sendFile(path.join(__dirname,"public","app","index.html"),{headers:{"Cache-Control":"no-cache"}}));
app.get(["/","/admin"],(req,res)=>res.sendFile(path.join(__dirname,"public","index.html")));
app.use((err,req,res,next)=>{
  console.error(err && (err.stack||err.message) || err);
  if(res.headersSent) return next(err);
  res.status(500).json({error:"Server error. कृपया थोड़ी देर बाद प्रयास करें।"});
});
async function cleanupMembersWithExactly100Points() {
  if(process.env.CLEANUP_BALANCE_100_ONCE!=="true") return;
  const done=await pool.query("SELECT value FROM settings WHERE key=$1",["cleanup_balance_100_once"]);
  if(done.rowCount&&done.rows[0].value==="done") return;

  const client=await pool.connect();
  try {
    await client.query("BEGIN");
    const targets=await client.query("SELECT id FROM users WHERE balance=100 FOR UPDATE");
    const ids=targets.rows.map(row=>row.id);
    if(ids.length) {
      await client.query("UPDATE users SET referred_by=NULL WHERE referred_by=ANY($1::bigint[])",[ids]);
      await client.query("DELETE FROM transfer_requests WHERE sender_id=ANY($1::bigint[]) OR recipient_id=ANY($1::bigint[])",[ids]);
      await client.query("DELETE FROM transactions WHERE user_id=ANY($1::bigint[])",[ids]);
      await client.query("DELETE FROM sessions WHERE user_id=ANY($1::bigint[])",[ids]);
      await client.query("DELETE FROM users WHERE id=ANY($1::bigint[])",[ids]);
    }
    await client.query("INSERT INTO settings(key,value) VALUES($1,$2) ON CONFLICT(key) DO UPDATE SET value=EXCLUDED.value",["cleanup_balance_100_once","done"]);
    await client.query("COMMIT");
    console.log("[DWC cleanup] Removed "+ids.length+" members with exactly 100 points.");
  } catch(e) {
    await client.query("ROLLBACK").catch(()=>{});
    throw e;
  } finally { client.release(); }
}

async function cleanupExactlyFourMembersOnce() {
  if(process.env.CLEANUP_EXACTLY_FOUR_MEMBERS_ONCE!=="true") return;
  const key="cleanup_exactly_four_members_once";
  const client=await pool.connect();
  try {
    await client.query("BEGIN");
    await client.query("LOCK TABLE users IN ACCESS EXCLUSIVE MODE");
    const done=await client.query("SELECT value FROM settings WHERE key=$1 FOR UPDATE",[key]);
    if(done.rowCount) {
      await client.query("COMMIT");
      return;
    }
    const targets=await client.query("SELECT id FROM users ORDER BY id FOR UPDATE");
    const ids=targets.rows.map(row=>row.id);
    let deleted=0;
    if(ids.length===4) {
      await client.query("UPDATE users SET referred_by=NULL WHERE referred_by=ANY($1::bigint[])",[ids]);
      await client.query("DELETE FROM transfer_requests WHERE sender_id=ANY($1::bigint[]) OR recipient_id=ANY($1::bigint[])",[ids]);
      await client.query("DELETE FROM transactions WHERE user_id=ANY($1::bigint[])",[ids]);
      await client.query("DELETE FROM sessions WHERE user_id=ANY($1::bigint[])",[ids]);
      const removed=await client.query("DELETE FROM users WHERE id=ANY($1::bigint[]) RETURNING id",[ids]);
      deleted=removed.rowCount;
    }
    const result=ids.length===4?"deleted":"skipped_count_"+ids.length;
    await client.query("INSERT INTO settings(key,value) VALUES($1,$2) ON CONFLICT(key) DO UPDATE SET value=EXCLUDED.value",[key,result]);
    await client.query("COMMIT");
    if(deleted===4) console.log("[DWC cleanup] Deleted all 4 member accounts and their related sessions, transfers and transactions.");
    else console.log("[DWC cleanup] No accounts deleted; expected exactly 4 members but found "+ids.length+".");
  } catch(e) {
    await client.query("ROLLBACK").catch(()=>{});
    throw e;
  } finally { client.release(); }
}

async function init() {
  const schema =
    "CREATE TABLE IF NOT EXISTS users(id BIGSERIAL PRIMARY KEY,name VARCHAR(60) NOT NULL,phone VARCHAR(10) UNIQUE NOT NULL,referral_code VARCHAR(24) UNIQUE NOT NULL,referred_by BIGINT REFERENCES users(id),status VARCHAR(16) NOT NULL DEFAULT 'active',balance BIGINT NOT NULL DEFAULT 0,pin_hash TEXT,created_at TIMESTAMPTZ NOT NULL DEFAULT NOW());" +
    "ALTER TABLE users ADD COLUMN IF NOT EXISTS pin_hash TEXT;" +
    "ALTER TABLE users ADD COLUMN IF NOT EXISTS password_hash TEXT;" +
    "ALTER TABLE users ADD COLUMN IF NOT EXISTS qr_token VARCHAR(64) UNIQUE;" +
    "CREATE TABLE IF NOT EXISTS transactions(id BIGSERIAL PRIMARY KEY,user_id BIGINT NOT NULL REFERENCES users(id),type VARCHAR(32) NOT NULL,amount BIGINT NOT NULL,note VARCHAR(160),created_at TIMESTAMPTZ NOT NULL DEFAULT NOW());" +
    "CREATE TABLE IF NOT EXISTS transfer_requests(request_id UUID PRIMARY KEY,sender_id BIGINT NOT NULL REFERENCES users(id),recipient_id BIGINT NOT NULL REFERENCES users(id),amount BIGINT NOT NULL CHECK(amount>0),created_at TIMESTAMPTZ NOT NULL DEFAULT NOW());" +
    "CREATE TABLE IF NOT EXISTS sessions(token VARCHAR(128) PRIMARY KEY,user_id BIGINT,role VARCHAR(16) NOT NULL,device_label VARCHAR(100),expires_at TIMESTAMPTZ NOT NULL);" +
    "ALTER TABLE sessions ADD COLUMN IF NOT EXISTS device_label VARCHAR(100);" +
    "CREATE TABLE IF NOT EXISTS settings(key VARCHAR(40) PRIMARY KEY,value VARCHAR(40) NOT NULL);" +
    "CREATE TABLE IF NOT EXISTS notifications(id BIGSERIAL PRIMARY KEY,user_id BIGINT NOT NULL REFERENCES users(id) ON DELETE CASCADE,title VARCHAR(100) NOT NULL,message VARCHAR(1000) NOT NULL,read_at TIMESTAMPTZ,created_at TIMESTAMPTZ NOT NULL DEFAULT NOW());" +
    "CREATE INDEX IF NOT EXISTS notifications_user_id_idx ON notifications(user_id,id DESC);" +
    "CREATE TABLE IF NOT EXISTS support_tickets(id BIGSERIAL PRIMARY KEY,user_id BIGINT NOT NULL REFERENCES users(id) ON DELETE CASCADE,subject VARCHAR(100) NOT NULL,message VARCHAR(2000) NOT NULL,status VARCHAR(20) NOT NULL DEFAULT 'open',created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),updated_at TIMESTAMPTZ NOT NULL DEFAULT NOW());"
    + "CREATE TABLE IF NOT EXISTS daily_reward_claims(user_id BIGINT NOT NULL REFERENCES users(id) ON DELETE CASCADE,claim_date DATE NOT NULL,created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),PRIMARY KEY(user_id,claim_date));" +
    "INSERT INTO settings(key,value) VALUES('welcome_bonus','10'),('referral_reward','50') ON CONFLICT(key) DO NOTHING;";
  await pool.query(schema);
  await cleanupMembersWithExactly100Points();
  await cleanupExactlyFourMembersOnce();
  app.listen(PORT,"0.0.0.0",()=>console.log("DWC TOKEN MALL listening on "+PORT));
}
init().catch(err=>{console.error("Startup failed",err);process.exit(1);});
