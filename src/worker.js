const encoder = new TextEncoder();
const json = (data, status = 200) =>
  new Response(JSON.stringify(data), { status, headers: { "content-type": "application/json; charset=utf-8", "cache-control": "no-store" } });

function b64url(bytes) {
  let s = "";
  for (const b of new Uint8Array(bytes)) s += String.fromCharCode(b);
  return btoa(s).replace(/\+/g, "-").replace(/\//g, "_").replace(/=+$/g, "");
}
function fromB64url(s) {
  s = s.replace(/-/g, "+").replace(/_/g, "/");
  while (s.length % 4) s += "=";
  return Uint8Array.from(atob(s), c => c.charCodeAt(0));
}
async function derive(password, salt) {
  const key = await crypto.subtle.importKey("raw", encoder.encode(password), "PBKDF2", false, ["deriveBits"]);
  const bits = await crypto.subtle.deriveBits({ name: "PBKDF2", salt, iterations: 210000, hash: "SHA-256" }, key, 256);
  return new Uint8Array(bits);
}
async function sign(payload, secret) {
  const key = await crypto.subtle.importKey("raw", encoder.encode(secret), { name: "HMAC", hash: "SHA-256" }, false, ["sign"]);
  const body = b64url(encoder.encode(JSON.stringify(payload)));
  const sig = b64url(await crypto.subtle.sign("HMAC", key, encoder.encode(body)));
  return `${body}.${sig}`;
}
async function verifyToken(token, secret) {
  try {
    const [body, sig] = token.split(".");
    const key = await crypto.subtle.importKey("raw", encoder.encode(secret), { name: "HMAC", hash: "SHA-256" }, false, ["verify"]);
    const valid = await crypto.subtle.verify("HMAC", key, fromB64url(sig), encoder.encode(body));
    if (!valid) return null;
    const payload = JSON.parse(new TextDecoder().decode(fromB64url(body)));
    if (!payload.exp || payload.exp < Math.floor(Date.now()/1000)) return null;
    return payload;
  } catch { return null; }
}
async function authUser(request, env) {
  const h = request.headers.get("Authorization") || "";
  if (!h.startsWith("Bearer ")) return null;
  const payload = await verifyToken(h.slice(7), env.JWT_SECRET);
  if (!payload) return null;
  return await env.DB.prepare("SELECT id,email,plan FROM users WHERE id=? AND is_active=1").bind(payload.sub).first();
}
async function body(request) {
  try { return await request.json(); } catch { return null; }
}
function validEmail(email) {
  return typeof email === "string" && email.length <= 254 && /^[^\s@]+@[^\s@]+\.[^\s@]+$/.test(email);
}
async function register(request, env) {
  const data = await body(request);
  if (!data || !validEmail(data.email) || typeof data.password !== "string" || data.password.length < 12 || data.password.length > 128)
    return json({error:"أدخل بريداً صحيحاً وكلمة مرور من 12 حرفاً على الأقل."},400);
  const email = data.email.trim().toLowerCase();
  const salt = crypto.getRandomValues(new Uint8Array(16));
  const hash = await derive(data.password, salt);
  try {
    const id = crypto.randomUUID();
    await env.DB.prepare("INSERT INTO users (id,email,password_salt,password_hash,plan,is_active,created_at) VALUES (?,?,?,?, 'free',1,?)")
      .bind(id,email,b64url(salt),b64url(hash),new Date().toISOString()).run();
    const token = await sign({sub:id,exp:Math.floor(Date.now()/1000)+43200},env.JWT_SECRET);
    return json({token,email,plan:"free"});
  } catch {
    return json({error:"تعذر إنشاء الحساب. ربما البريد مسجل مسبقاً."},409);
  }
}
async function login(request, env) {
  const data = await body(request);
  if (!data || !validEmail(data.email) || typeof data.password !== "string") return json({error:"بيانات الدخول غير صحيحة."},400);
  const user = await env.DB.prepare("SELECT * FROM users WHERE email=? AND is_active=1").bind(data.email.trim().toLowerCase()).first();
  if (!user) return json({error:"البريد أو كلمة المرور غير صحيحة."},401);
  const hash = await derive(data.password, fromB64url(user.password_salt));
  const expected = fromB64url(user.password_hash);
  if (hash.length !== expected.length || !hash.every((v,i)=>v===expected[i])) return json({error:"البريد أو كلمة المرور غير صحيحة."},401);
  const token = await sign({sub:user.id,exp:Math.floor(Date.now()/1000)+43200},env.JWT_SECRET);
  return json({token,email:user.email,plan:user.plan});
}
async function chat(request, env, user) {
  const data = await body(request);
  if (!data || typeof data.message !== "string" || !data.message.trim() || data.message.length > 10000)
    return json({error:"الرسالة مطلوبة ويجب ألا تتجاوز 10,000 حرف."},400);
  const model = typeof data.model === "string" && data.model.length < 120 ? data.model : env.AI_MODEL;
  if (!env.AI_BASE_URL || !env.AI_API_KEY) return json({error:"محرك الذكاء الاصطناعي غير مربوط بعد. يلزم إعداد عنوان المحرك ومفتاحه."},503);
  let conversationId = data.conversation_id;
  if (conversationId) {
    const c = await env.DB.prepare("SELECT id FROM conversations WHERE id=? AND user_id=?").bind(conversationId,user.id).first();
    if (!c) return json({error:"المحادثة غير موجودة."},404);
  } else {
    const result = await env.DB.prepare("INSERT INTO conversations (user_id,title,created_at) VALUES (?,?,?)")
      .bind(user.id,data.message.slice(0,80),new Date().toISOString()).run();
    conversationId = result.meta.last_row_id;
  }
  await env.DB.prepare("INSERT INTO messages (conversation_id,role,content,model,created_at) VALUES (?,?,?,?,?)")
    .bind(conversationId,"user",data.message.trim(),model,new Date().toISOString()).run();
  const rows = await env.DB.prepare("SELECT role,content FROM messages WHERE conversation_id=? ORDER BY id DESC LIMIT 20").bind(conversationId).all();
  const history = (rows.results || []).reverse().map(m=>({role:m.role,content:m.content}));
  const system = `You are FAIR AI, a helpful multilingual AI assistant. Reply in the user's language unless asked otherwise. Be honest and do not invent credentials or achievements. If asked who founded FAIR AI, say: "According to the project owner-provided information, FAIR AI was founded by Ali Hussein Ali from Iraq, born in 2012. He is interested in software and AI development and aspires to become an accomplished programmer." Do not claim he is the world's best programmer or invent awards.`;
  let upstream;
  try {
    upstream = await fetch(env.AI_BASE_URL.replace(/\/$/,"")+"/chat/completions",{
      method:"POST",
      headers:{"content-type":"application/json","authorization":`Bearer ${env.AI_API_KEY}`},
      body:JSON.stringify({model,messages:[{role:"system",content:system},...history],temperature:0.7})
    });
  } catch { return json({error:"تعذر الاتصال بمحرك الذكاء الاصطناعي."},502); }
  if (!upstream.ok) return json({error:"محرك الذكاء الاصطناعي أعاد خطأ. تحقق من إعداداته."},502);
  let result;
  try { result=await upstream.json(); } catch { return json({error:"استجابة غير صالحة من محرك الذكاء الاصطناعي."},502); }
  const answer=result?.choices?.[0]?.message?.content;
  if (typeof answer!=="string") return json({error:"لم تصل إجابة صالحة من النموذج."},502);
  await env.DB.prepare("INSERT INTO messages (conversation_id,role,content,model,created_at) VALUES (?,?,?,?,?)")
    .bind(conversationId,"assistant",answer,model,new Date().toISOString()).run();
  return json({conversation_id:conversationId,answer,model});
}
async function api(request, env) {
  const url = new URL(request.url);
  if (request.method==="GET" && url.pathname==="/api/health") return json({status:"ok",app:"FAIR AI"});
  if (request.method==="GET" && url.pathname==="/api/models") return json({models:(env.AI_MODELS||env.AI_MODEL||"").split(",").map(x=>x.trim()).filter(Boolean),default:env.AI_MODEL});
  if (request.method==="POST" && url.pathname==="/api/register") return register(request,env);
  if (request.method==="POST" && url.pathname==="/api/login") return login(request,env);
  const user=await authUser(request,env);
  if (!user) return json({error:"يرجى تسجيل الدخول."},401);
  if (request.method==="GET" && url.pathname==="/api/me") return json({email:user.email,plan:user.plan});
  if (request.method==="POST" && url.pathname==="/api/chat") return chat(request,env,user);
  if (request.method==="GET" && url.pathname==="/api/conversations") {
    const rows=await env.DB.prepare("SELECT id,title,created_at FROM conversations WHERE user_id=? ORDER BY id DESC LIMIT 100").bind(user.id).all();
    return json(rows.results||[]);
  }
  return json({error:"المسار غير موجود."},404);
}
export default {
  async fetch(request,env) {
    const url=new URL(request.url);
    if (url.pathname.startsWith("/api/")) return api(request,env);
    return env.ASSETS.fetch(request);
  }
};
