const encoder = new TextEncoder();
const json = (data, status=200, headers={}) => new Response(JSON.stringify(data), {status, headers: {"content-type":"application/json; charset=utf-8", "cache-control":"no-store", ...headers}});
const text = (s, status=200, headers={}) => new Response(s, {status, headers});
const headers = {"x-content-type-options":"nosniff","referrer-policy":"strict-origin-when-cross-origin","x-frame-options":"DENY","permissions-policy":"camera=(), microphone=(), geolocation=()","content-security-policy":"default-src 'self'; img-src 'self' data: blob:; media-src 'self' blob: https:; style-src 'self' 'unsafe-inline'; script-src 'self'; connect-src 'self' wss: https:; frame-ancestors 'none'; base-uri 'self'; form-action 'self'"};
const b64 = b => btoa(String.fromCharCode(...new Uint8Array(b))).replaceAll("+","-").replaceAll("/","_").replace(/=+$/,"");
const random = n => { const a = new Uint8Array(n); crypto.getRandomValues(a); return b64(a); };
async function digest(s) { return b64(await crypto.subtle.digest("SHA-256", encoder.encode(s))); }
async function passwordHash(password, salt) {
  const key = await crypto.subtle.importKey("raw", encoder.encode(password), "PBKDF2", false, ["deriveBits"]);
  const bits = await crypto.subtle.deriveBits({name:"PBKDF2", salt:encoder.encode(salt), iterations:210000, hash:"SHA-256"}, key, 256);
  return b64(bits);
}
function cookie(token) { return `vyra_session=${token}; Path=/; HttpOnly; Secure; SameSite=Strict; Max-Age=604800`; }
function getToken(req) { return (req.headers.get("Cookie")||"").split(";").map(x=>x.trim()).find(x=>x.startsWith("vyra_session="))?.slice(13) || ""; }
async function userFor(req, env) {
  const token=getToken(req); if(!token) return null;
  return env.DB.prepare("SELECT u.id,u.username,u.role FROM sessions s JOIN users u ON u.id=s.user_id WHERE s.token_hash=? AND s.expires_at>?").bind(await digest(token), Math.floor(Date.now()/1000)).first();
}
function validUrl(value) {
  try { const u=new URL(value); return ["http:","https:"].includes(u.protocol) && !u.username && !u.password; } catch { return false; }
}
function safeAlias(s) { return /^[a-zA-Z0-9_-]{3,32}$/.test(s||""); }
async function log(env, userId, kind, detail) { await env.DB.prepare("INSERT INTO activity(id,user_id,kind,detail) VALUES(?,?,?,?)").bind(crypto.randomUUID(),userId||null,kind,String(detail).slice(0,180)).run(); }
async function api(req, env, ctx) {
  const url=new URL(req.url), path=url.pathname, method=req.method;
  if(path==="/api/health") return json({ok:true,name:"VYRA ULTIMATE",api:"ready"});
  if(path==="/api/register" && method==="POST") {
    const b=await req.json(); const username=String(b.username||"").trim(), password=String(b.password||"");
    if(!/^[a-zA-Z0-9_]{3,24}$/.test(username)||password.length<10||password.length>128) return json({error:"Username 3-24 karakter; password 10-128 karakter."},400);
    const salt=random(16), hash=await passwordHash(password,salt), id=crypto.randomUUID();
    try { await env.DB.prepare("INSERT INTO users(id,username,password_hash,salt) VALUES(?,?,?,?)").bind(id,username,hash,salt).run(); }
    catch { return json({error:"Username sudah digunakan."},409); }
    await log(env,id,"register","Akun dibuat");
    return json({ok:true,message:"Akun dibuat. Silakan login."},201);
  }
  if(path==="/api/login" && method==="POST") {
    const b=await req.json(), username=String(b.username||""), password=String(b.password||"");
    const u=await env.DB.prepare("SELECT * FROM users WHERE username=?").bind(username).first();
    if(!u || await passwordHash(password,u.salt)!==u.password_hash) return json({error:"Username atau password salah."},401);
    const token=random(32), expires=Math.floor(Date.now()/1000)+604800;
    await env.DB.prepare("INSERT INTO sessions(token_hash,user_id,expires_at) VALUES(?,?,?)").bind(await digest(token),u.id,expires).run();
    return json({ok:true,user:{username:u.username,role:u.role}},200,{ "set-cookie":cookie(token) });
  }
  if(path==="/api/logout" && method==="POST") {
    const token=getToken(req); if(token) await env.DB.prepare("DELETE FROM sessions WHERE token_hash=?").bind(await digest(token)).run();
    return json({ok:true},200,{"set-cookie":"vyra_session=; Path=/; HttpOnly; Secure; SameSite=Strict; Max-Age=0"});
  }
  const user=await userFor(req,env);
  if(path==="/api/me") return json({user:user||null});
  if(path.startsWith("/api/") && !user && !["/api/health","/api/login","/api/register"].includes(path)) return json({error:"Login diperlukan."},401);

  if(path==="/api/links" && method==="GET") {
    const rows=await env.DB.prepare("SELECT id,alias,target_url,clicks,created_at FROM links WHERE user_id=? ORDER BY created_at DESC LIMIT 100").bind(user.id).all();
    return json({links:rows.results});
  }
  if(path==="/api/links" && method==="POST") {
    const b=await req.json(), target=String(b.url||""), alias=String(b.alias||"").trim()||random(5).toLowerCase();
    if(!validUrl(target)) return json({error:"URL tidak valid. Gunakan http atau https."},400);
    if(!safeAlias(alias)) return json({error:"Alias harus 3-32 karakter: huruf, angka, _ atau -."},400);
    try { await env.DB.prepare("INSERT INTO links(id,user_id,alias,target_url) VALUES(?,?,?,?)").bind(crypto.randomUUID(),user.id,alias,target).run(); }
    catch { return json({error:"Alias sudah dipakai."},409); }
    await log(env,user.id,"link","Membuat /s/"+alias);
    return json({ok:true,short_url:new URL("/s/"+alias,req.url).toString(),alias},201);
  }
  if(path.startsWith("/api/links/") && method==="DELETE") {
    const alias=decodeURIComponent(path.split("/").pop());
    const r=await env.DB.prepare("DELETE FROM links WHERE alias=? AND user_id=?").bind(alias,user.id).run();
    return json({ok:!!r.meta.changes});
  }
  if(path==="/api/files" && method==="GET") {
    const prefix=`${user.id}/`, listed=await env.FILES.list({prefix,limit:100});
    return json({files:listed.objects.map(o=>({key:o.key.slice(prefix.length),size:o.size,uploaded:o.uploaded.toISOString()}))});
  }
  if(path==="/api/files" && method==="POST") {
    const form=await req.formData(), file=form.get("file");
    if(!(file instanceof File)) return json({error:"File tidak ditemukan."},400);
    if(file.size>10*1024*1024) return json({error:"Maksimum upload 10 MB."},413);
    const name=String(file.name||"upload.bin").replace(/[^a-zA-Z0-9._-]/g,"_").slice(0,100);
    const key=`${user.id}/${Date.now()}-${name}`;
    await env.FILES.put(key,await file.arrayBuffer(),{httpMetadata:{contentType:file.type||"application/octet-stream"}});
    await log(env,user.id,"file","Upload "+name);
    return json({ok:true,key:key.slice(user.id.length+1)},201);
  }
  if(path.startsWith("/api/files/") && method==="GET") {
    const key=decodeURIComponent(path.slice("/api/files/".length));
    const obj=await env.FILES.get(`${user.id}/${key}`); if(!obj) return json({error:"File tidak ditemukan."},404);
    return new Response(obj.body,{headers:{"content-type":obj.httpMetadata?.contentType||"application/octet-stream","content-disposition":`attachment; filename="${key.split("/").pop().replace(/"/g,"")}"`,"x-content-type-options":"nosniff"}});
  }
  if(path.startsWith("/api/files/") && method==="DELETE") {
    const key=decodeURIComponent(path.slice("/api/files/".length)); await env.FILES.delete(`${user.id}/${key}`); return json({ok:true});
  }
  if(path==="/api/dashboard") {
    const [links,files,clicks,activities]=await Promise.all([
      env.DB.prepare("SELECT COUNT(*) n FROM links WHERE user_id=?").bind(user.id).first(),
      env.FILES.list({prefix:`${user.id}/`,limit:1000}),
      env.DB.prepare("SELECT COALESCE(SUM(clicks),0) n FROM links WHERE user_id=?").bind(user.id).first(),
      env.DB.prepare("SELECT kind,detail,created_at FROM activity WHERE user_id=? ORDER BY created_at DESC LIMIT 8").bind(user.id).all()
    ]);
    return json({links:links.n,files:files.objects.length,clicks:clicks.n,activities:activities.results});
  }
  if(path==="/api/admin" && user.role==="admin") {
    const stats=await env.DB.prepare("SELECT (SELECT COUNT(*) FROM users) users,(SELECT COUNT(*) FROM links) links,(SELECT COALESCE(SUM(clicks),0) FROM links) clicks").first();
    const users=await env.DB.prepare("SELECT id,username,role,created_at FROM users ORDER BY created_at DESC LIMIT 100").all();
    return json({stats,users:users.results});
  }
  if(path==="/api/admin") return json({error:"Akses admin ditolak."},403);
  if(path==="/api/chat-ticket") {
    const ticket=random(24); return json({ticket,username:user.username});
  }
  return json({error:"Endpoint tidak ditemukan."},404);
}

export class ChatRoom {
  constructor(state, env) { this.state=state; this.env=env; }
  async fetch(request) {
    const pair=new WebSocketPair(), [client,server]=Object.values(pair);
    server.accept();
    server.addEventListener("message", e=>{ try { const msg=JSON.parse(e.data); if(typeof msg.text!=="string"||msg.text.length>1000) return; const out=JSON.stringify({username:String(msg.username||"Guest").slice(0,24),text:msg.text,at:new Date().toISOString()}); this.state.getWebSockets().forEach(ws=>{try{ws.send(out)}catch{}}); } catch {} });
    return new Response(null,{status:101,webSocket:client});
  }
}

export default {
  async fetch(req,env,ctx) {
    try {
      const url=new URL(req.url);
      if(url.pathname==="/api/chat" && req.headers.get("Upgrade")==="websocket") {
        const id=env.CHAT.idFromName("global-room"), stub=env.CHAT.get(id); return stub.fetch(req);
      }
      if(url.pathname.startsWith("/api/")) {
        const res=await api(req,env,ctx); const h=new Headers(res.headers); for(const [k,v] of Object.entries(headers)) h.set(k,v); return new Response(res.body,{status:res.status,headers:h});
      }
      if(url.pathname==="/s/" || url.pathname.startsWith("/s/")) {
        const alias=decodeURIComponent(url.pathname.slice(3));
        const link=await env.DB.prepare("SELECT target_url FROM links WHERE alias=?").bind(alias).first();
        if(!link) return text("Link tidak ditemukan",404,headers);
        ctx.waitUntil(env.DB.prepare("UPDATE links SET clicks=clicks+1 WHERE alias=?").bind(alias).run());
        return Response.redirect(link.target_url,302);
      }
      const res=await env.ASSETS.fetch(req);
      const h=new Headers(res.headers); for(const [k,v] of Object.entries(headers)) h.set(k,v);
      return new Response(res.body,{status:res.status,headers:h});
    } catch(e) { return json({error:"Server error",detail:"Request gagal diproses."},500,headers); }
  }
};