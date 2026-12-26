const CORS_ORIGINS = ["https://hoodblaqo.github.io", "http://localhost:8000", "http://127.0.0.1:8000"];
const DAY = 86400000;
function cors(origin) {
  const allow = CORS_ORIGINS.includes(origin) ? origin : CORS_ORIGINS[0];
  return {"Access-Control-Allow-Origin":allow,"Access-Control-Allow-Methods":"GET,POST,DELETE,OPTIONS","Access-Control-Allow-Headers":"Content-Type,Authorization","Access-Control-Max-Age":"86400","Vary":"Origin"};
}
function json(data,status,headers) {
  return new Response(JSON.stringify(data),{status:status||200,headers:{"Content-Type":"application/json; charset=utf-8","Cache-Control":"no-store",...(headers||{})}});
}
function bytesHex(bytes){return Array.from(bytes).map(x=>x.toString(16).padStart(2,"0")).join("");}
function hexBytes(hex){const a=new Uint8Array(hex.length/2);for(let i=0;i<a.length;i++)a[i]=parseInt(hex.slice(i*2,i*2+2),16);return a;}
function randomHex(n){const a=new Uint8Array(n);crypto.getRandomValues(a);return bytesHex(a);}
async function sha256(s){return bytesHex(new Uint8Array(await crypto.subtle.digest("SHA-256",new TextEncoder().encode(s))));}
async function hashPassword(password,salt){const key=await crypto.subtle.importKey("raw",new TextEncoder().encode(password),"PBKDF2",false,["deriveBits"]);const bits=await crypto.subtle.deriveBits({name:"PBKDF2",salt:hexBytes(salt),iterations:150000,hash:"SHA-256"},key,256);return bytesHex(new Uint8Array(bits));}
async function bodyJson(req){try{return await req.json();}catch{return {};}}
async function sessionFor(req,env){const auth=req.headers.get("Authorization")||"";if(!auth.startsWith("Bearer "))return null;const token=auth.slice(7);if(token.length<30)return null;const hash=await sha256(token);return await env.DB.prepare("SELECT u.id,u.username FROM sessions s JOIN users u ON u.id=s.user_id WHERE s.token_hash=? AND s.expires_at>?").bind(hash,Date.now()).first();}
async function issueSession(user,env){const token=randomHex(32),now=Date.now();await env.DB.prepare("INSERT INTO sessions(token_hash,user_id,expires_at,created_at) VALUES(?,?,?,?)").bind(await sha256(token),user.id,now+30*DAY,now).run();return token;}
function cleanUser(row){return {id:row.id,username:row.username,address:row.username+"@ramn.mail"};}
async function handle(req,env){
  const origin=req.headers.get("Origin")||"";
  const headers=cors(origin);
  if(req.method==="OPTIONS")return new Response(null,{status:204,headers});
  const url=new URL(req.url),path=url.pathname;
  if(req.method==="GET"&&path==="/api/health")return json({ok:true,service:"RAMN MAIL"},200,headers);
  if(req.method==="POST"&&path==="/api/signup"){
    const b=await bodyJson(req),username=String(b.username||"").trim().toLowerCase(),password=String(b.password||"");
    if(!/^[a-z0-9_]{3,20}$/.test(username))return json({error:"Username must be 3–20 characters using letters, numbers or underscores."},400,headers);
    if(password.length<8||password.length>128)return json({error:"Password must be between 8 and 128 characters."},400,headers);
    const salt=randomHex(16),hash=await hashPassword(password,salt),id=crypto.randomUUID(),now=Date.now();
    try{await env.DB.prepare("INSERT INTO users(id,username,password_salt,password_hash,created_at) VALUES(?,?,?,?,?)").bind(id,username,salt,hash,now).run();}
    catch(e){return json({error:"That username is already taken."},409,headers);}
    const user={id,username},token=await issueSession(user,env);
    return json({token,user:cleanUser(user)},201,headers);
  }
  if(req.method==="POST"&&path==="/api/login"){
    const b=await bodyJson(req),username=String(b.username||"").trim().toLowerCase(),password=String(b.password||"");
    const row=await env.DB.prepare("SELECT id,username,password_salt,password_hash FROM users WHERE username=?").bind(username).first();
    if(!row)return json({error:"Incorrect username or password."},401,headers);
    const hash=await hashPassword(password,row.password_salt);
    if(hash!==row.password_hash)return json({error:"Incorrect username or password."},401,headers);
    const user={id:row.id,username:row.username},token=await issueSession(user,env);
    return json({token,user:cleanUser(user)},200,headers);
  }
  const user=await sessionFor(req,env);
  if(!user)return json({error:"Please sign in again."},401,headers);
  if(req.method==="GET"&&path==="/api/me")return json({user:cleanUser(user)},200,headers);
  if(req.method==="POST"&&path==="/api/logout"){
    const auth=req.headers.get("Authorization")||"",token=auth.slice(7);
    await env.DB.prepare("DELETE FROM sessions WHERE token_hash=?").bind(await sha256(token)).run();
    return json({ok:true},200,headers);
  }
  if(req.method==="GET"&&path==="/api/messages"){
    const box=url.searchParams.get("box")==="sent"?"sent":"inbox";
    const where=box==="sent"?"m.sender_id=? AND m.sender_deleted=0":"m.recipient_id=? AND m.recipient_deleted=0";
    const sql="SELECT m.id,m.subject,m.body,m.created_at,m.read_at,s.username AS sender,r.username AS recipient FROM messages m JOIN users s ON s.id=m.sender_id JOIN users r ON r.id=m.recipient_id WHERE "+where+" ORDER BY m.created_at DESC LIMIT 100";
    const result=await env.DB.prepare(sql).bind(user.id).all();
    const unread=await env.DB.prepare("SELECT COUNT(*) AS n FROM messages WHERE recipient_id=? AND recipient_deleted=0 AND read_at IS NULL").bind(user.id).first();
    return json({messages:result.results||[],unread:unread?unread.n:0},200,headers);
  }
  if(req.method==="POST"&&path==="/api/messages"){
    const b=await bodyJson(req),to=String(b.to||"").trim().toLowerCase().replace(/@ramn\.mail$/,""),subject=String(b.subject||"").trim(),body=String(b.body||"").trim();
    if(!/^[a-z0-9_]{3,20}$/.test(to))return json({error:"Enter a valid RAMN MAIL username or address."},400,headers);
    if(!subject||subject.length>160)return json({error:"Subject is required (160 characters max)."},400,headers);
    if(!body||body.length>10000)return json({error:"Message is required (10,000 characters max)."},400,headers);
    const recipient=await env.DB.prepare("SELECT id FROM users WHERE username=?").bind(to).first();
    if(!recipient)return json({error:"That RAMN MAIL user does not exist."},404,headers);
    const id=crypto.randomUUID(),now=Date.now();
    await env.DB.prepare("INSERT INTO messages(id,sender_id,recipient_id,subject,body,created_at) VALUES(?,?,?,?,?,?)").bind(id,user.id,recipient.id,subject,body,now).run();
    return json({ok:true,id},201,headers);
  }
  const match=path.match(/^\/api\/messages\/([a-f0-9-]+)(?:\/(read))?$/i);
  if(match){
    const id=match[1];
    if(req.method==="POST"&&match[2]==="read"){
      const result=await env.DB.prepare("UPDATE messages SET read_at=? WHERE id=? AND recipient_id=? AND recipient_deleted=0").bind(Date.now(),id,user.id).run();
      if(!result.meta||!result.meta.changes)return json({error:"Message not found."},404,headers);
      return json({ok:true},200,headers);
    }
    if(req.method==="DELETE"&&!match[2]){
      const box=url.searchParams.get("box")==="sent"?"sent":"inbox";
      const column=box==="sent"?"sender_deleted":"recipient_deleted",owner=box==="sent"?"sender_id":"recipient_id";
      const result=await env.DB.prepare("UPDATE messages SET "+column+"=1 WHERE id=? AND "+owner+"=?").bind(id,user.id).run();
      if(!result.meta||!result.meta.changes)return json({error:"Message not found."},404,headers);
      return json({ok:true},200,headers);
    }
  }
  return json({error:"Not found."},404,headers);
}
export default {async fetch(request,env){try{return await handle(request,env);}catch(e){return json({error:"Server error. Please try again."},500,cors(request.headers.get("Origin")||""));}}};