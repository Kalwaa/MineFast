const express = require('express');
const path = require('path');
const fs = require('fs');
const crypto = require('crypto');

const app = express();
const PORT = process.env.PORT || 3000;
const DATA_DIR = path.join(__dirname, 'data');
const DB_FILE = path.join(DATA_DIR, 'users.json');
fs.mkdirSync(DATA_DIR, {recursive:true});
app.use(express.json({limit:'20kb'}));
app.use(express.static(path.join(__dirname,'public')));

let database = { users: [] };
try { if (fs.existsSync(DB_FILE)) database = JSON.parse(fs.readFileSync(DB_FILE,'utf8')); } catch { console.error('users.json invalide.'); }
function persist(){ const tmp=DB_FILE+'.tmp'; fs.writeFileSync(tmp,JSON.stringify(database,null,2)); fs.renameSync(tmp,DB_FILE); }
const sessions = new Map(); // token -> { userId, expiry }
const SESSION_MS = 7*24*60*60*1000;
const usernameRegex = /^[a-zA-Z0-9_]{3,24}$/;
const hashPassword = (password,salt=crypto.randomBytes(16).toString('hex')) => new Promise((resolve,reject)=>{
  crypto.scrypt(password,salt,64,(err,key)=>err?reject(err):resolve({salt,hash:key.toString('hex')}));
});
function userPublic(u){return {id:u.id,username:u.username}}
function sessionToken(res,user){const token=crypto.randomBytes(32).toString('hex');sessions.set(token,{userId:user.id,expiry:Date.now()+SESSION_MS});res.cookie?.('minefast_session',token);return token}
function setCookie(res,token){res.setHeader('Set-Cookie',`minefast_session=${token}; HttpOnly; SameSite=Lax; Path=/; Max-Age=${SESSION_MS/1000}`)}
function getAuth(req){const cookie=req.headers.cookie||'';const token=cookie.split(';').map(s=>s.trim()).find(s=>s.startsWith('minefast_session='))?.split('=')[1];if(!token)return null;const sess=sessions.get(token);if(!sess||sess.expiry<Date.now()){sessions.delete(token);return null}return database.users.find(u=>u.id===sess.userId)||null}
function requireAuth(req,res,next){req.user=getAuth(req);if(!req.user)return res.status(401).json({error:'Session non valide. Reconnecte-toi.'});next()}
function sanitizeUsername(v){return typeof v==='string'?v.trim():''}
app.post('/api/auth/register',async(req,res)=>{
  const username=sanitizeUsername(req.body.username),password=req.body.password;
  if(!usernameRegex.test(username))return res.status(400).json({error:'Pseudo : 3 à 24 caractères, lettres, chiffres et _ uniquement.'});
  if(typeof password!=='string'||password.length<8||password.length>128)return res.status(400).json({error:'Le mot de passe doit contenir au moins 8 caractères (128 max).'});
  if(database.users.some(u=>u.username.toLowerCase()===username.toLowerCase()))return res.status(409).json({error:'Ce nom d’utilisateur est déjà pris.'});
  const creds=await hashPassword(password);
  const user={id:crypto.randomUUID(),username,passwordSalt:creds.salt,passwordHash:creds.hash,servers:[],createdAt:new Date().toISOString()};
  database.users.push(user);persist();
  const token=crypto.randomBytes(32).toString('hex');sessions.set(token,{userId:user.id,expiry:Date.now()+SESSION_MS});setCookie(res,token);
  res.json({user:userPublic(user)});
});
app.post('/api/auth/login',async(req,res)=>{
  const username=sanitizeUsername(req.body.username),password=req.body.password;
  const user=database.users.find(u=>u.username.toLowerCase()===username.toLowerCase());
  if(!user||typeof password!=='string')return res.status(401).json({error:'Pseudo ou mot de passe incorrect.'});
  const computed=await hashPassword(password,user.passwordSalt);
  if(!crypto.timingSafeEqual(Buffer.from(computed.hash,'hex'),Buffer.from(user.passwordHash,'hex')))return res.status(401).json({error:'Pseudo ou mot de passe incorrect.'});
  const token=crypto.randomBytes(32).toString('hex');sessions.set(token,{userId:user.id,expiry:Date.now()+SESSION_MS});setCookie(res,token);
  res.json({user:userPublic(user)});
});
app.get('/api/auth/me',requireAuth,(req,res)=>res.json({user:userPublic(req.user)}));
app.post('/api/auth/logout',(req,res)=>{const cookie=req.headers.cookie||'';const token=cookie.split(';').map(s=>s.trim()).find(s=>s.startsWith('minefast_session='))?.split('=')[1];if(token)sessions.delete(token);res.setHeader('Set-Cookie','minefast_session=; HttpOnly; SameSite=Lax; Path=/; Max-Age=0');res.json({ok:true})});
app.get('/api/me/servers',requireAuth,(req,res)=>res.json({user:userPublic(req.user),servers:req.user.servers||[]}));
app.post('/api/me/servers',requireAuth,(req,res)=>{
  const name=typeof req.body.name==='string'?req.body.name.trim().slice(0,32):'';
  if(!name)return res.status(400).json({error:'Le nom du serveur est requis.'});
  const server={id:crypto.randomUUID(),name,address:typeof req.body.address==='string'?req.body.address.trim().slice(0,255):'',account:typeof req.body.account==='string'?req.body.account.trim().slice(0,80):'',status:'offline'};
  req.user.servers.push(server);persist();res.json({server});
});
app.delete('/api/me/servers/:id',requireAuth,(req,res)=>{const before=req.user.servers.length;req.user.servers=req.user.servers.filter(s=>s.id!==req.params.id);if(before===req.user.servers.length)return res.status(404).json({error:'Serveur introuvable.'});persist();res.json({ok:true})});
app.post('/api/me/servers/:id/toggle',requireAuth,(req,res)=>{const s=req.user.servers.find(s=>s.id===req.params.id);if(!s)return res.status(404).json({error:'Serveur introuvable.'});s.status=s.status==='online'?'offline':'starting';if(s.status==='starting'){setTimeout(()=>{const owner=database.users.find(u=>u.id===req.user.id),target=owner?.servers.find(x=>x.id===s.id);if(target&&target.status==='starting'){target.status='online';persist()}},1800)}persist();res.json({server:s})});
app.get('*',(req,res)=>res.sendFile(path.join(__dirname,'public','index.html')));
app.listen(PORT,()=>console.log(`MineFast running: http://localhost:${PORT}`));
