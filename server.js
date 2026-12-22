{
  "name": "lino-infinity",
  "version": "1.0.0",
  "description": "LINO INFINITY - FROM GAZA TO THE WORLD",
  "main": "server.js",
  "scripts": { "start": "node server.js" },
  "dependencies": {
    "express": "^4.18.2",
    "cors": "^2.8.5",
    "jsonwebtoken": "^9.0.2",
    "bcryptjs": "^2.4.3",
    "better-sqlite3": "^11.0.0"
  }
}const express = require('express');
const cors = require('cors');
const jwt = require('jsonwebtoken');
const bcrypt = require('bcryptjs');
const Database = require('better-sqlite3');
const path = require('path');
const app = express();
app.use(cors());
app.use(express.json());
app.use(express.static(__dirname));
const db = new Database('lino.db');
db.exec(`CREATE TABLE IF NOT EXISTS users (id INTEGER PRIMARY KEY AUTOINCREMENT, username TEXT UNIQUE, email TEXT, password TEXT, created_at DATETIME DEFAULT CURRENT_TIMESTAMP)`);
db.exec(`CREATE TABLE IF NOT EXISTS medical_files (id INTEGER PRIMARY KEY AUTOINCREMENT, user_id INTEGER, name TEXT, age TEXT, blood TEXT, diseases TEXT, meds TEXT, allergy TEXT, created_at DATETIME DEFAULT CURRENT_TIMESTAMP)`);
db.exec(`CREATE TABLE IF NOT EXISTS ads (id INTEGER PRIMARY KEY AUTOINCREMENT, user_id INTEGER, title TEXT, body TEXT, created_at DATETIME DEFAULT CURRENT_TIMESTAMP)`);
db.exec(`CREATE TABLE IF NOT EXISTS wallet_transactions (id INTEGER PRIMARY KEY AUTOINCREMENT, user_id INTEGER, amount INTEGER, type TEXT, created_at DATETIME DEFAULT CURRENT_TIMESTAMP)`);
db.exec(`CREATE TABLE IF NOT EXISTS sims (id INTEGER PRIMARY KEY AUTOINCREMENT, user_id INTEGER, number TEXT, name TEXT, created_at DATETIME DEFAULT CURRENT_TIMESTAMP)`);
db.exec(`CREATE TABLE IF NOT EXISTS learn_progress (id INTEGER PRIMARY KEY AUTOINCREMENT, user_id INTEGER, level TEXT, subject TEXT, created_at DATETIME DEFAULT CURRENT_TIMESTAMP)`);
const JWT_SECRET = process.env.JWT_SECRET || 'lino-infinity-gaza-2026-secret';
function auth(req,res,next){ const h=req.headers.authorization; if(!h) return res.status(401).json({ok:false}); try{req.user=jwt.verify(h.replace('Bearer ',''),JWT_SECRET);next()}catch(e){return res.status(401).json({ok:false})} }
app.get('/',(req,res)=>res.sendFile(path.join(__dirname,'index.html')));
app.get('/api/health',(req,res)=>res.json({status:'ok',message:'LINO INFINITY'}));
app.post('/api/register',async(req,res)=>{ try{ const {username,email,password}=req.body; const hash=await bcrypt.hash(password,10); const info=db.prepare('INSERT INTO users (username,email,password) VALUES (?,?,?)').run(username,email||'',hash); const token=jwt.sign({id:info.lastInsertRowid,username},JWT_SECRET); res.json({ok:true,token,user:{id:info.lastInsertRowid,username}});}catch(e){res.status(400).json({ok:false,msg:'الاسم موجود'})} });
app.post('/api/login',async(req,res)=>{ const {username,password}=req.body; const u=db.prepare('SELECT * FROM users WHERE username=?').get(username); if(!u) return res.status(400).json({ok:false,msg:'مش موجود'}); const ok=await bcrypt.compare(password,u.password); if(!ok) return res.status(400).json({ok:false,msg:'كلمة السر غلط'}); const token=jwt.sign({id:u.id,username:u.username},JWT_SECRET); res.json({ok:true,token,user:{id:u.id,username:u.username}}); });
app.post('/api/medical',auth,(req,res)=>{ const {name,age,blood,diseases,meds,allergy}=req.body; db.prepare('INSERT INTO medical_files (user_id,name,age,blood,diseases,meds,allergy) VALUES (?,?,?,?,?,?,?)').run(req.user.id,name,age,blood,diseases,meds,allergy); res.json({ok:true}); });
app.get('/api/medical',auth,(req,res)=>res.json(db.prepare('SELECT * FROM medical_files WHERE user_id=? ORDER BY id DESC').all(req.user.id)));
app.post('/api/learn',auth,(req,res)=>{ db.prepare('INSERT INTO learn_progress (user_id,level,subject) VALUES (?,?,?)').run(req.user.id,req.body.level,req.body.subject); res.json({ok:true}); });
app.post('/api/ads',auth,(req,res)=>{ const info=db.prepare('INSERT INTO ads (user_id,title,body) VALUES (?,?,?)').run(req.user.id,req.body.title,req.body.body); res.json({ok:true}); });
app.get('/api/ads',(_req,res)=>res.json(db.prepare('SELECT * FROM ads ORDER BY id DESC').all()));
app.post('/api/wallet',auth,(req,res)=>{ db.prepare('INSERT INTO wallet_transactions (user_id,amount,type) VALUES (?,?,?)').run(req.user.id,req.body.amount,req.body.type); res.json({ok:true}); });
app.get('/api/wallet',auth,(req,res)=>{ const rows=db.prepare('SELECT * FROM wallet_transactions WHERE user_id=? ORDER BY id DESC').all(req.user.id); const balance=rows.reduce((s,r)=>s+(r.type==='شحن'?r.amount:-r.amount),0); res.json({balance,rows}); });
app.post('/api/sim',auth,(req,res)=>{ db.prepare('INSERT INTO sims (user_id,number,name) VALUES (?,?,?)').run(req.user.id,req.body.number,req.body.name); res.json({ok:true}); });
app.get('/api/sim',auth,(req,res)=>res.json(db.prepare('SELECT * FROM sims WHERE user_id=? ORDER BY id DESC').all(req.user.id)));
const PORT=process.env.PORT||3000; app.listen(PORT,()=>console.log('LINO running on '+PORT));
