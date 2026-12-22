const express=require('express');const fs=require('fs');const path=require('path');
const app=express();app.use(express.json());app.use(express.static(__dirname));
let db={users:[],medical:[],ads:[],wallet:[]};
try{db=JSON.parse(fs.readFileSync('db.json','utf8'))}catch(e){}
function save(){fs.writeFileSync('db.json',JSON.stringify(db))}
app.post('/api/register',(req,res)=>{const u={id:Date.now(),...req.body};db.users.push(u);save();res.json({ok:true,user:u})});
app.post('/api/login',(req,res)=>{const u=db.users.find(x=>x.email===req.body.email&&x.pass===req.body.pass);res.json(u?{ok:true,user:u}:{ok:false,msg:'غلط'})});
app.post('/api/medical',(req,res)=>{db.medical.push({id:Date.now(),...req.body});save();res.json({ok:true})});
app.get('/api/medical',(_req,res)=>res.json(db.medical));
app.post('/api/ads',(req
