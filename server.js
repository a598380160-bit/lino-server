const express = require("express");
const path = require("path");
const fs = require("fs");
const crypto = require("crypto");
const bcrypt = require("bcryptjs");
const jwt = require("jsonwebtoken");
const sqlite3 = require("sqlite3").verbose();
const helmet = require("helmet");
const rateLimit = require("express-rate-limit");

const app = express();
const PORT = Number(process.env.PORT || 3000);
const JWT_SECRET = process.env.JWT_SECRET;
const OWNER_USER_ID = Number(process.env.OWNER_USER_ID || 0);
const DB_PATH = process.env.DB_PATH || path.join(__dirname, "data", "lino.db");

if (!JWT_SECRET || JWT_SECRET.length < 32) {
  console.error("FATAL: Set JWT_SECRET to a random value of at least 32 characters.");
  process.exit(1);
}

fs.mkdirSync(path.dirname(DB_PATH), { recursive: true });

app.disable("x-powered-by");
app.use(helmet({ contentSecurityPolicy: false }));
app.use(express.json({ limit: "20kb" }));
app.use(express.static(path.join(__dirname, "public"), { extensions: ["html"] }));

const db = new sqlite3.Database(DB_PATH);
db.serialize(() => {
  db.run(`CREATE TABLE IF NOT EXISTS users (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    username TEXT NOT NULL UNIQUE,
    email TEXT NOT NULL UNIQUE,
    password_hash TEXT NOT NULL,
    plan TEXT NOT NULL DEFAULT 'مجاني',
    created_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP
  )`);
  db.run(`CREATE TABLE IF NOT EXISTS visitors (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    visit_day TEXT NOT NULL DEFAULT (date('now'))
  )`);
});

const authLimiter = rateLimit({
  windowMs: 15 * 60 * 1000,
  limit: 10,
  standardHeaders: "draft-7",
  legacyHeaders: false,
  message: { ok: false, message: "محاولات كثيرة. انتظر قليلاً ثم حاول مجدداً." }
});

function cleanText(value, max = 60) {
  return typeof value === "string" ? value.trim().slice(0, max) : "";
}

function makeToken(user) {
  return jwt.sign({ sub: String(user.id) }, JWT_SECRET, { expiresIn: "12h", issuer: "new-lino" });
}

function requireAuth(req, res, next) {
  const header = req.get("authorization") || "";
  const token = header.startsWith("Bearer ") ? header.slice(7) : "";
  if (!token) return res.status(401).json({ ok: false, message: "سجّل الدخول أولاً." });
  try {
    const payload = jwt.verify(token, JWT_SECRET, { issuer: "new-lino" });
    db.get("SELECT id, username, email, plan FROM users WHERE id = ?", [Number(payload.sub)], (err, user) => {
      if (err) return res.status(500).json({ ok: false, message: "خطأ في قاعدة البيانات." });
      if (!user) return res.status(401).json({ ok: false, message: "الجلسة غير صالحة." });
      req.user = user;
      next();
    });
  } catch {
    return res.status(401).json({ ok: false, message: "انتهت الجلسة. سجّل الدخول مجدداً." });
  }
}

function requireOwner(req, res, next) {
  if (!OWNER_USER_ID || req.user.id !== OWNER_USER_ID) {
    return res.status(403).json({ ok: false, message: "هذه الصفحة مخصصة للمالك." });
  }
  next();
}

app.get("/api/health", (req, res) => {
  db.get("SELECT 1 AS alive", [], (err) => {
    if (err) return res.status(503).json({ ok: false, server: "online", database: "error" });
    res.json({ ok: true, server: "online", database: "connected", time: new Date().toISOString() });
  });
});

app.post("/api/register", authLimiter, async (req, res) => {
  const username = cleanText(req.body?.username, 40);
  const email = cleanText(req.body?.email, 254).toLowerCase();
  const password = typeof req.body?.password === "string" ? req.body.password : "";

  if (username.length < 3) return res.status(400).json({ ok: false, message: "اسم المستخدم يجب أن يكون 3 أحرف على الأقل." });
  if (!/^[^\s@]+@[^\s@]+\.[^\s@]+$/.test(email)) return res.status(400).json({ ok: false, message: "البريد الإلكتروني غير صحيح." });
  if (password.length < 10 || password.length > 128) return res.status(400).json({ ok: false, message: "كلمة المرور يجب أن تكون 10 أحرف على الأقل." });

  try {
    const hash = await bcrypt.hash(password, 12);
    db.run(
      "INSERT INTO users (username, email, password_hash) VALUES (?, ?, ?)",
      [username, email, hash],
      function (err) {
        if (err) {
          const duplicate = String(err.message || "").includes("UNIQUE");
          return res.status(duplicate ? 409 : 500).json({ ok: false, message: duplicate ? "اسم المستخدم أو البريد مستخدم بالفعل." : "تعذر إنشاء الحساب." });
        }
        const user = { id: this.lastID, username, email, plan: "مجاني" };
        res.status(201).json({ ok: true, message: "تم إنشاء الحساب.", token: makeToken(user), user });
      }
    );
  } catch {
    res.status(500).json({ ok: false, message: "تعذر إنشاء الحساب." });
  }
});

app.post("/api/login", authLimiter, (req, res) => {
  const username = cleanText(req.body?.username, 40);
  const password = typeof req.body?.password === "string" ? req.body.password : "";
  if (!username || !password) return res.status(400).json({ ok: false, message: "أدخل اسم المستخدم وكلمة المرور." });

  db.get("SELECT id, username, email, password_hash, plan FROM users WHERE username = ?", [username], async (err, row) => {
    if (err) return res.status(500).json({ ok: false, message: "خطأ في قاعدة البيانات." });
    if (!row) return res.status(401).json({ ok: false, message: "بيانات الدخول غير صحيحة." });
    const valid = await bcrypt.compare(password, row.password_hash);
    if (!valid) return res.status(401).json({ ok: false, message: "بيانات الدخول غير صحيحة." });
    const user = { id: row.id, username: row.username, email: row.email, plan: row.plan };
    res.json({ ok: true, message: "تم تسجيل الدخول.", token: makeToken(user), user });
  });
});

app.get("/api/me", requireAuth, (req, res) => {
  res.json({ ok: true, user: req.user, isOwner: OWNER_USER_ID > 0 && req.user.id === OWNER_USER_ID });
});

app.post("/api/logout", (req, res) => {
  // JWT is stateless; the client must delete its token.
  res.json({ ok: true, message: "احذف رمز الجلسة من هذا الجهاز." });
});

app.post("/api/visit", (req, res) => {
  db.run("INSERT INTO visitors DEFAULT VALUES", [], (err) => {
    if (err) return res.status(500).json({ ok: false });
    res.status(201).json({ ok: true });
  });
});

app.get("/api/services", (req, res) => {
  res.json({
    ok: true,
    services: [
      ["AI","LINO AI","يحتاج ربط مزود ذكاء اصطناعي","PENDING"],
      ["SIM","LINO SIM","يحتاج شركة اتصالات ومزود شرائح","PENDING"],
      ["PAY","LINO PAY","يحتاج مزود دفع مرخصاً","PENDING"],
      ["CAP","LINO CAP","يحتاج تحديد جهة الإصدار والتحقق","PENDING"],
      ["APP","LINO APP","واجهة المجتمع قيد التجهيز","PENDING"],
      ["LEARN","LINO LEARN","يمكن إضافة محتوى تعليمي فعلي","PENDING"],
      ["TALK","LINO TALK","يحتاج خدمة نشر/بث وتخزين","PENDING"],
      ["SWITCH","LINO SWITCH","يحتاج مزودي خرائط وتوصيل","PENDING"],
      ["TOUCH","LINO TOUCH","يحتاج تكامل أجهزة وصلاحيات","PENDING"],
      ["PRIME","LINO PRIME","الاشتراكات تحتاج بوابة دفع","PENDING"]
    ].map(([id,name,detail,status]) => ({ id,name,detail,status }))
  });
});

app.get("/api/admin/stats", requireAuth, requireOwner, (req, res) => {
  db.get("SELECT COUNT(*) AS count FROM users", [], (e1, users) => {
    if (e1) return res.status(500).json({ ok: false, message: "تعذر قراءة المستخدمين." });
    db.get("SELECT COUNT(*) AS count FROM visitors", [], (e2, visitors) => {
      if (e2) return res.status(500).json({ ok: false, message: "تعذر قراءة الزيارات." });
      res.json({ ok: true, users: users.count, visitors: visitors.count, owner: req.user.email });
    });
  });
});

app.get("/admin", (req, res) => res.sendFile(path.join(__dirname, "public", "admin.html")));
app.get("*", (req, res) => res.sendFile(path.join(__dirname, "public", "index.html")));

app.listen(PORT, () => console.log(`NEW LINO INFINITY listening on ${PORT}`));
تاكد من هاذ server. Js
