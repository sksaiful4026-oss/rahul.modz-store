require("dotenv").config();
const express = require("express");
const session = require("express-session");
const SQLiteStore = require("connect-sqlite3")(session);
const Database = require("better-sqlite3");
const bcrypt = require("bcryptjs");
const multer = require("multer");
const helmet = require("helmet");
const rateLimit = require("express-rate-limit");
const path = require("path");
const fs = require("fs");

const app = express();
const PORT = Number(process.env.PORT || 3000);
const ROOT = __dirname;
const DATA = path.join(ROOT, "data");
const UPLOADS = path.join(ROOT, "uploads", "payment-proofs");
fs.mkdirSync(DATA, {recursive:true});
fs.mkdirSync(UPLOADS, {recursive:true});

if (!process.env.SESSION_SECRET) {
  console.error("Set SESSION_SECRET in .env before starting.");
  process.exit(1);
}
if (!process.env.ADMIN_EMAIL || !process.env.ADMIN_PASSWORD) {
  console.error("Set ADMIN_EMAIL and ADMIN_PASSWORD in .env before starting.");
  process.exit(1);
}

const db = new Database(path.join(DATA, "store.sqlite"));
db.pragma("journal_mode = WAL");
db.exec(`
CREATE TABLE IF NOT EXISTS users (
 id INTEGER PRIMARY KEY AUTOINCREMENT, name TEXT NOT NULL,
 email TEXT NOT NULL UNIQUE, password_hash TEXT NOT NULL,
 role TEXT NOT NULL DEFAULT 'user', created_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP
);
CREATE TABLE IF NOT EXISTS products (
 id INTEGER PRIMARY KEY AUTOINCREMENT, name TEXT NOT NULL, description TEXT NOT NULL DEFAULT '',
 price_paise INTEGER NOT NULL, image_url TEXT NOT NULL DEFAULT '',
 active INTEGER NOT NULL DEFAULT 1, created_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP
);
CREATE TABLE IF NOT EXISTS orders (
 id INTEGER PRIMARY KEY AUTOINCREMENT, user_id INTEGER NOT NULL, product_id INTEGER NOT NULL,
 amount_paise INTEGER NOT NULL, status TEXT NOT NULL DEFAULT 'pending',
 payment_proof TEXT, license_key TEXT, download_url TEXT, admin_note TEXT,
 created_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP, updated_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP,
 FOREIGN KEY(user_id) REFERENCES users(id), FOREIGN KEY(product_id) REFERENCES products(id)
);
`);
const adminEmail = process.env.ADMIN_EMAIL.trim().toLowerCase();
const existingAdmin = db.prepare("SELECT id FROM users WHERE email=?").get(adminEmail);
if (!existingAdmin) {
  db.prepare("INSERT INTO users(name,email,password_hash,role) VALUES(?,?,?,'admin')")
    .run("Store Admin", adminEmail, bcrypt.hashSync(process.env.ADMIN_PASSWORD, 12));
}

app.use(helmet({contentSecurityPolicy:false}));
app.use(express.urlencoded({extended:false, limit:"1mb"}));
app.use(express.json({limit:"1mb"}));
app.use(session({
  store: new SQLiteStore({db:"sessions.sqlite", dir:DATA}),
  secret:process.env.SESSION_SECRET, resave:false, saveUninitialized:false,
  cookie:{httpOnly:true, sameSite:"lax", secure:process.env.NODE_ENV==="production", maxAge:1000*60*60*8}
}));
app.use(express.static(path.join(ROOT,"public")));
app.use("/payment-proofs", (req,res)=>res.status(404).send("Not found"));

const authLimiter = rateLimit({windowMs:15*60*1000, limit:30, standardHeaders:true, legacyHeaders:false});
const storage = multer.diskStorage({
  destination:(req,file,cb)=>cb(null,UPLOADS),
  filename:(req,file,cb)=>cb(null, `${Date.now()}-${Math.random().toString(36).slice(2)}${path.extname(file.originalname).toLowerCase()}`)
});
const upload = multer({
  storage, limits:{fileSize:5*1024*1024},
  fileFilter:(req,file,cb)=>{
    const ok=["image/jpeg","image/png","image/webp"].includes(file.mimetype);
    cb(ok?null:new Error("Only JPG, PNG or WEBP images are accepted."),ok);
  }
});

function currentUser(req) {
  if (!req.session.userId) return null;
  return db.prepare("SELECT id,name,email,role FROM users WHERE id=?").get(req.session.userId) || null;
}
function requireAuth(req,res,next) {
  if (!currentUser(req)) return res.status(401).json({error:"Please log in first."});
  next();
}
function requireAdmin(req,res,next) {
  const user=currentUser(req);
  if (!user || user.role!=="admin") return res.status(403).json({error:"Admin access required."});
  next();
}
function safeProduct(p) {
  return {...p, price: (p.price_paise/100).toFixed(2)};
}
app.get("/api/config",(req,res)=>res.json({
  user:currentUser(req), upiId:process.env.UPI_ID||"", upiName:process.env.UPI_NAME||"RAHULMODZ STORE",
  telegram:process.env.TELEGRAM_SUPPORT||""
}));
app.post("/api/signup",authLimiter,async(req,res)=>{
  const name=String(req.body.name||"").trim();
  const email=String(req.body.email||"").trim().toLowerCase();
  const password=String(req.body.password||"");
  if(name.length<2 || name.length>60 || !/^[^\s@]+@[^\s@]+\.[^\s@]+$/.test(email) || password.length<10)
    return res.status(400).json({error:"Enter a valid name/email and password of at least 10 characters."});
  try {
    const result=db.prepare("INSERT INTO users(name,email,password_hash) VALUES(?,?,?)")
      .run(name,email,await bcrypt.hash(password,12));
    req.session.userId=result.lastInsertRowid;
    res.json({ok:true,user:currentUser(req)});
  } catch(e) { res.status(409).json({error:"An account with this email already exists."}); }
});
app.post("/api/login",authLimiter,async(req,res)=>{
  const email=String(req.body.email||"").trim().toLowerCase();
  const password=String(req.body.password||"");
  const user=db.prepare("SELECT * FROM users WHERE email=?").get(email);
  if(!user || !(await bcrypt.compare(password,user.password_hash))) return res.status(401).json({error:"Incorrect email or password."});
  req.session.userId=user.id;
  res.json({ok:true,user:currentUser(req)});
});
app.post("/api/logout",(req,res)=>req.session.destroy(()=>res.json({ok:true})));
app.get("/api/products",(req,res)=>{
  const products=db.prepare("SELECT id,name,description,price_paise,image_url FROM products WHERE active=1 ORDER BY id DESC").all();
  res.json(products.map(safeProduct));
});
app.post("/api/orders",requireAuth,(req,res)=>{
  const product=db.prepare("SELECT * FROM products WHERE id=? AND active=1").get(Number(req.body.productId));
  if(!product) return res.status(404).json({error:"Product not found."});
  const info=db.prepare("INSERT INTO orders(user_id,product_id,amount_paise) VALUES(?,?,?)")
    .run(req.session.userId,product.id,product.price_paise);
  res.json({ok:true,orderId:info.lastInsertRowid,amount:(product.price_paise/100).toFixed(2)});
});
app.post("/api/orders/:id/proof",requireAuth,upload.single("proof"),(req,res)=>{
  if(!req.file) return res.status(400).json({error:"Upload a payment screenshot."});
  const order=db.prepare("SELECT * FROM orders WHERE id=? AND user_id=?").get(Number(req.params.id),req.session.userId);
  if(!order || order.status!=="pending") {
    fs.unlinkSync(req.file.path);
    return res.status(400).json({error:"This order cannot accept a payment proof."});
  }
  db.prepare("UPDATE orders SET payment_proof=?,updated_at=CURRENT_TIMESTAMP WHERE id=?")
    .run(req.file.filename,order.id);
  res.json({ok:true,message:"Payment proof submitted. Admin review is pending."});
});
app.get("/api/orders",requireAuth,(req,res)=>{
  const rows=db.prepare(`SELECT o.id,o.amount_paise,o.status,o.license_key,o.download_url,o.admin_note,o.created_at,
    p.name product_name FROM orders o JOIN products p ON p.id=o.product_id
    WHERE o.user_id=? ORDER BY o.id DESC`).all(req.session.userId);
  res.json(rows.map(o=>({...o,amount:(o.amount_paise/100).toFixed(2)})));
});
app.get("/api/admin/orders",requireAuth,requireAdmin,(req,res)=>{
  const rows=db.prepare(`SELECT o.*,u.name user_name,u.email user_email,p.name product_name
    FROM orders o JOIN users u ON u.id=o.user_id JOIN products p ON p.id=o.product_id
    ORDER BY o.id DESC`).all();
  res.json(rows.map(o=>({...o,amount:(o.amount_paise/100).toFixed(2)})));
});
app.get("/api/admin/proof/:id",requireAuth,requireAdmin,(req,res)=>{
  const order=db.prepare("SELECT payment_proof FROM orders WHERE id=?").get(Number(req.params.id));
  if(!order || !order.payment_proof) return res.status(404).send("No proof uploaded.");
  res.sendFile(path.join(UPLOADS,order.payment_proof));
});
app.post("/api/admin/products",requireAuth,requireAdmin,(req,res)=>{
  const name=String(req.body.name||"").trim(), description=String(req.body.description||"").trim();
  const price=Number(req.body.price);
  if(name.length<2 || !Number.isFinite(price) || price<=0 || price>1000000) return res.status(400).json({error:"Enter a product name and valid price."});
  const info=db.prepare("INSERT INTO products(name,description,price_paise,image_url) VALUES(?,?,?,?)")
    .run(name,description,Math.round(price*100),String(req.body.imageUrl||"").trim());
  res.json({ok:true,id:info.lastInsertRowid});
});
app.patch("/api/admin/products/:id",requireAuth,requireAdmin,(req,res)=>{
  const p=db.prepare("SELECT * FROM products WHERE id=?").get(Number(req.params.id));
  if(!p) return res.status(404).json({error:"Product not found."});
  const name=String(req.body.name??p.name).trim(), description=String(req.body.description??p.description).trim();
  const price=req.body.price===undefined?p.price_paise:Number(req.body.price)*100;
  if(!name || !Number.isFinite(price) || price<=0) return res.status(400).json({error:"Invalid product details."});
  db.prepare("UPDATE products SET name=?,description=?,price_paise=?,image_url=? WHERE id=?")
    .run(name,description,Math.round(price),String(req.body.imageUrl??p.image_url).trim(),p.id);
  res.json({ok:true});
});
app.delete("/api/admin/products/:id",requireAuth,requireAdmin,(req,res)=>{
  db.prepare("UPDATE products SET active=0 WHERE id=?").run(Number(req.params.id));
  res.json({ok:true});
});
app.post("/api/admin/orders/:id/decision",requireAuth,requireAdmin,(req,res)=>{
  const status=String(req.body.status||"");
  const key=String(req.body.licenseKey||"").trim();
  const link=String(req.body.downloadUrl||"").trim();
  const note=String(req.body.note||"").trim();
  const order=db.prepare("SELECT * FROM orders WHERE id=?").get(Number(req.params.id));
  if(!order) return res.status(404).json({error:"Order not found."});
  if(order.status!=="pending") return res.status(409).json({error:"This order has already been reviewed."});
  if(status==="approved") {
    if(!order.payment_proof) return res.status(400).json({error:"Payment screenshot is required before approval."});
    if(!key || !/^https?:\/\//i.test(link)) return res.status(400).json({error:"Enter the license key and a valid http(s) download link."});
    db.prepare("UPDATE orders SET status='approved',license_key=?,download_url=?,admin_note=?,updated_at=CURRENT_TIMESTAMP WHERE id=?")
      .run(key,link,note,order.id);
  } else if(status==="rejected") {
    db.prepare("UPDATE orders SET status='rejected',admin_note=?,updated_at=CURRENT_TIMESTAMP WHERE id=?").run(note,order.id);
  } else return res.status(400).json({error:"Choose approved or rejected."});
  res.json({ok:true});
});
app.get("*",(req,res)=>res.sendFile(path.join(ROOT,"public","index.html")));
app.use((err,req,res,next)=>{
  console.error(err);
  res.status(400).json({error:err.message||"Request failed."});
});
app.listen(PORT,()=>console.log(`RAHULMODZ STORE running on port ${PORT}`));
