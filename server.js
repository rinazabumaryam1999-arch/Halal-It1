require("dotenv").config();
const express = require("express");
const session = require("express-session");
const helmet = require("helmet");
const rateLimit = require("express-rate-limit");
const multer = require("multer");
const bcrypt = require("bcryptjs");
const Database = require("better-sqlite3");
const path = require("path");
const fs = require("fs");
const crypto = require("crypto");

const app = express();
const PORT = Number(process.env.PORT || 3000);
const db = new Database(path.join(__dirname, "halal-it.sqlite"));
db.pragma("journal_mode = WAL");
db.exec(`
CREATE TABLE IF NOT EXISTS admins (
  id INTEGER PRIMARY KEY AUTOINCREMENT, phone TEXT UNIQUE NOT NULL,
  name TEXT NOT NULL, title TEXT NOT NULL, level INTEGER NOT NULL,
  password_hash TEXT NOT NULL, active INTEGER NOT NULL DEFAULT 1
);
CREATE TABLE IF NOT EXISTS products (
  id TEXT PRIMARY KEY, name TEXT NOT NULL, category TEXT NOT NULL,
  price REAL NOT NULL, unit TEXT NOT NULL DEFAULT 'кг', image TEXT NOT NULL DEFAULT '',
  description TEXT DEFAULT '', badge TEXT DEFAULT '', available INTEGER NOT NULL DEFAULT 1,
  video TEXT DEFAULT '', updated_at TEXT DEFAULT CURRENT_TIMESTAMP
);
CREATE TABLE IF NOT EXISTS orders (
  id INTEGER PRIMARY KEY AUTOINCREMENT, customer_name TEXT NOT NULL,
  phone TEXT NOT NULL, fulfillment TEXT NOT NULL, address TEXT DEFAULT '',
  preferred_time TEXT DEFAULT '', payment TEXT DEFAULT '', comment TEXT DEFAULT '',
  items_json TEXT NOT NULL, total REAL NOT NULL, status TEXT NOT NULL DEFAULT 'Новый',
  created_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP
);
`);
const count = db.prepare("SELECT COUNT(*) n FROM products").get().n;
if (!count) {
  const seed = [
    ["lamb-marinated","Маринованное мясо","marinated",850,"кг","/assets/product-placeholder.svg","Мясо в пряном маринаде. Состав и остроту уточняйте.","Популярное",1],
    ["lamb-cuts","Баранина, отрубы","lamb",1100,"кг","/assets/product-placeholder.svg","Порционные куски баранины. Вес уточним при сборке.","Баранина",1],
    ["lamb-ribs","Рёбра баранины","lamb",950,"кг","/assets/product-placeholder.svg","Рёбра для запекания, тушения и гриля.","Для гриля",1],
    ["marinated-bowl","Мясо в маринаде","marinated",900,"кг","/assets/product-placeholder.svg","Маринованное мясо. Подробности уточняйте перед заказом.","Маринад",1],
    ["chicken-fillet","Куриное филе","chicken",420,"кг","/assets/product-placeholder.svg","Куриное филе для повседневных блюд.","Курица",1],
    ["chicken-legs","Куриные голени","chicken",330,"кг","/assets/product-placeholder.svg","Голени для запекания и гриля.","Курица",1],
    ["chicken-wings","Куриные крылья","chicken",300,"кг","/assets/product-placeholder.svg","Крылья для запекания, жарки или маринада.","Курица",1],
    ["chicken-bones","Куриные остатки для животных","pets",90,"кг","/assets/product-placeholder.svg","Продукт для животных. Состав и наличие уточняйте.","Для животных",1],
    ["chicken-trimmings","Куриная обрезь для животных","pets",110,"кг","/assets/product-placeholder.svg","Куриная обрезь. Уточните состав и наличие.","Для животных",1]
  ];
  const ins = db.prepare("INSERT INTO products (id,name,category,price,unit,image,description,badge,available) VALUES (?,?,?,?,?,?,?,?,?)");
  const tx = db.transaction(rows => rows.forEach(r => ins.run(...r)));
  tx(seed);
}
function normalizePhone(v){ return String(v||"").replace(/\D/g,"").replace(/^8/,"7"); }
function ensureOwner(){
  const phone=normalizePhone(process.env.OWNER_PHONE);
  const password=process.env.OWNER_PASSWORD;
  if(!phone || !password || password==="CHANGE_THIS_PASSWORD_NOW") return;
  const exists=db.prepare("SELECT id FROM admins WHERE phone=?").get(phone);
  if(!exists) db.prepare("INSERT INTO admins(phone,name,title,level,password_hash) VALUES(?,?,?,?,?)")
    .run(phone,process.env.OWNER_NAME||"Владелец","Директор · владелец ИП",4,bcrypt.hashSync(password,12));
  const raw=process.env.ADMIN_USERS||"";
  for(const item of raw.split(";").filter(Boolean)){
    const [p,n,t,l]=item.split("|");
    const np=normalizePhone(p);
    if(np && !db.prepare("SELECT id FROM admins WHERE phone=?").get(np)){
      // Each additional admin must set a password from the owner panel after first deployment.
      db.prepare("INSERT INTO admins(phone,name,title,level,password_hash) VALUES(?,?,?,?,?)")
        .run(np,n||"Администратор",t||"Администратор",Math.min(3,Math.max(1,Number(l)||1)),bcrypt.hashSync(crypto.randomBytes(24).toString("hex"),12));
    }
  }
}
ensureOwner();

app.disable("x-powered-by");
app.use(helmet({contentSecurityPolicy:{directives:{
  defaultSrc:["'self'"], imgSrc:["'self'","data:"], styleSrc:["'self'","'unsafe-inline'"],
  scriptSrc:["'self'"], connectSrc:["'self'"], upgradeInsecureRequests:null
}}}));
app.use(express.json({limit:"1mb"}));
app.use(express.urlencoded({extended:false}));
app.use(session({
  name:"halalit.sid", secret:process.env.SESSION_SECRET||"development-only-change-me",
  resave:false, saveUninitialized:false, cookie:{httpOnly:true,sameSite:"lax",secure:process.env.NODE_ENV==="production",maxAge:8*60*60*1000}
}));
const loginLimiter=rateLimit({windowMs:15*60*1000,limit:8,standardHeaders:true,legacyHeaders:false});
const uploadDir=path.join(__dirname,"public","uploads");
fs.mkdirSync(uploadDir,{recursive:true});
const upload=multer({storage:multer.diskStorage({
  destination:(_,__,cb)=>cb(null,uploadDir),
  filename:(_,file,cb)=>cb(null,crypto.randomBytes(12).toString("hex")+path.extname(file.originalname).toLowerCase())
}),limits:{fileSize:5*1024*1024},fileFilter:(_,file,cb)=>cb(null,/^image\/(jpeg|png|webp)$/.test(file.mimetype))});
function auth(req,res,next){if(!req.session.admin)return res.status(401).json({error:"Требуется вход"});next();}
function minLevel(level){return (req,res,next)=>{if(!req.session.admin)return res.status(401).json({error:"Требуется вход"});if(req.session.admin.level<level)return res.status(403).json({error:"Недостаточно прав"});next();};}
function cleanProduct(body){
  const name=String(body.name||"").trim(), category=String(body.category||"");
  const price=Number(body.price);
  if(!name||name.length>100||!["lamb","chicken","marinated","pets"].includes(category)||!Number.isFinite(price)||price<0||price>1000000) throw new Error("Проверьте название, категорию и цену");
  return {name,category,price,unit:String(body.unit||"кг").slice(0,12),image:String(body.image||"/assets/product-placeholder.svg").slice(0,500),
    description:String(body.description||"").slice(0,600),badge:String(body.badge||"").slice(0,40),available:body.available?1:0,video:String(body.video||"").slice(0,500)};
}
app.get("/api/config",(_,res)=>res.json({whatsappPhone:normalizePhone(process.env.WHATSAPP_PHONE||"")}));
app.get("/api/products",(_,res)=>res.json(db.prepare("SELECT * FROM products ORDER BY name").all()));
app.post("/api/orders",(req,res)=>{
  try{
    const b=req.body||{}, name=String(b.name||"").trim(), phone=String(b.phone||"").trim();
    if(!name||name.length>100||!phone||phone.length>40||!Array.isArray(b.items)||!b.items.length||b.items.length>50) return res.status(400).json({error:"Заполните имя, телефон и корзину"});
    const fulfillment=b.fulfillment==="Самовывоз"?"Самовывоз":"Доставка";
    const address=String(b.address||"").trim();
    if(fulfillment==="Доставка"&&!address) return res.status(400).json({error:"Укажите адрес доставки"});
    const items=b.items.map(x=>{
      const p=db.prepare("SELECT id,name,price,unit,available FROM products WHERE id=?").get(String(x.id));
      const qty=Number(x.qty);
      if(!p||!p.available||!Number.isFinite(qty)||qty<=0||qty>100) throw new Error("Один из товаров недоступен или количество неверно");
      return {id:p.id,name:p.name,price:p.price,unit:p.unit,qty};
    });
    const total=items.reduce((s,x)=>s+x.price*x.qty,0);
    const result=db.prepare(`INSERT INTO orders(customer_name,phone,fulfillment,address,preferred_time,payment,comment,items_json,total)
      VALUES(?,?,?,?,?,?,?,?,?)`).run(name,phone,fulfillment,address,String(b.time||"").slice(0,80),String(b.payment||"").slice(0,80),String(b.comment||"").slice(0,500),JSON.stringify(items),total);
    res.status(201).json({id:result.lastInsertRowid,total,items});
  }catch(e){res.status(400).json({error:e.message||"Не удалось оформить заказ"});}
});
app.post("/api/admin/login",loginLimiter,async(req,res)=>{
  const phone=normalizePhone(req.body.phone), password=String(req.body.password||"");
  const admin=db.prepare("SELECT * FROM admins WHERE phone=? AND active=1").get(phone);
  if(!admin||!await bcrypt.compare(password,admin.password_hash)) return res.status(401).json({error:"Неверный телефон или пароль"});
  req.session.regenerate(err=>{if(err)return res.status(500).json({error:"Ошибка сессии"});req.session.admin={id:admin.id,phone:admin.phone,name:admin.name,title:admin.title,level:admin.level};res.json({admin:req.session.admin});});
});
app.get("/api/admin/me",auth,(req,res)=>res.json({admin:req.session.admin}));
app.post("/api/admin/logout",auth,(req,res)=>req.session.destroy(()=>res.json({ok:true})));
app.get("/api/admin/products",auth,(_,res)=>res.json(db.prepare("SELECT * FROM products ORDER BY name").all()));
app.post("/api/admin/upload",auth,upload.single("image"),(req,res)=>{if(!req.file)return res.status(400).json({error:"Выберите JPG, PNG или WEBP до 5 МБ"});res.json({url:"/uploads/"+req.file.filename});});
app.post("/api/admin/products",minLevel(3),(req,res)=>{
  try{const p=cleanProduct(req.body);const id="p-"+crypto.randomUUID();db.prepare(`INSERT INTO products(id,name,category,price,unit,image,description,badge,available,video) VALUES(@id,@name,@category,@price,@unit,@image,@description,@badge,@available,@video)`).run({id,...p});res.status(201).json({id,...p});}
  catch(e){res.status(400).json({error:e.message});}
});
app.put("/api/admin/products/:id",auth,(req,res)=>{
  try{const p=cleanProduct(req.body),old=db.prepare("SELECT * FROM products WHERE id=?").get(req.params.id);if(!old)return res.status(404).json({error:"Товар не найден"});
    if(req.session.admin.level<3 && (p.name!==old.name||p.price!==old.price||p.category!==old.category||p.description!==old.description||p.image!==old.image||p.video!==old.video)) return res.status(403).json({error:"Помощник может менять только наличие"});
    db.prepare(`UPDATE products SET name=@name,category=@category,price=@price,unit=@unit,image=@image,description=@description,badge=@badge,available=@available,video=@video,updated_at=CURRENT_TIMESTAMP WHERE id=@id`).run({id:req.params.id,...p});res.json({ok:true});
  }catch(e){res.status(400).json({error:e.message});}
});
app.delete("/api/admin/products/:id",minLevel(3),(req,res)=>{db.prepare("DELETE FROM products WHERE id=?").run(req.params.id);res.json({ok:true});});
app.get("/api/admin/orders",auth,(req,res)=>res.json(db.prepare("SELECT * FROM orders ORDER BY id DESC LIMIT 500").all().map(o=>({...o,items:JSON.parse(o.items_json)}))));
app.patch("/api/admin/orders/:id",auth,(req,res)=>{
  const allowed=["Новый","Подтверждён","Готовится","В доставке","Выполнен","Отменён"],status=String(req.body.status||"");
  if(!allowed.includes(status))return res.status(400).json({error:"Недопустимый статус"});
  const result=db.prepare("UPDATE orders SET status=? WHERE id=?").run(status,Number(req.params.id));
  if(!result.changes)return res.status(404).json({error:"Заказ не найден"});
  res.json({ok:true});
});
app.get("/api/admin/admins",minLevel(4),(_,res)=>res.json(db.prepare("SELECT id,phone,name,title,level,active FROM admins ORDER BY level DESC").all()));
app.post("/api/admin/admins/:id/password",minLevel(4),(req,res)=>{
  const password=String(req.body.password||"");
  if(password.length<12)return res.status(400).json({error:"Пароль должен содержать минимум 12 символов"});
  db.prepare("UPDATE admins SET password_hash=? WHERE id=?").run(bcrypt.hashSync(password,12),Number(req.params.id));res.json({ok:true});
});
app.use(express.static(path.join(__dirname,"public")));
app.get("*",(_,res)=>res.sendFile(path.join(__dirname,"public","index.html")));
app.listen(PORT,()=>console.log(`Халяль Ит запущен: http://localhost:${PORT}`));
