/**
 * GLOM STORE - FULL SINGLE-FILE APP (Backend + Frontend + Dashboard)
 * - No external HTML/JS files
 * - Only theme.css separate
 * - Upload proof is REAL (multipart/form-data)
 * - Brevo email for Verify + Key delivery
 */

import express from "express";
import mongoose from "mongoose";
import dotenv from "dotenv";
import bcrypt from "bcryptjs";
import jwt from "jsonwebtoken";
import multer from "multer";
import crypto from "crypto";
import fs from "fs";
import path from "path";
import { fileURLToPath } from "url";

dotenv.config();
const app = express();

const __filename = fileURLToPath(import.meta.url);
const __dirname = path.dirname(__filename);

/* =========================
   BASIC
========================= */
app.use(express.json({ limit: "2mb" }));
app.use(express.urlencoded({ extended: true }));
app.use("/uploads", express.static(path.join(__dirname, "uploads")));

/* serve theme.css from root */
app.get("/theme.css", (req, res) => {
  res.setHeader("Content-Type", "text/css; charset=utf-8");
  res.send(fs.readFileSync(path.join(__dirname, "theme.css"), "utf8"));
});

/* =========================
   DB
========================= */
mongoose
  .connect(process.env.MONGO_URI)
  .then(() => console.log("✅ MongoDB connected"))
  .catch((e) => console.error("❌ MongoDB error:", e.message));

/* =========================
   MODELS
========================= */
const UserSchema = new mongoose.Schema(
  {
    name: { type: String, default: "" },
    email: { type: String, unique: true, index: true },
    passHash: String,
    verified: { type: Boolean, default: false },
    codeHash: { type: String, default: null },
    codeExpires: { type: Date, default: null },
  },
  { timestamps: true }
);

const CategorySchema = new mongoose.Schema(
  {
    name: String,
    slug: { type: String, unique: true, index: true },
    order: { type: Number, default: 0 },
    active: { type: Boolean, default: true },
  },
  { timestamps: true }
);

const ProductSchema = new mongoose.Schema(
  {
    title: String,
    description: String,
    images: [String], // /uploads/products/...
    categorySlug: { type: String, default: "" },
    active: { type: Boolean, default: true },
    plans: [
      {
        name: String,
        priceUSD: Number,
        keys: [String], // stock = keys.length
      },
    ],
  },
  { timestamps: true }
);

const CouponSchema = new mongoose.Schema(
  {
    code: { type: String, unique: true, index: true }, // uppercase
    type: { type: String, enum: ["percent", "amount"], default: "percent" },
    value: { type: Number, default: 0 }, // percent or USD amount
    expiresAt: { type: Date, default: null },
    active: { type: Boolean, default: true },
  },
  { timestamps: true }
);

const OrderSchema = new mongoose.Schema(
  {
    userId: { type: mongoose.Schema.Types.ObjectId, ref: "User" },
    email: String,

    productId: { type: mongoose.Schema.Types.ObjectId, ref: "Product" },
    productTitle: String,
    productImage: String,

    planName: String,
    priceUSD: Number,

    couponCode: { type: String, default: null },
    discountUSD: { type: Number, default: 0 },
    finalUSD: Number,

    status: {
      type: String,
      enum: ["pending_proof", "pending_review", "approved", "rejected"],
      default: "pending_proof",
    },

    proofPath: { type: String, default: null }, // /uploads/proofs/...
    proofHash: { type: String, default: null },
    proofNote: { type: String, default: "" },

    deliveredKey: { type: String, default: null },
  },
  { timestamps: true }
);

const User = mongoose.model("User", UserSchema);
const Category = mongoose.model("Category", CategorySchema);
const Product = mongoose.model("Product", ProductSchema);
const Coupon = mongoose.model("Coupon", CouponSchema);
const Order = mongoose.model("Order", OrderSchema);

/* =========================
   UTILS
========================= */
const safeUpper = (s) => String(s || "").trim().toUpperCase();

function signToken(user) {
  return jwt.sign(
    { id: user._id.toString(), email: user.email },
    process.env.JWT_SECRET,
    { expiresIn: "14d" }
  );
}

function auth(req, res, next) {
  const h = req.headers.authorization || "";
  const token = h.startsWith("Bearer ") ? h.slice(7) : null;
  if (!token) return res.status(401).json({ error: "NO_TOKEN" });
  try {
    const payload = jwt.verify(token, process.env.JWT_SECRET);
    req.auth = payload;
    next();
  } catch {
    return res.status(401).json({ error: "BAD_TOKEN" });
  }
}

async function ownerOnly(req, res, next) {
  try {
    const u = await User.findById(req.auth.id);
    if (!u) return res.status(401).json({ error: "NO_USER" });
    if (!process.env.OWNER_EMAIL) return res.status(500).json({ error: "OWNER_EMAIL_MISSING" });
    if (u.email !== process.env.OWNER_EMAIL) return res.status(403).json({ error: "FORBIDDEN" });
    next();
  } catch {
    res.status(500).json({ error: "OWNER_CHECK_FAIL" });
  }
}

function sha256Text(s) {
  return crypto.createHash("sha256").update(String(s)).digest("hex");
}

function sha256File(filePath) {
  const buf = fs.readFileSync(filePath);
  return crypto.createHash("sha256").update(buf).digest("hex");
}

function makeCode6() {
  return Math.floor(100000 + Math.random() * 900000).toString();
}

async function sendBrevoEmail(to, subject, html) {
  if (!process.env.BREVO_API_KEY) throw new Error("BREVO_API_KEY_MISSING");
  const senderEmail = process.env.MAIL_FROM || "no-reply@glom.local";

  const r = await fetch("https://api.brevo.com/v3/smtp/email", {
    method: "POST",
    headers: {
      "api-key": process.env.BREVO_API_KEY,
      "Content-Type": "application/json",
      Accept: "application/json",
    },
    body: JSON.stringify({
      sender: { name: "GLOM Store", email: senderEmail },
      to: [{ email: to }],
      subject,
      htmlContent: html,
    }),
  });

  if (!r.ok) {
    const t = await r.text().catch(() => "");
    throw new Error(`BREVO_FAIL_${r.status}: ${t}`);
  }
}

/* =========================
   UPLOADS
========================= */
fs.mkdirSync(path.join(__dirname, "uploads", "proofs"), { recursive: true });
fs.mkdirSync(path.join(__dirname, "uploads", "products"), { recursive: true });

const proofUpload = multer({
  storage: multer.diskStorage({
    destination: (req, file, cb) => cb(null, path.join(__dirname, "uploads", "proofs")),
    filename: (req, file, cb) => {
      const ext = path.extname(file.originalname || "").slice(0, 10) || ".png";
      cb(null, `${Date.now()}-${crypto.randomBytes(6).toString("hex")}${ext}`);
    },
  }),
  limits: { fileSize: 6 * 1024 * 1024 },
});

const productImgUpload = multer({
  storage: multer.diskStorage({
    destination: (req, file, cb) => cb(null, path.join(__dirname, "uploads", "products")),
    filename: (req, file, cb) => {
      const ext = path.extname(file.originalname || "").slice(0, 10) || ".png";
      cb(null, `${Date.now()}-${crypto.randomBytes(6).toString("hex")}${ext}`);
    },
  }),
  limits: { fileSize: 6 * 1024 * 1024 },
});

/* =========================
   SEED (safe)
========================= */
async function seedIfEmpty() {
  const catCount = await Category.countDocuments();
  if (catCount === 0) {
    await Category.create([
      { name: "Tweaks", slug: "tweaks", order: 1, active: true },
      { name: "Tools", slug: "tools", order: 2, active: true },
    ]);
  }

  const prodCount = await Product.countDocuments();
  if (prodCount === 0) {
    await Product.create({
      title: "GLOM Sample",
      description: "منتج تجريبي — احذفه من الداشبورد",
      images: [],
      categorySlug: "tools",
      active: true,
      plans: [{ name: "1 Day", priceUSD: 1, keys: ["SAMPLE-KEY-123"] }],
    });
  }
}
seedIfEmpty().catch(() => {});

/* =========================
   AUTH API
========================= */
app.post("/api/auth/register", async (req, res) => {
  try {
    const name = String(req.body.name || "").trim();
    const email = String(req.body.email || "").trim().toLowerCase();
    const password = String(req.body.password || "");

    if (!name || name.length < 2) return res.status(400).json({ error: "NAME_REQUIRED" });
    if (!email.includes("@")) return res.status(400).json({ error: "EMAIL_BAD" });
    if (password.length < 6) return res.status(400).json({ error: "PASS_SHORT" });

    const exists = await User.findOne({ email });
    if (exists) return res.status(400).json({ error: "EMAIL_EXISTS" });

    const code = makeCode6();
    const u = await User.create({
      name,
      email,
      passHash: await bcrypt.hash(password, 10),
      verified: false,
      codeHash: sha256Text(code),
      codeExpires: new Date(Date.now() + 10 * 60 * 1000),
    });

    const html = `
      <div style="font-family:Arial;background:#0b0217;color:#fff;padding:24px;border-radius:14px">
        <h2 style="margin:0 0 10px;color:#b277ff">GLOM Store - Verify Email</h2>
        <p style="opacity:.9;margin:0 0 14px">رمز التحقق الخاص بك:</p>
        <div style="font-size:26px;letter-spacing:6px;font-weight:800;background:#16062a;border:1px solid #7c3aed;padding:14px 18px;border-radius:12px;display:inline-block">${code}</div>
        <p style="margin:16px 0 0;opacity:.7">ينتهي خلال 10 دقائق.</p>
      </div>
    `;

    await sendBrevoEmail(email, "GLOM Store - Verify Email", html);
    return res.json({ ok: true, email: u.email });
  } catch (e) {
    return res.status(500).json({ error: "REGISTER_FAIL", detail: e.message });
  }
});

app.post("/api/auth/resend", async (req, res) => {
  try {
    const email = String(req.body.email || "").trim().toLowerCase();
    const u = await User.findOne({ email });
    if (!u) return res.status(400).json({ error: "NO_USER" });
    if (u.verified) return res.status(400).json({ error: "ALREADY_VERIFIED" });

    const code = makeCode6();
    u.codeHash = sha256Text(code);
    u.codeExpires = new Date(Date.now() + 10 * 60 * 1000);
    await u.save();

    const html = `
      <div style="font-family:Arial;background:#0b0217;color:#fff;padding:24px;border-radius:14px">
        <h2 style="margin:0 0 10px;color:#b277ff">GLOM Store - New Verify Code</h2>
        <p style="opacity:.9;margin:0 0 14px">هذا رمز تحقق جديد:</p>
        <div style="font-size:26px;letter-spacing:6px;font-weight:800;background:#16062a;border:1px solid #7c3aed;padding:14px 18px;border-radius:12px;display:inline-block">${code}</div>
        <p style="margin:16px 0 0;opacity:.7">ينتهي خلال 10 دقائق.</p>
      </div>
    `;

    await sendBrevoEmail(email, "GLOM Store - New Verify Code", html);
    return res.json({ ok: true });
  } catch (e) {
    return res.status(500).json({ error: "RESEND_FAIL", detail: e.message });
  }
});

app.post("/api/auth/verify", async (req, res) => {
  try {
    const email = String(req.body.email || "").trim().toLowerCase();
    const code = String(req.body.code || "").trim();
    const u = await User.findOne({ email });
    if (!u) return res.status(400).json({ error: "NO_USER" });
    if (u.verified) return res.status(400).json({ error: "ALREADY_VERIFIED" });
    if (!u.codeExpires || u.codeExpires.getTime() < Date.now()) return res.status(400).json({ error: "CODE_EXPIRED" });
    if (u.codeHash !== sha256Text(code)) return res.status(400).json({ error: "CODE_BAD" });

    u.verified = true;
    u.codeHash = null;
    u.codeExpires = null;
    await u.save();

    const token = signToken(u);
    return res.json({ token, email: u.email, name: u.name });
  } catch (e) {
    return res.status(500).json({ error: "VERIFY_FAIL", detail: e.message });
  }
});

app.post("/api/auth/login", async (req, res) => {
  try {
    const email = String(req.body.email || "").trim().toLowerCase();
    const password = String(req.body.password || "");

    const u = await User.findOne({ email });
    if (!u) return res.status(400).json({ error: "INVALID" });
    if (!u.verified) return res.status(403).json({ error: "NOT_VERIFIED" });

    const ok = await bcrypt.compare(password, u.passHash || "");
    if (!ok) return res.status(400).json({ error: "INVALID" });

    const token = signToken(u);
    return res.json({ token, email: u.email, name: u.name });
  } catch (e) {
    return res.status(500).json({ error: "LOGIN_FAIL", detail: e.message });
  }
});

app.get("/api/auth/me", auth, async (req, res) => {
  const u = await User.findById(req.auth.id).lean();
  if (!u) return res.status(401).json({ error: "NO_USER" });
  const isOwnerFlag = process.env.OWNER_EMAIL && u.email === process.env.OWNER_EMAIL;
  res.json({ email: u.email, name: u.name, owner: !!isOwnerFlag });
});

/* =========================
   STORE API
========================= */
app.get("/api/store/categories", async (req, res) => {
  const cats = await Category.find({ active: true }).sort({ order: 1, createdAt: 1 }).lean();
  res.json(cats);
});

app.get("/api/store/products", async (req, res) => {
  const category = String(req.query.category || "all");
  const q = String(req.query.q || "").trim();

  const filter = { active: true };
  if (category && category !== "all") filter.categorySlug = category;
  if (q) filter.title = { $regex: q, $options: "i" };

  const list = await Product.find(filter).sort({ createdAt: -1 }).lean();
  res.json(list);
});

app.get("/api/store/product/:id", async (req, res) => {
  const p = await Product.findById(req.params.id).lean();
  if (!p || !p.active) return res.status(404).json({ error: "NOT_FOUND" });

  // send only safe
  res.json(p);
});

app.get("/api/store/coupon/:code", async (req, res) => {
  const code = safeUpper(req.params.code);
  const c = await Coupon.findOne({ code, active: true }).lean();
  if (!c) return res.status(404).json({ error: "NO_COUPON" });
  if (c.expiresAt && new Date(c.expiresAt).getTime() < Date.now()) return res.status(400).json({ error: "EXPIRED" });
  res.json({ code: c.code, type: c.type, value: c.value, expiresAt: c.expiresAt });
});

/* create order */
app.post("/api/store/order", auth, async (req, res) => {
  try {
    const productId = String(req.body.productId || "");
    const planName = String(req.body.planName || "");
    const couponCode = req.body.couponCode ? safeUpper(req.body.couponCode) : null;

    const u = await User.findById(req.auth.id).lean();
    if (!u) return res.status(401).json({ error: "NO_USER" });

    const p = await Product.findById(productId).lean();
    if (!p || !p.active) return res.status(404).json({ error: "PRODUCT_NOT_FOUND" });

    const plan = (p.plans || []).find((x) => String(x.name) === planName);
    if (!plan) return res.status(400).json({ error: "PLAN_NOT_FOUND" });

    const stock = Array.isArray(plan.keys) ? plan.keys.length : 0;
    if (stock <= 0) return res.status(400).json({ error: "OUT_OF_STOCK" });

    let discountUSD = 0;
    let finalUSD = Number(plan.priceUSD || 0);
    let appliedCoupon = null;

    if (couponCode) {
      const c = await Coupon.findOne({ code: couponCode, active: true }).lean();
      if (c && (!c.expiresAt || new Date(c.expiresAt).getTime() > Date.now())) {
        appliedCoupon = c.code;
        if (c.type === "percent") discountUSD = +(finalUSD * (Number(c.value || 0) / 100)).toFixed(2);
        if (c.type === "amount") discountUSD = Math.min(finalUSD, Number(c.value || 0));
        finalUSD = Math.max(0, +(finalUSD - discountUSD).toFixed(2));
      }
    }

    const o = await Order.create({
      userId: u._id,
      email: u.email,
      productId: p._id,
      productTitle: p.title,
      productImage: (p.images && p.images[0]) ? p.images[0] : "",
      planName,
      priceUSD: Number(plan.priceUSD || 0),
      couponCode: appliedCoupon,
      discountUSD,
      finalUSD,
      status: "pending_proof",
    });

    res.json({ orderId: o._id.toString() });
  } catch (e) {
    res.status(500).json({ error: "ORDER_FAIL", detail: e.message });
  }
});

/* upload proof */
app.post("/api/store/order/:id/proof", auth, proofUpload.single("proof"), async (req, res) => {
  try {
    const o = await Order.findById(req.params.id);
    if (!o) return res.status(404).json({ error: "ORDER_NOT_FOUND" });
    if (String(o.userId) !== String(req.auth.id)) return res.status(403).json({ error: "FORBIDDEN" });

    if (!req.file) return res.status(400).json({ error: "NO_FILE" });

    const rel = `/uploads/proofs/${req.file.filename}`;
    const abs = path.join(__dirname, "uploads", "proofs", req.file.filename);
    const hash = sha256File(abs);

    const duplicate = await Order.findOne({ proofHash: hash, _id: { $ne: o._id } }).lean();

    o.proofPath = rel;
    o.proofHash = hash;
    o.status = "pending_review";
    o.proofNote = duplicate ? "duplicate_proof_hash" : "";
    await o.save();

    res.json({ ok: true, flag: duplicate ? "duplicate" : "ok" });
  } catch (e) {
    res.status(500).json({ error: "PROOF_FAIL", detail: e.message });
  }
});

app.get("/api/store/my/orders", auth, async (req, res) => {
  const list = await Order.find({ userId: req.auth.id }).sort({ createdAt: -1 }).lean();
  res.json(list);
});

/* =========================
   ADMIN API (OWNER)
========================= */
app.get("/api/admin/overview", auth, ownerOnly, async (req, res) => {
  const total = await Order.countDocuments();
  const approved = await Order.countDocuments({ status: "approved" });
  const pending = await Order.countDocuments({ status: "pending_review" });
  const pendingProof = await Order.countDocuments({ status: "pending_proof" });
  const rejected = await Order.countDocuments({ status: "rejected" });

  const revenue = await Order.aggregate([
    { $match: { status: "approved" } },
    { $group: { _id: null, sum: { $sum: "$finalUSD" } } },
  ]);

  res.json({
    total, approved, pending, pendingProof, rejected,
    revenueUSD: revenue?.[0]?.sum || 0
  });
});

/* Categories CRUD */
app.get("/api/admin/categories", auth, ownerOnly, async (req, res) => {
  res.json(await Category.find().sort({ order: 1, createdAt: 1 }).lean());
});
app.post("/api/admin/categories", auth, ownerOnly, async (req, res) => {
  const name = String(req.body.name || "").trim();
  let slug = String(req.body.slug || "").trim().toLowerCase();
  const order = Number(req.body.order || 0);

  if (!name) return res.status(400).json({ error: "NAME_REQUIRED" });
  if (!slug) slug = name.toLowerCase().replace(/\s+/g, "-").replace(/[^a-z0-9-_]/g, "");

  const c = await Category.create({ name, slug, order, active: true });
  res.json(c);
});
app.delete("/api/admin/categories/:id", auth, ownerOnly, async (req, res) => {
  await Category.deleteOne({ _id: req.params.id });
  res.json({ ok: true });
});

/* Products CRUD */
app.get("/api/admin/products", auth, ownerOnly, async (req, res) => {
  res.json(await Product.find().sort({ createdAt: -1 }).lean());
});

app.post("/api/admin/products", auth, ownerOnly, async (req, res) => {
  const title = String(req.body.title || "").trim();
  const description = String(req.body.description || "").trim();
  const categorySlug = String(req.body.categorySlug || "").trim();
  if (!title) return res.status(400).json({ error: "TITLE_REQUIRED" });

  const p = await Product.create({
    title,
    description,
    categorySlug,
    images: [],
    active: true,
    plans: [],
  });

  res.json(p);
});

app.put("/api/admin/products/:id", auth, ownerOnly, async (req, res) => {
  const upd = {
    title: String(req.body.title || "").trim(),
    description: String(req.body.description || "").trim(),
    categorySlug: String(req.body.categorySlug || "").trim(),
    active: req.body.active === undefined ? undefined : !!req.body.active,
  };
  Object.keys(upd).forEach((k) => upd[k] === undefined && delete upd[k]);

  const p = await Product.findByIdAndUpdate(req.params.id, upd, { new: true }).lean();
  res.json(p);
});

app.delete("/api/admin/products/:id", auth, ownerOnly, async (req, res) => {
  await Product.deleteOne({ _id: req.params.id });
  res.json({ ok: true });
});

/* upload product image */
app.post("/api/admin/products/:id/images", auth, ownerOnly, productImgUpload.array("images", 6), async (req, res) => {
  const p = await Product.findById(req.params.id);
  if (!p) return res.status(404).json({ error: "NOT_FOUND" });

  const files = req.files || [];
  const urls = files.map((f) => `/uploads/products/${f.filename}`);
  p.images = [...(p.images || []), ...urls];
  await p.save();
  res.json({ ok: true, images: p.images });
});

app.delete("/api/admin/products/:id/images", auth, ownerOnly, async (req, res) => {
  const p = await Product.findById(req.params.id);
  if (!p) return res.status(404).json({ error: "NOT_FOUND" });

  const url = String(req.body.url || "");
  p.images = (p.images || []).filter((x) => x !== url);
  await p.save();
  res.json({ ok: true, images: p.images });
});

/* Plans CRUD + keys */
app.post("/api/admin/products/:id/plans", auth, ownerOnly, async (req, res) => {
  const p = await Product.findById(req.params.id);
  if (!p) return res.status(404).json({ error: "NOT_FOUND" });

  const name = String(req.body.name || "").trim();
  const priceUSD = Number(req.body.priceUSD || 0);
  if (!name) return res.status(400).json({ error: "NAME_REQUIRED" });

  p.plans.push({ name, priceUSD, keys: [] });
  await p.save();
  res.json({ ok: true, plans: p.plans });
});

app.put("/api/admin/products/:id/plans", auth, ownerOnly, async (req, res) => {
  const p = await Product.findById(req.params.id);
  if (!p) return res.status(404).json({ error: "NOT_FOUND" });

  const oldName = String(req.body.oldName || "").trim();
  const newName = String(req.body.newName || "").trim();
  const priceUSD = Number(req.body.priceUSD || 0);

  const pl = (p.plans || []).find((x) => String(x.name) === oldName);
  if (!pl) return res.status(404).json({ error: "PLAN_NOT_FOUND" });

  if (newName) pl.name = newName;
  pl.priceUSD = priceUSD;

  await p.save();
  res.json({ ok: true, plans: p.plans });
});

app.delete("/api/admin/products/:id/plans", auth, ownerOnly, async (req, res) => {
  const p = await Product.findById(req.params.id);
  if (!p) return res.status(404).json({ error: "NOT_FOUND" });

  const planName = String(req.body.planName || "").trim();
  p.plans = (p.plans || []).filter((x) => String(x.name) !== planName);
  await p.save();
  res.json({ ok: true, plans: p.plans });
});

app.post("/api/admin/products/:id/keys", auth, ownerOnly, async (req, res) => {
  const p = await Product.findById(req.params.id);
  if (!p) return res.status(404).json({ error: "NOT_FOUND" });

  const planName = String(req.body.planName || "").trim();
  const raw = String(req.body.keys || "").trim();
  if (!raw) return res.status(400).json({ error: "NO_KEYS" });

  const keys = raw.split("\n").map((x) => x.trim()).filter(Boolean);
  const pl = (p.plans || []).find((x) => String(x.name) === planName);
  if (!pl) return res.status(404).json({ error: "PLAN_NOT_FOUND" });

  pl.keys = [...(pl.keys || []), ...keys];
  await p.save();
  res.json({ ok: true, stock: pl.keys.length });
});

/* Coupons CRUD */
app.get("/api/admin/coupons", auth, ownerOnly, async (req, res) => {
  res.json(await Coupon.find().sort({ createdAt: -1 }).lean());
});

app.post("/api/admin/coupons", auth, ownerOnly, async (req, res) => {
  const code = safeUpper(req.body.code);
  const type = String(req.body.type || "percent");
  const value = Number(req.body.value || 0);
  const expiresAt = req.body.expiresAt ? new Date(req.body.expiresAt) : null;

  if (!code || code.length < 3) return res.status(400).json({ error: "CODE_BAD" });
  if (!["percent", "amount"].includes(type)) return res.status(400).json({ error: "TYPE_BAD" });

  const c = await Coupon.create({ code, type, value, expiresAt, active: true });
  res.json(c);
});

app.put("/api/admin/coupons/:id", auth, ownerOnly, async (req, res) => {
  const upd = {
    active: req.body.active === undefined ? undefined : !!req.body.active,
    type: req.body.type,
    value: req.body.value,
    expiresAt: req.body.expiresAt === "" ? null : (req.body.expiresAt ? new Date(req.body.expiresAt) : undefined),
  };
  Object.keys(upd).forEach((k) => upd[k] === undefined && delete upd[k]);

  const c = await Coupon.findByIdAndUpdate(req.params.id, upd, { new: true }).lean();
  res.json(c);
});

app.delete("/api/admin/coupons/:id", auth, ownerOnly, async (req, res) => {
  await Coupon.deleteOne({ _id: req.params.id });
  res.json({ ok: true });
});

/* Orders */
app.get("/api/admin/orders", auth, ownerOnly, async (req, res) => {
  const list = await Order.find().sort({ createdAt: -1 }).lean();
  res.json(list);
});

app.post("/api/admin/orders/:id/approve", auth, ownerOnly, async (req, res) => {
  try {
    const o = await Order.findById(req.params.id);
    if (!o) return res.status(404).json({ error: "NOT_FOUND" });

    const p = await Product.findById(o.productId);
    if (!p) return res.status(404).json({ error: "PRODUCT_MISSING" });

    const pl = (p.plans || []).find((x) => String(x.name) === String(o.planName));
    if (!pl) return res.status(400).json({ error: "PLAN_MISSING" });

    if (!pl.keys || pl.keys.length <= 0) return res.status(400).json({ error: "NO_KEYS" });

    const key = pl.keys.shift();
    await p.save();

    o.deliveredKey = key;
    o.status = "approved";
    await o.save();

    // email key
    const html = `
      <div style="font-family:Arial;background:#0b0217;color:#fff;padding:24px;border-radius:14px">
        <h2 style="margin:0 0 10px;color:#b277ff">GLOM Store - Your Key</h2>
        <p style="opacity:.9;margin:0 0 14px">تمت الموافقة على طلبك ✅</p>
        <div style="font-size:18px;font-weight:800;background:#16062a;border:1px solid #7c3aed;padding:14px 18px;border-radius:12px;display:inline-block">${key}</div>
        <p style="margin:16px 0 0;opacity:.7">شكراً لثقتك — GLOM Store</p>
      </div>
    `;
    await sendBrevoEmail(o.email, "GLOM Store - Your Key", html);

    res.json({ ok: true, key });
  } catch (e) {
    res.status(500).json({ error: "APPROVE_FAIL", detail: e.message });
  }
});

app.post("/api/admin/orders/:id/reject", auth, ownerOnly, async (req, res) => {
  const o = await Order.findById(req.params.id);
  if (!o) return res.status(404).json({ error: "NOT_FOUND" });
  o.status = "rejected";
  await o.save();
  res.json({ ok: true });
});

/* =========================
   FRONT ROUTES (HTML)
========================= */
const DISCORD_SUPPORT_URL = "https://discord.gg/Y9aE4YyCaS";
const BANK_IBAN = "SA1980204507849222121014";
const BANK_NAME = "الراجحي";

function pageShell({ title, body, extraHead = "", extraScript = "" }) {
  return `<!DOCTYPE html>
<html lang="ar" dir="rtl">
<head>
  <meta charset="utf-8" />
  <meta name="viewport" content="width=device-width,initial-scale=1" />
  <title>${title}</title>
  <link rel="stylesheet" href="/theme.css" />
  <link rel="preconnect" href="https://fonts.googleapis.com">
  ${extraHead}
</head>
<body>
  <canvas id="fx"></canvas>

  <header class="topbar">
    <a class="brand" href="/">
      <span class="g">GLOM</span><span class="dot">•</span><span class="s">Store</span>
    </a>

    <div class="topRight">
      <div class="searchWrap">
        <input id="searchInput" class="search" placeholder="ابحث عن منتج..." />
        <button class="iconBtn" id="searchBtn" aria-label="search">⌕</button>
      </div>

      <div id="userBox"></div>

      <button class="burger iconBtn" id="burgerBtn" aria-label="menu">
        <span></span><span></span><span></span>
      </button>
    </div>
  </header>

  <aside id="sideMenu" class="sideMenu">
    <div class="sideHead">
      <div class="sideTitle">القوائم</div>
      <button class="iconBtn" id="closeMenu" aria-label="close">✕</button>
    </div>
    <div id="categories" class="cats"></div>
  </aside>

  <main class="main">
    ${body}
  </main>

  <a class="supportBtn" href="${DISCORD_SUPPORT_URL}" target="_blank" rel="noreferrer">
    <span class="badge">Support</span>
    <span class="ic">💬</span>
  </a>

  ${authModalsHTML()}
  ${checkoutModalHTML()}
  ${proofModalHTML()}

  <script>
  ${sharedClientJS({ BANK_IBAN, BANK_NAME })}
  </script>

  ${extraScript}
</body>
</html>`;
}

function authModalsHTML() {
  return `
  <div id="authModal" class="modal hidden">
    <div class="modalBox authBox">
      <div class="modalHead">
        <div class="modalTitle" id="authTitle">تسجيل الدخول</div>
        <button class="iconBtn" onclick="closeModal('authModal')">✕</button>
      </div>

      <div class="authGrid">
        <input id="rgName" class="inp hidden" placeholder="اسم الحساب" />
        <input id="rgEmail" class="inp" placeholder="البريد الإلكتروني" />
        <input id="rgPass" class="inp" type="password" placeholder="كلمة المرور" />
      </div>

      <button class="btn" id="authSubmit">دخول</button>

      <div class="switchRow">
        <span id="authSwitchText">ما عندك حساب؟</span>
        <button class="linkBtn" onclick="switchAuth()">إنشاء حساب</button>
      </div>
      <div class="small" id="authMsg"></div>
    </div>
  </div>

  <div id="verifyModal" class="modal hidden">
    <div class="modalBox authBox">
      <div class="modalHead">
        <div class="modalTitle">Verify Email</div>
        <button class="iconBtn" onclick="closeModal('verifyModal')">✕</button>
      </div>

      <div class="small">أدخل رمز التحقق المرسل إلى بريدك</div>
      <input id="vfCode" class="inp" placeholder="6-digit code" />

      <button class="btn" onclick="verifyAccount()">تأكيد</button>
      <button class="btn ghost" onclick="resendCode()">إعادة إرسال الرمز</button>

      <div class="small" id="vfMsg"></div>
    </div>
  </div>`;
}

function checkoutModalHTML() {
  return `
  <div id="checkoutModal" class="modal hidden">
    <div class="modalBox">
      <div class="modalHead">
        <div class="modalTitle">Checkout</div>
        <button class="iconBtn" onclick="closeModal('checkoutModal')">✕</button>
      </div>

      <div class="coRow">
        <div class="coLabel">المنتج</div>
        <div class="coVal" id="coProduct"></div>
      </div>

      <div class="coRow">
        <div class="coLabel">الفترة</div>
        <select id="coPlan" class="sel"></select>
      </div>

      <div class="coRow">
        <div class="coLabel">المتوفر</div>
        <div class="coVal" id="coStock"></div>
      </div>

      <div class="coRow">
        <div class="coLabel">السعر</div>
        <div class="coVal" id="coPrice"></div>
      </div>

      <input id="coCoupon" class="inp" placeholder="كوبون خصم (اختياري)" />

      <div class="totals">
        <div>الخصم: <b id="coDiscount">0</b>$</div>
        <div>الإجمالي: <b id="coFinal">0</b>$</div>
      </div>

      <button class="btn" onclick="createOrder()">إنشاء طلب</button>
      <div class="small" id="coMsg"></div>
    </div>
  </div>`;
}

function proofModalHTML() {
  // 👇 هنا النص اللي طلبته حرفيًا
  return `
  <div id="proofModal" class="modal hidden">
    <div class="modalBox">
      <div class="modalHead">
        <div class="modalTitle">رفع إثبات التحويل</div>
        <button class="iconBtn" onclick="closeModal('proofModal')">✕</button>
      </div>

      <div class="bankBox" id="bankBox">
        <div class="bankTop">
          <div class="bankLine"><span class="k">IBAN</span><span class="v">${BANK_IBAN}</span></div>
          <div class="bankLine"><span class="k">البنك</span><span class="v">${BANK_NAME}</span></div>
        </div>
        <div class="bankNote">يرجى تحويل المبلغ المطلوب للمنتج</div>
        <div class="bankWarn">(ملاحظة: سيتم معالجة صورة التحويل اي خطأ سيتم رفض طلبك)</div>
      </div>

      <div class="coRow">
        <div class="coLabel">رقم الطلب</div>
        <div class="coVal" id="prOrder"></div>
      </div>

      <div class="uploadRow">
        <input id="prFile" type="file" accept="image/*" class="fileInp" />
      </div>

      <button class="btn" onclick="sendProof()">إرسال الإثبات</button>
      <div class="small" id="prMsg"></div>
    </div>
  </div>`;
}

/* =========================
   PAGES
========================= */
app.get("/", (req, res) => {
  const body = `
    <div class="hintRow">
      <div class="hint">إذا ما اخترت قائمة ➜ تظهر كل المنتجات</div>
    </div>

    <section class="grid" id="products"></section>
  `;

  res.send(
    pageShell({
      title: "GLOM Store",
      body,
      extraScript: `<script>
        window.__PAGE__="home";
        initHome();
      </script>`,
    })
  );
});

app.get("/product/:id", (req, res) => {
  const pid = req.params.id;
  const body = `
    <div class="productPage" id="productPage" data-id="${pid}">
      <div class="ppLeft">
        <div class="gallery">
          <div class="mainShotWrap">
            <img id="mainShot" class="mainShot" src="" alt="product" />
          </div>
          <div class="thumbs" id="thumbs"></div>
        </div>
      </div>

      <div class="ppRight">
        <div class="ppTitle" id="ppTitle">...</div>
        <div class="ppDesc" id="ppDesc"></div>

        <div class="ppBox">
          <div class="ppRow">
            <div class="ppLabel">اختر الفترة</div>
            <div class="ppValue">
              <div class="planGrid" id="planGrid"></div>
            </div>
          </div>

          <div class="ppRow">
            <div class="ppLabel">المتوفر</div>
            <div class="ppValue" id="ppStock">-</div>
          </div>

          <div class="ppRow">
            <div class="ppLabel">السعر</div>
            <div class="ppValue"><span id="ppPrice">-</span>$</div>
          </div>

          <button class="btn big" id="buyBtn">شراء الآن</button>
          <div class="small" id="ppMsg"></div>
        </div>
      </div>
    </div>
  `;

  res.send(
    pageShell({
      title: "Product - GLOM Store",
      body,
      extraScript: `<script>
        window.__PAGE__="product";
        initProduct("${pid}");
      </script>`,
    })
  );
});

app.get("/account", (req, res) => {
  const body = `
    <div class="pageHead">
      <div class="pageTitle">حسابي</div>
      <div class="pageSub">معلومات الحساب + طلباتي</div>
    </div>

    <div class="accountGrid">
      <div class="cardx">
        <div class="cardxHead">معلوماتي</div>
        <div class="kv"><span>الاسم</span><b id="acName">-</b></div>
        <div class="kv"><span>الإيميل</span><b id="acEmail">-</b></div>
      </div>

      <div class="cardx">
        <div class="cardxHead">طلباتي</div>
        <div id="ordersList" class="ordersList"></div>
      </div>
    </div>
  `;

  res.send(
    pageShell({
      title: "Account - GLOM Store",
      body,
      extraScript: `<script>
        window.__PAGE__="account";
        initAccount();
      </script>`,
    })
  );
});

app.get("/dashboard", (req, res) => {
  const body = `
    <div class="dashWrap">
      <div class="dashTop">
        <div>
          <div class="dashTitle">Dashboard</div>
          <div class="dashSub">Owner Control • Products • Orders • Coupons • Categories</div>
        </div>
        <div class="dashPills">
          <span class="pillx">GLOM</span>
          <span class="pillx purple">Owner</span>
        </div>
      </div>

      <div class="dashTabs">
        <button class="tabBtn active" data-tab="ov">Overview</button>
        <button class="tabBtn" data-tab="prod">Products</button>
        <button class="tabBtn" data-tab="cat">Categories</button>
        <button class="tabBtn" data-tab="cpn">Coupons</button>
        <button class="tabBtn" data-tab="ord">Orders</button>
      </div>

      <div class="tabPane show" id="tab-ov">
        <div class="statGrid" id="statGrid"></div>
      </div>

      <div class="tabPane" id="tab-prod">
        <div class="paneRow">
          <div class="paneTitle">Products</div>
          <button class="btn" onclick="dashOpenCreateProduct()">+ Add Product</button>
        </div>
        <div id="dashProducts" class="dashList"></div>
      </div>

      <div class="tabPane" id="tab-cat">
        <div class="paneRow">
          <div class="paneTitle">Categories</div>
          <button class="btn" onclick="dashOpenCreateCategory()">+ Add Category</button>
        </div>
        <div id="dashCategories" class="dashList"></div>
      </div>

      <div class="tabPane" id="tab-cpn">
        <div class="paneRow">
          <div class="paneTitle">Coupons</div>
          <button class="btn" onclick="dashOpenCreateCoupon()">+ Add Coupon</button>
        </div>
        <div id="dashCoupons" class="dashList"></div>
      </div>

      <div class="tabPane" id="tab-ord">
        <div class="paneRow">
          <div class="paneTitle">Orders</div>
          <button class="btn ghost" onclick="dashRefreshOrders()">Refresh</button>
        </div>
        <div id="dashOrders" class="dashList"></div>
      </div>
    </div>

    <!-- DASH MODAL -->
    <div id="dashModal" class="modal hidden">
      <div class="modalBox">
        <div class="modalHead">
          <div class="modalTitle" id="dmTitle">...</div>
          <button class="iconBtn" onclick="closeModal('dashModal')">✕</button>
        </div>
        <div id="dmBody"></div>
        <div class="small" id="dmMsg"></div>
      </div>
    </div>
  `;

  res.send(
    pageShell({
      title: "Dashboard - GLOM Store",
      body,
      extraScript: `<script>
        window.__PAGE__="dashboard";
        initDashboard();
      </script>`,
    })
  );
});

/* =========================
   SHARED CLIENT JS (INLINE)
========================= */
function sharedClientJS({ BANK_IBAN, BANK_NAME }) {
  return `
  // ===== FX canvas (mouse glow) =====
  (function(){
    const c = document.getElementById("fx");
    const ctx = c.getContext("2d");
    let w=0,h=0,mx=0,my=0;
    const resize=()=>{w=c.width=window.innerWidth; h=c.height=window.innerHeight};
    resize(); addEventListener("resize", resize);
    addEventListener("mousemove",(e)=>{mx=e.clientX; my=e.clientY});
    function tick(){
      ctx.clearRect(0,0,w,h);
      const g = ctx.createRadialGradient(mx,my,0,mx,my,260);
      g.addColorStop(0,"rgba(176,119,255,.20)");
      g.addColorStop(1,"rgba(0,0,0,0)");
      ctx.fillStyle=g; ctx.fillRect(0,0,w,h);
      requestAnimationFrame(tick);
    }
    tick();
  })();

  // ===== helpers =====
  const $ = (id)=>document.getElementById(id);
  const openModal = (id)=>$(id).classList.remove("hidden");
  const closeModal = (id)=>$(id).classList.add("hidden");
  window.closeModal = closeModal;

  function toast(msg){
    const t = document.createElement("div");
    t.className="toast";
    t.textContent=msg;
    document.body.appendChild(t);
    setTimeout(()=>t.classList.add("show"), 10);
    setTimeout(()=>{t.classList.remove("show"); setTimeout(()=>t.remove(),200)}, 2600);
  }

  // ===== auth local =====
  function getUser(){
    const token = localStorage.getItem("token");
    const email = localStorage.getItem("email");
    const name = localStorage.getItem("name");
    const owner = localStorage.getItem("owner")==="1";
    return token && email ? {token,email,name,owner} : null;
  }
  function setUser(u){
    localStorage.setItem("token", u.token);
    localStorage.setItem("email", u.email);
    localStorage.setItem("name", u.name||"");
    localStorage.setItem("owner", u.owner ? "1" : "0");
  }
  function logout(){
    ["token","email","name","owner","tmpEmail"].forEach(k=>localStorage.removeItem(k));
    renderUserBox();
  }

  async function api(path, opts={}){
    const u = getUser();
    const headers = opts.headers || {};
    if (u?.token) headers.Authorization = "Bearer " + u.token;
    return fetch(path, {...opts, headers});
  }

  // ===== user box (avatar menu) =====
  function renderUserBox(){
    const box = $("userBox");
    if(!box) return;
    const u = getUser();

    if(!u){
      box.innerHTML = '<button class="btn ghost mini" onclick="openAuth()">Login</button>';
      return;
    }

    const letter = (u.name || u.email || "U")[0].toUpperCase();
    box.innerHTML = \`
      <div class="userWrap">
        <button class="avatarBtn" onclick="toggleUserMenu()">
          <span class="avatar">\${letter}</span>
        </button>
        <div id="userMenu" class="userMenu hidden">
          <button class="menuIt" onclick="goAccount()">حسابي + طلباتي</button>
          \${u.owner ? '<button class="menuIt" onclick="goDash()">Dashboard</button>' : ''}
          <div class="menuLine"></div>
          <button class="menuIt danger" onclick="logout()">Logout</button>
        </div>
      </div>
    \`;
  }
  window.toggleUserMenu = ()=>{
    const m = $("userMenu");
    if(m) m.classList.toggle("hidden");
  };
  window.goAccount = ()=> location.href="/account";
  window.goDash = ()=> location.href="/dashboard";
  renderUserBox();

  // ===== burger menu categories =====
  function toggleMenu(open){
    const m = $("sideMenu");
    if(!m) return;
    if(open === true) m.classList.add("show");
    else if(open === false) m.classList.remove("show");
    else m.classList.toggle("show");
  }
  window.toggleMenu = toggleMenu;

  const burgerBtn = $("burgerBtn");
  const closeMenu = $("closeMenu");
  if(burgerBtn) burgerBtn.onclick = ()=>toggleMenu(true);
  if(closeMenu) closeMenu.onclick = ()=>toggleMenu(false);

  // ===== search =====
  function getSearchQuery(){
    const v = ($("searchInput")?.value || "").trim();
    return v;
  }
  if($("searchBtn")) $("searchBtn").onclick = ()=> {
    if(window.__PAGE__==="home") loadProducts();
    else location.href="/?q="+encodeURIComponent(getSearchQuery());
  };
  if($("searchInput")) $("searchInput").addEventListener("keydown",(e)=>{
    if(e.key==="Enter"){
      if(window.__PAGE__==="home") loadProducts();
      else location.href="/?q="+encodeURIComponent(getSearchQuery());
    }
  });

  // ===== AUTH MODAL =====
  let authMode = "login";
  window.openAuth = ()=>{
    authMode="login";
    updateAuthUI();
    openModal("authModal");
  };
  window.switchAuth = ()=>{
    authMode = authMode==="login" ? "register" : "login";
    updateAuthUI();
  };
  function updateAuthUI(){
    if(!$("authTitle")) return;
    $("authTitle").textContent = authMode==="login" ? "تسجيل الدخول" : "إنشاء حساب";
    $("authSubmit").textContent = authMode==="login" ? "دخول" : "تسجيل";
    $("authSwitchText").textContent = authMode==="login" ? "ما عندك حساب؟" : "عندك حساب؟";
    $("authMsg").textContent = "";

    if($("rgName")){
      if(authMode==="register") $("rgName").classList.remove("hidden");
      else $("rgName").classList.add("hidden");
    }
  }
  updateAuthUI();

  if($("authSubmit")){
    $("authSubmit").onclick = async ()=>{
      const email = ($("rgEmail")?.value||"").trim().toLowerCase();
      const pass = ($("rgPass")?.value||"").trim();
      const name = ($("rgName")?.value||"").trim();

      if(!email || !pass) return toast("اكتب الإيميل والباسورد");

      $("authMsg").textContent="...";

      if(authMode==="login"){
        const r = await fetch("/api/auth/login", {
          method:"POST",
          headers:{ "Content-Type":"application/json" },
          body: JSON.stringify({ email, password: pass })
        });
        const d = await r.json().catch(()=>({}));
        if(!r.ok){
          $("authMsg").textContent = d.error==="NOT_VERIFIED" ? "الحساب غير مؤكد — روح Verify" : "بيانات غير صحيحة";
          if(d.error==="NOT_VERIFIED"){
            localStorage.setItem("tmpEmail", email);
            closeModal("authModal");
            openModal("verifyModal");
          }
          return;
        }
        // fetch me to know owner
        setUser({ token:d.token, email, name:"" , owner:false});
        await syncMe();
        closeModal("authModal");
        renderUserBox();
        toast("تم تسجيل الدخول ✅");
        return;
      }

      // register
      if(!name) return toast("اكتب اسم للحساب");

      const rr = await fetch("/api/auth/register", {
        method:"POST",
        headers:{ "Content-Type":"application/json" },
        body: JSON.stringify({ name, email, password: pass })
      });
      const dd = await rr.json().catch(()=>({}));
      if(!rr.ok){
        $("authMsg").textContent = dd.error || "فشل التسجيل";
        return;
      }
      localStorage.setItem("tmpEmail", email);
      closeModal("authModal");
      openModal("verifyModal");
      $("vfMsg").textContent = "✅ تم إرسال كود التحقق إلى الإيميل";
    };
  }

  window.verifyAccount = async ()=>{
    const email = localStorage.getItem("tmpEmail");
    const code = ($("vfCode")?.value||"").trim();
    if(!email) return toast("رجع سجل من جديد");
    if(!code) return toast("اكتب الكود");
    $("vfMsg").textContent="...";

    const r = await fetch("/api/auth/verify",{
      method:"POST",
      headers:{ "Content-Type":"application/json" },
      body: JSON.stringify({ email, code })
    });
    const d = await r.json().catch(()=>({}));
    if(!r.ok){
      $("vfMsg").textContent = d.error || "كود خطأ";
      return;
    }

    setUser({ token:d.token, email, name:d.name||"", owner:false });
    localStorage.removeItem("tmpEmail");
    await syncMe();
    closeModal("verifyModal");
    renderUserBox();
    toast("تم تفعيل الحساب ✅");
  };

  window.resendCode = async ()=>{
    const email = localStorage.getItem("tmpEmail");
    if(!email) return toast("رجع سجل من جديد");
    $("vfMsg").textContent="جارٍ الإرسال...";
    const r = await fetch("/api/auth/resend",{
      method:"POST",
      headers:{ "Content-Type":"application/json" },
      body: JSON.stringify({ email })
    });
    const d = await r.json().catch(()=>({}));
    if(!r.ok){
      $("vfMsg").textContent = d.error || "فشل الإرسال";
      return;
    }
    $("vfMsg").textContent = "✅ تم إرسال كود جديد";
  };

  async function syncMe(){
    try{
      const r = await api("/api/auth/me");
      if(!r.ok) return;
      const d = await r.json();
      const u = getUser();
      if(!u) return;
      setUser({ token:u.token, email:d.email, name:d.name, owner:d.owner });
    }catch{}
  }
  syncMe();

  // ===== STORE STATE =====
  let productsCache = [];
  let currentCategory = "all";
  let selectedProduct = null;
  let selectedPlan = null;
  let currentOrderId = null;
  let appliedCoupon = null;

  // ===== Categories UI =====
  async function loadCategories(){
    const el = $("categories");
    if(!el) return;

    let cats = [];
    try{
      const r = await fetch("/api/store/categories");
      cats = await r.json();
    }catch{}

    const allBtn = \`<button class="catBtn \${currentCategory==="all"?"active":""}" onclick="pickCat('all')">كل المنتجات</button>\`;
    const btns = (cats||[]).map(c => \`
      <button class="catBtn \${currentCategory===c.slug?"active":""}" onclick="pickCat('\${c.slug}')">\${c.name}</button>
    \`).join("");

    el.innerHTML = allBtn + btns;
  }

  window.pickCat = async (slug)=>{
    currentCategory = slug;
    await loadCategories();
    await loadProducts();
    toggleMenu(false);
  };

  // ===== Products UI (HOME) =====
  async function loadProducts(){
    const el = $("products");
    if(!el) return;

    const url = new URL(location.href);
    const qUrl = (url.searchParams.get("q")||"").trim();
    if(qUrl && $("searchInput")) $("searchInput").value = qUrl;

    const q = qUrl || getSearchQuery();
    const r = await fetch(\`/api/store/products?category=\${encodeURIComponent(currentCategory)}&q=\${encodeURIComponent(q)}\`);
    const list = await r.json().catch(()=>[]);
    productsCache = Array.isArray(list) ? list : [];

    el.innerHTML = productsCache.map((p,i)=>{
      const img = (p.images && p.images[0]) ? p.images[0] : "";
      const stockAny = (p.plans||[]).reduce((a,pl)=>a + ((pl.keys||[]).length||0), 0);
      return \`
        <article class="card reveal" style="--d:\${i*40}ms" onclick="goProduct('\${p._id}')">
          <div class="cardImg">
            \${img ? \`<img src="\${img}" alt="img" onerror="this.style.display='none'">\` : \`<div class="ph">GLOM</div>\`}
            <div class="glow"></div>
          </div>
          <div class="cardBody">
            <div class="cardTitle">\${escapeHtml(p.title||"Product")}</div>
            <div class="cardMeta">
              <span class="tag">\${escapeHtml(p.categorySlug||"")}</span>
              <span class="tag ok">Stock: \${stockAny}</span>
            </div>
          </div>
        </article>
      \`;
    }).join("") || '<div class="empty">لا يوجد منتجات</div>';

    attachCardHover();
    animateReveal();
  }

  window.goProduct = (id)=> location.href="/product/"+id;

  function attachCardHover(){
    document.querySelectorAll(".card").forEach(card=>{
      card.addEventListener("mousemove",(e)=>{
        const r = card.getBoundingClientRect();
        const x = ((e.clientX - r.left)/r.width)*100;
        const y = ((e.clientY - r.top)/r.height)*100;
        card.style.setProperty("--mx", x+"%");
        card.style.setProperty("--my", y+"%");
      });
    });
  }

  function animateReveal(){
    const obs = new IntersectionObserver((entries)=>{
      entries.forEach(en=>{
        if(en.isIntersecting) en.target.classList.add("show");
      });
    },{threshold:.12});
    document.querySelectorAll(".reveal").forEach(x=>obs.observe(x));
  }

  function escapeHtml(s){
    return String(s||"")
      .replaceAll("&","&amp;").replaceAll("<","&lt;")
      .replaceAll(">","&gt;").replaceAll('"',"&quot;")
      .replaceAll("'","&#39;");
  }

  // ===== PRODUCT PAGE =====
  async function initProduct(pid){
    await syncMe();
    renderUserBox();
    await loadCategories();

    const r = await fetch("/api/store/product/"+pid);
    if(!r.ok){
      toast("المنتج غير موجود");
      location.href="/";
      return;
    }
    const p = await r.json();

    selectedProduct = p;
    const titleEl = $("ppTitle");
    const descEl = $("ppDesc");
    const mainShot = $("mainShot");
    const thumbs = $("thumbs");
    const planGrid = $("planGrid");
    const buyBtn = $("buyBtn");
    const ppStock = $("ppStock");
    const ppPrice = $("ppPrice");
    const ppMsg = $("ppMsg");

    titleEl.textContent = p.title || "Product";
    descEl.textContent = p.description || "";

    const imgs = (p.images||[]).filter(Boolean);
    const setMain = (url)=>{ if(url) mainShot.src=url; };
    setMain(imgs[0] || "");

    thumbs.innerHTML = imgs.map((u,i)=>\`
      <button class="thumb \${i===0?"active":""}" onclick="pickImg(\${i})">
        <img src="\${u}" onerror="this.style.display='none'">
        <span class="thumbGlow"></span>
      </button>
    \`).join("");

    window.pickImg = (i)=>{
      document.querySelectorAll(".thumb").forEach(x=>x.classList.remove("active"));
      document.querySelectorAll(".thumb")[i]?.classList.add("active");
      setMain(imgs[i]);
    };

    const plans = Array.isArray(p.plans) ? p.plans : [];
    let chosen = null;

    function renderPlans(){
      planGrid.innerHTML = plans.map((pl,idx)=>{
        const stock = (pl.keys||[]).length||0;
        const dis = stock<=0 ? "disabled" : "";
        return \`
          <button class="planCard \${chosen===idx?"active":""}" \${dis} onclick="choosePlan(\${idx})">
            <div class="pnName">\${escapeHtml(pl.name)}</div>
            <div class="pnMeta">
              <span class="pnPrice">\${Number(pl.priceUSD||0).toFixed(2)}$</span>
              <span class="pnStock \${stock>0?"ok":"bad"}">Stock: \${stock}</span>
            </div>
            <div class="planRing"></div>
          </button>
        \`;
      }).join("") || '<div class="empty">لا يوجد فترات</div>';
    }

    window.choosePlan = (idx)=>{
      chosen = idx;
      renderPlans();
      const pl = plans[idx];
      selectedPlan = { name: pl.name, priceUSD: Number(pl.priceUSD||0), stock: (pl.keys||[]).length||0 };
      ppStock.textContent = String(selectedPlan.stock);
      ppPrice.textContent = selectedPlan.priceUSD.toFixed(2);
      ppMsg.textContent = "";
    };

    renderPlans();
    if(plans.length) choosePlan(0);

    buyBtn.onclick = ()=>{
      const u = getUser();
      if(!u) return openAuth();
      if(!selectedPlan) return toast("اختر فترة");
      openCheckoutFromProduct();
    };
  }

  // ===== CHECKOUT FLOW =====
  function openCheckoutFromProduct(){
    $("coProduct").textContent = selectedProduct.title || "Product";
    const plans = Array.isArray(selectedProduct.plans) ? selectedProduct.plans : [];
    const sel = $("coPlan");
    sel.innerHTML = plans.map(pl=>{
      const stock = (pl.keys||[]).length||0;
      return \`<option value="\${escapeHtml(pl.name)}" data-price="\${Number(pl.priceUSD||0)}" data-stock="\${stock}">
        \${escapeHtml(pl.name)} — \${Number(pl.priceUSD||0).toFixed(2)}$ (Stock: \${stock})
      </option>\`;
    }).join("");

    // set selected plan to current
    const idx = plans.findIndex(x=>x.name===selectedPlan?.name);
    if(idx>=0) sel.selectedIndex = idx;

    appliedCoupon = null;
    $("coCoupon").value = "";
    $("coDiscount").textContent = "0";
    $("coMsg").textContent = "";

    updateCheckoutPlan();
    sel.onchange = ()=>{
      appliedCoupon = null;
      $("coDiscount").textContent = "0";
      updateCheckoutPlan();
    };

    openModal("checkoutModal");
  }

  function updateCheckoutPlan(){
    const sel = $("coPlan");
    const opt = sel.options[sel.selectedIndex];
    selectedPlan = {
      name: opt.value,
      priceUSD: Number(opt.getAttribute("data-price")||0),
      stock: Number(opt.getAttribute("data-stock")||0)
    };
    $("coStock").textContent = String(selectedPlan.stock);
    $("coPrice").textContent = selectedPlan.priceUSD.toFixed(2) + "$";
    $("coFinal").textContent = selectedPlan.priceUSD.toFixed(2);
  }

  window.createOrder = async ()=>{
    const u = getUser();
    if(!u) return openAuth();
    if(!selectedProduct || !selectedPlan) return toast("اختر منتج/فترة");
    if(selectedPlan.stock<=0) return toast("Out of stock");

    $("coMsg").textContent = "...";

    const couponCode = ($("coCoupon").value||"").trim();
    const r = await api("/api/store/order",{
      method:"POST",
      headers:{ "Content-Type":"application/json" },
      body: JSON.stringify({
        productId: selectedProduct._id,
        planName: selectedPlan.name,
        couponCode: couponCode || null
      })
    });

    const d = await r.json().catch(()=>({}));
    if(!r.ok){
      $("coMsg").textContent = d.error || "ORDER_FAILED";
      return;
    }

    currentOrderId = d.orderId;
    closeModal("checkoutModal");

    $("prOrder").textContent = currentOrderId;
    $("prMsg").textContent = "";
    $("prFile").value = "";
    openModal("proofModal");
  };

  window.sendProof = async ()=>{
    const u = getUser();
    if(!u) return openAuth();
    if(!currentOrderId) return toast("No order");
    const file = $("prFile").files[0];
    if(!file) return toast("ارفع صورة الإثبات");

    $("prMsg").textContent = "جارٍ الرفع...";

    const fd = new FormData();
    fd.append("proof", file);

    const r = await api("/api/store/order/"+currentOrderId+"/proof",{
      method:"POST",
      body: fd
    });
    const d = await r.json().catch(()=>({}));
    if(!r.ok){
      $("prMsg").textContent = d.error || "PROOF_FAILED";
      return;
    }

    if(d.flag==="duplicate"){
      $("prMsg").textContent = "⚠️ الإثبات مكرر/مشبوه — سيتم مراجعته يدويًا.";
    } else {
      $("prMsg").textContent = "✅ تم إرسال الإثبات — انتظر المراجعة.";
    }

    toast("تم إرسال الإثبات ✅");
    setTimeout(()=>{ closeModal("proofModal"); }, 900);
  };

  // ===== PAGE INITS =====
  window.initHome = async ()=>{
    await syncMe();
    renderUserBox();
    await loadCategories();

    const url = new URL(location.href);
    const q = url.searchParams.get("q");
    if(q && $("searchInput")) $("searchInput").value = q;

    await loadProducts();
  };

  window.initAccount = async ()=>{
    const u = getUser();
    if(!u){ openAuth(); return; }

    await syncMe();
    renderUserBox();
    await loadCategories();

    const me = await api("/api/auth/me");
    if(!me.ok){ logout(); openAuth(); return; }
    const md = await me.json();

    $("acName").textContent = md.name || "-";
    $("acEmail").textContent = md.email || "-";

    const r = await api("/api/store/my/orders");
    const list = await r.json().catch(()=>[]);
    const el = $("ordersList");

    el.innerHTML = (list||[]).map(o=>{
      const st = o.status;
      const badge = st==="approved" ? "ok" : (st==="rejected" ? "bad" : "wait");
      return \`
        <div class="orderRow">
          <div class="orderLeft">
            <div class="oTitle">\${escapeHtml(o.productTitle||"")}</div>
            <div class="oMeta">
              <span class="tag">\${escapeHtml(o.planName||"")}</span>
              <span class="tag">\${Number(o.finalUSD||0).toFixed(2)}$</span>
              \${o.couponCode ? \`<span class="tag purple">Coupon: \${escapeHtml(o.couponCode)}</span>\` : ""}
            </div>
          </div>
          <div class="orderRight">
            <span class="status \${badge}">\${st}</span>
            \${st==="approved" ? '<div class="small">تم إرسال المفتاح بالإيميل ✅</div>' : '<div class="small">تابع حالة الطلب</div>'}
          </div>
        </div>
      \`;
    }).join("") || '<div class="empty">لا يوجد طلبات</div>';
  };

  // ===== DASHBOARD =====
  function dashEnsureOwner(u){
    if(!u?.owner){
      toast("Owner only");
      location.href="/";
      return false;
    }
    return true;
  }

  window.initDashboard = async ()=>{
    const u = getUser();
    if(!u){ openAuth(); return; }

    await syncMe();
    const me = await api("/api/auth/me");
    if(!me.ok){ logout(); openAuth(); return; }
    const md = await me.json();
    setUser({ token:getUser().token, email:md.email, name:md.name, owner:md.owner });

    renderUserBox();
    await loadCategories();

    if(!dashEnsureOwner(getUser())) return;

    document.querySelectorAll(".tabBtn").forEach(btn=>{
      btn.onclick = ()=>{
        document.querySelectorAll(".tabBtn").forEach(x=>x.classList.remove("active"));
        btn.classList.add("active");
        const tab = btn.getAttribute("data-tab");
        document.querySelectorAll(".tabPane").forEach(p=>p.classList.remove("show"));
        $("tab-"+tab).classList.add("show");
      };
    });

    await dashRefreshOverview();
    await dashRefreshProducts();
    await dashRefreshCategories();
    await dashRefreshCoupons();
    await dashRefreshOrders();
  };

  window.dashRefreshOverview = async ()=>{
    const r = await api("/api/admin/overview");
    const d = await r.json().catch(()=>({}));
    const el = $("statGrid");
    el.innerHTML = \`
      <div class="stat"><div class="stT">Total Orders</div><div class="stN">\${d.total||0}</div></div>
      <div class="stat ok"><div class="stT">Approved</div><div class="stN">\${d.approved||0}</div></div>
      <div class="stat wait"><div class="stT">Pending Review</div><div class="stN">\${d.pending||0}</div></div>
      <div class="stat"><div class="stT">Pending Proof</div><div class="stN">\${d.pendingProof||0}</div></div>
      <div class="stat bad"><div class="stT">Rejected</div><div class="stN">\${d.rejected||0}</div></div>
      <div class="stat purple"><div class="stT">Revenue</div><div class="stN">\${Number(d.revenueUSD||0).toFixed(2)}$</div></div>
    \`;
  };

  window.dashRefreshProducts = async ()=>{
    const r = await api("/api/admin/products");
    const list = await r.json().catch(()=>[]);
    const cats = await (await api("/api/admin/categories")).json().catch(()=>[]);
    const el = $("dashProducts");

    el.innerHTML = (list||[]).map(p=>{
      const img = (p.images && p.images[0]) ? p.images[0] : "";
      const plans = (p.plans||[]);
      return \`
        <div class="rowCard">
          <div class="rowLeft">
            <div class="miniImg">\${img ? \`<img src="\${img}" onerror="this.style.display='none'">\` : "<span>G</span>"}</div>
            <div>
              <div class="rowTitle">\${escapeHtml(p.title||"")}</div>
              <div class="rowMeta">
                <span class="tag">\${escapeHtml(p.categorySlug||"-")}</span>
                <span class="tag \${p.active?"ok":"bad"}">\${p.active?"Active":"Hidden"}</span>
                <span class="tag purple">Plans: \${plans.length}</span>
              </div>
            </div>
          </div>
          <div class="rowActions">
            <button class="btn ghost mini" onclick="dashEditProduct('\${p._id}')">Edit</button>
            <button class="btn ghost mini" onclick="dashManagePlans('\${p._id}')">Plans/Keys</button>
            <button class="btn ghost mini" onclick="dashUploadImages('\${p._id}')">Images</button>
            <button class="btn danger mini" onclick="dashDeleteProduct('\${p._id}')">Delete</button>
          </div>
        </div>
      \`;
    }).join("") || '<div class="empty">No products</div>';

    window.__DASH_CATS__ = cats || [];
    window.__DASH_PRODS__ = list || [];
  };

  window.dashOpenCreateProduct = ()=>{
    const cats = window.__DASH_CATS__ || [];
    const options = ['<option value="">بدون</option>'].concat(cats.map(c=>\`<option value="\${c.slug}">\${c.name}</option>\`)).join("");
    $("dmTitle").textContent = "Create Product";
    $("dmBody").innerHTML = \`
      <input class="inp" id="pTitle" placeholder="Title" />
      <textarea class="inp ta" id="pDesc" placeholder="Description"></textarea>
      <select class="sel" id="pCat">\${options}</select>
      <button class="btn" onclick="dashCreateProduct()">Create</button>
    \`;
    $("dmMsg").textContent = "";
    openModal("dashModal");
  };

  window.dashCreateProduct = async ()=>{
    const title = ($("pTitle").value||"").trim();
    const description = ($("pDesc").value||"").trim();
    const categorySlug = ($("pCat").value||"").trim();
    if(!title) return toast("Title required");
    const r = await api("/api/admin/products",{ method:"POST", headers:{ "Content-Type":"application/json" }, body: JSON.stringify({ title, description, categorySlug }) });
    if(!r.ok) return toast("Create failed");
    closeModal("dashModal");
    await dashRefreshProducts();
    toast("Created ✅");
  };

  window.dashEditProduct = (id)=>{
    const p = (window.__DASH_PRODS__||[]).find(x=>x._id===id);
    if(!p) return;
    const cats = window.__DASH_CATS__ || [];
    const options = ['<option value="">بدون</option>'].concat(cats.map(c=>\`<option value="\${c.slug}">\${c.name}</option>\`)).join("");
    $("dmTitle").textContent = "Edit Product";
    $("dmBody").innerHTML = \`
      <input class="inp" id="epTitle" placeholder="Title" value="\${escapeHtml(p.title||"")}" />
      <textarea class="inp ta" id="epDesc" placeholder="Description">\${escapeHtml(p.description||"")}</textarea>
      <select class="sel" id="epCat">\${options}</select>
      <div class="row2">
        <label class="chk"><input type="checkbox" id="epActive" \${p.active?"checked":""}/> Active</label>
      </div>
      <button class="btn" onclick="dashSaveProduct('\${id}')">Save</button>
    \`;
    setTimeout(()=>{ $("epCat").value = p.categorySlug||""; }, 0);
    $("dmMsg").textContent = "";
    openModal("dashModal");
  };

  window.dashSaveProduct = async (id)=>{
    const title = ($("epTitle").value||"").trim();
    const description = ($("epDesc").value||"").trim();
    const categorySlug = ($("epCat").value||"").trim();
    const active = $("epActive").checked;
    const r = await api("/api/admin/products/"+id,{ method:"PUT", headers:{ "Content-Type":"application/json" }, body: JSON.stringify({ title, description, categorySlug, active }) });
    if(!r.ok) return toast("Save failed");
    closeModal("dashModal");
    await dashRefreshProducts();
    toast("Saved ✅");
  };

  window.dashDeleteProduct = async (id)=>{
    if(!confirm("Delete product?")) return;
    const r = await api("/api/admin/products/"+id,{ method:"DELETE" });
    if(!r.ok) return toast("Delete failed");
    await dashRefreshProducts();
    toast("Deleted ✅");
  };

  window.dashUploadImages = (id)=>{
    $("dmTitle").textContent = "Upload Images";
    $("dmBody").innerHTML = \`
      <div class="small">ارفع صور (حتى 6)</div>
      <input id="imgFiles" type="file" accept="image/*" multiple class="fileInp" />
      <button class="btn" onclick="dashDoUploadImages('\${id}')">Upload</button>
    \`;
    $("dmMsg").textContent = "";
    openModal("dashModal");
  };

  window.dashDoUploadImages = async (id)=>{
    const files = $("imgFiles").files;
    if(!files || !files.length) return toast("Choose images");
    const fd = new FormData();
    for(const f of files) fd.append("images", f);
    const r = await api("/api/admin/products/"+id+"/images",{ method:"POST", body: fd });
    if(!r.ok) return toast("Upload failed");
    closeModal("dashModal");
    await dashRefreshProducts();
    toast("Uploaded ✅");
  };

  window.dashManagePlans = (id)=>{
    const p = (window.__DASH_PRODS__||[]).find(x=>x._id===id);
    if(!p) return;

    const plans = p.plans||[];
    $("dmTitle").textContent = "Plans / Keys";
    $("dmBody").innerHTML = \`
      <div class="cardx" style="margin-bottom:12px">
        <div class="cardxHead">Add Plan</div>
        <input class="inp" id="plName" placeholder="Plan name (e.g. 1 Day)" />
        <input class="inp" id="plPrice" placeholder="Price USD (e.g. 1.5)" />
        <button class="btn" onclick="dashAddPlan('\${id}')">Add</button>
      </div>

      <div class="cardx">
        <div class="cardxHead">Existing Plans</div>
        <div id="planList">\${plans.map(pl=>{
          const stock = (pl.keys||[]).length||0;
          return \`
            <div class="planRow">
              <div>
                <b>\${escapeHtml(pl.name)}</b>
                <div class="small">Price: \${Number(pl.priceUSD||0).toFixed(2)}$ • Stock: \${stock}</div>
              </div>
              <div class="rowActions">
                <button class="btn ghost mini" onclick="dashOpenKeys('\${id}','\${escapeHtml(pl.name)}')">Add Keys</button>
                <button class="btn danger mini" onclick="dashDelPlan('\${id}','\${escapeHtml(pl.name)}')">Delete</button>
              </div>
            </div>
          \`;
        }).join("") || '<div class="empty">No plans</div>'}</div>
      </div>
    \`;
    openModal("dashModal");
  };

  window.dashAddPlan = async (id)=>{
    const name = ($("plName").value||"").trim();
    const priceUSD = Number(($("plPrice").value||"0").trim());
    if(!name) return toast("Plan name required");
    const r = await api("/api/admin/products/"+id+"/plans",{ method:"POST", headers:{ "Content-Type":"application/json" }, body: JSON.stringify({ name, priceUSD }) });
    if(!r.ok) return toast("Add plan failed");
    await dashRefreshProducts();
    closeModal("dashModal");
    toast("Plan added ✅");
  };

  window.dashDelPlan = async (id, planName)=>{
    if(!confirm("Delete plan?")) return;
    const r = await api("/api/admin/products/"+id+"/plans",{ method:"DELETE", headers:{ "Content-Type":"application/json" }, body: JSON.stringify({ planName }) });
    if(!r.ok) return toast("Delete plan failed");
    await dashRefreshProducts();
    closeModal("dashModal");
    toast("Plan deleted ✅");
  };

  window.dashOpenKeys = (id, planName)=>{
    $("dmTitle").textContent = "Add Keys";
    $("dmBody").innerHTML = \`
      <div class="small">حط كل مفتاح بسطر</div>
      <div class="tag purple">Plan: \${escapeHtml(planName)}</div>
      <textarea class="inp ta" id="keysBox" placeholder="KEY1\\nKEY2\\nKEY3"></textarea>
      <button class="btn" onclick="dashAddKeys('\${id}','\${escapeHtml(planName)}')">Save Keys</button>
    \`;
  };

  window.dashAddKeys = async (id, planName)=>{
    const keys = ($("keysBox").value||"").trim();
    if(!keys) return toast("No keys");
    const r = await api("/api/admin/products/"+id+"/keys",{ method:"POST", headers:{ "Content-Type":"application/json" }, body: JSON.stringify({ planName, keys }) });
    if(!r.ok) return toast("Add keys failed");
    closeModal("dashModal");
    await dashRefreshProducts();
    toast("Keys added ✅");
  };

  window.dashRefreshCategories = async ()=>{
    const r = await api("/api/admin/categories");
    const list = await r.json().catch(()=>[]);
    const el = $("dashCategories");
    el.innerHTML = (list||[]).map(c=>\`
      <div class="rowCard">
        <div class="rowLeft">
          <div>
            <div class="rowTitle">\${escapeHtml(c.name||"")}</div>
            <div class="rowMeta">
              <span class="tag purple">\${escapeHtml(c.slug||"")}</span>
              <span class="tag">Order: \${c.order||0}</span>
            </div>
          </div>
        </div>
        <div class="rowActions">
          <button class="btn danger mini" onclick="dashDeleteCategory('\${c._id}')">Delete</button>
        </div>
      </div>
    \`).join("") || '<div class="empty">No categories</div>';

    window.__DASH_CATS__ = list || [];
  };

  window.dashOpenCreateCategory = ()=>{
    $("dmTitle").textContent = "Create Category";
    $("dmBody").innerHTML = \`
      <input class="inp" id="cName" placeholder="Name" />
      <input class="inp" id="cSlug" placeholder="Slug (optional)" />
      <input class="inp" id="cOrder" placeholder="Order (0..)" />
      <button class="btn" onclick="dashCreateCategory()">Create</button>
    \`;
    openModal("dashModal");
  };

  window.dashCreateCategory = async ()=>{
    const name = ($("cName").value||"").trim();
    const slug = ($("cSlug").value||"").trim();
    const order = Number(($("cOrder").value||"0").trim());
    const r = await api("/api/admin/categories",{ method:"POST", headers:{ "Content-Type":"application/json" }, body: JSON.stringify({ name, slug, order }) });
    if(!r.ok) return toast("Create category failed");
    closeModal("dashModal");
    await dashRefreshCategories();
    await dashRefreshProducts();
    toast("Created ✅");
  };

  window.dashDeleteCategory = async (id)=>{
    if(!confirm("Delete category?")) return;
    const r = await api("/api/admin/categories/"+id,{ method:"DELETE" });
    if(!r.ok) return toast("Delete failed");
    await dashRefreshCategories();
    toast("Deleted ✅");
  };

  window.dashRefreshCoupons = async ()=>{
    const r = await api("/api/admin/coupons");
    const list = await r.json().catch(()=>[]);
    const el = $("dashCoupons");
    el.innerHTML = (list||[]).map(c=>{
      const exp = c.expiresAt ? new Date(c.expiresAt).toLocaleString() : "No expiry";
      return \`
        <div class="rowCard">
          <div class="rowLeft">
            <div>
              <div class="rowTitle">\${escapeHtml(c.code||"")}</div>
              <div class="rowMeta">
                <span class="tag purple">\${escapeHtml(c.type||"")}</span>
                <span class="tag">Value: \${c.value}</span>
                <span class="tag">\${exp}</span>
                <span class="tag \${c.active?"ok":"bad"}">\${c.active?"Active":"Off"}</span>
              </div>
            </div>
          </div>
          <div class="rowActions">
            <button class="btn ghost mini" onclick="dashToggleCoupon('\${c._id}', \${c.active?0:1})">\${c.active?"Disable":"Enable"}</button>
            <button class="btn danger mini" onclick="dashDeleteCoupon('\${c._id}')">Delete</button>
          </div>
        </div>
      \`;
    }).join("") || '<div class="empty">No coupons</div>';
  };

  window.dashOpenCreateCoupon = ()=>{
    $("dmTitle").textContent = "Create Coupon";
    $("dmBody").innerHTML = \`
      <input class="inp" id="cpCode" placeholder="CODE (e.g. GLOM10)" />
      <select class="sel" id="cpType">
        <option value="percent">percent</option>
        <option value="amount">amount</option>
      </select>
      <input class="inp" id="cpValue" placeholder="Value (10 or 1.5)" />
      <input class="inp" id="cpExp" placeholder="ExpiresAt (optional) e.g. 2026-01-01" />
      <button class="btn" onclick="dashCreateCoupon()">Create</button>
    \`;
    openModal("dashModal");
  };

  window.dashCreateCoupon = async ()=>{
    const code = ($("cpCode").value||"").trim();
    const type = ($("cpType").value||"percent").trim();
    const value = Number(($("cpValue").value||"0").trim());
    const expiresAt = ($("cpExp").value||"").trim();
    const r = await api("/api/admin/coupons",{ method:"POST", headers:{ "Content-Type":"application/json" }, body: JSON.stringify({ code, type, value, expiresAt: expiresAt || null }) });
    if(!r.ok) return toast("Create coupon failed");
    closeModal("dashModal");
    await dashRefreshCoupons();
    toast("Created ✅");
  };

  window.dashToggleCoupon = async (id, active)=>{
    const r = await api("/api/admin/coupons/"+id,{ method:"PUT", headers:{ "Content-Type":"application/json" }, body: JSON.stringify({ active: !!active }) });
    if(!r.ok) return toast("Toggle failed");
    await dashRefreshCoupons();
  };

  window.dashDeleteCoupon = async (id)=>{
    if(!confirm("Delete coupon?")) return;
    const r = await api("/api/admin/coupons/"+id,{ method:"DELETE" });
    if(!r.ok) return toast("Delete failed");
    await dashRefreshCoupons();
    toast("Deleted ✅");
  };

  window.dashRefreshOrders = async ()=>{
    const r = await api("/api/admin/orders");
    const list = await r.json().catch(()=>[]);
    const el = $("dashOrders");

    el.innerHTML = (list||[]).map(o=>{
      const st = o.status;
      const badge = st==="approved" ? "ok" : (st==="rejected" ? "bad" : (st==="pending_review" ? "wait" : ""));
      const proof = o.proofPath ? \`<a class="link" href="\${o.proofPath}" target="_blank">فتح الإثبات</a>\` : '<span class="small">No proof</span>';
      const note = o.proofNote ? \`<span class="tag bad">⚠ \${escapeHtml(o.proofNote)}</span>\` : "";
      return \`
        <div class="rowCard">
          <div class="rowLeft">
            <div>
              <div class="rowTitle">\${escapeHtml(o.productTitle||"")} <span class="tag purple">\${escapeHtml(o.planName||"")}</span></div>
              <div class="rowMeta">
                <span class="tag">\${Number(o.finalUSD||0).toFixed(2)}$</span>
                \${o.couponCode ? \`<span class="tag purple">Coupon: \${escapeHtml(o.couponCode)}</span>\` : ""}
                <span class="status \${badge}">\${st}</span>
                \${note}
              </div>
              <div class="small">Order: \${o._id} • Email: \${escapeHtml(o.email||"")}</div>
              <div class="small">\${proof}</div>
            </div>
          </div>
          <div class="rowActions">
            \${st==="pending_review" ? \`
              <button class="btn mini" onclick="dashApproveOrder('\${o._id}')">Approve + Send Key</button>
              <button class="btn danger mini" onclick="dashRejectOrder('\${o._id}')">Reject</button>
            \` : ""}
          </div>
        </div>
      \`;
    }).join("") || '<div class="empty">No orders</div>';
  };

  window.dashApproveOrder = async (id)=>{
    if(!confirm("Approve? This will send key by email")) return;
    const r = await api("/api/admin/orders/"+id+"/approve",{ method:"POST" });
    const d = await r.json().catch(()=>({}));
    if(!r.ok) return toast(d.error || "Approve failed");
    toast("Approved ✅ Key sent");
    await dashRefreshOrders();
    await dashRefreshProducts();
    await dashRefreshOverview();
  };

  window.dashRejectOrder = async (id)=>{
    if(!confirm("Reject?")) return;
    const r = await api("/api/admin/orders/"+id+"/reject",{ method:"POST" });
    if(!r.ok) return toast("Reject failed");
    toast("Rejected ✅");
    await dashRefreshOrders();
    await dashRefreshOverview();
  };
  `;
}

/* =========================
   START
========================= */
const PORT = process.env.PORT || 10000;
app.listen(PORT, () => console.log("🚀 GLOM Store running on", PORT));
