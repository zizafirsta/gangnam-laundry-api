const express = require("express");
const cors = require("cors");
const bcrypt = require("bcryptjs");
const jwt = require("jsonwebtoken");
require("dotenv").config();

const app = express();
app.use(cors());
app.use(express.json());

const JWT_SECRET = process.env.JWT_SECRET || "gangnamsecret";

// --- In-memory "database" sederhana ---
let users = []; // {id, name, email, passwordHash}
let orders = []; // {id, userId, items, total_price, status, createdAt}
let nextUserId = 1;
let nextOrderId = 1;

// --- Daftar layanan ---
const services = [
  { id: 1, name: "Gangnam Express", price: 25000, description: "Cuci + Setrika kilat 4 jam", duration: "4 jam" },
  { id: 2, name: "Premium Setrika", price: 15000, description: "Setrika rapi untuk pakaian sehari-hari", duration: "1 jam" },
  { id: 3, name: "Cuci Kering Elegan", price: 20000, description: "Cuci kering untuk pakaian formal & jas", duration: "6 jam" },
  { id: 4, name: "Wash & Fold", price: 18000, description: "Cuci basah + lipat rapi, cocok untuk kaos & celana", duration: "5 jam" },
  { id: 5, name: "Deluxe Blanket Care", price: 40000, description: "Cuci & pengeringan selimut dengan treatment khusus", duration: "8 jam" },
  { id: 6, name: "Carpet Refresh", price: 45000, description: "Cuci & pengharum karpet dengan aroma segar", duration: "8 jam" },
  { id: 7, name: "Jeans Revival", price: 15000, description: "Cuci khusus denim agar warna tetap cerah", duration: "5 jam" },
  { id: 8, name: "Jas & Blazer Care", price: 30000, description: "Dry clean jas/blazer profesional", duration: "6 jam" },
  { id: 9, name: "Kids & Baby Care", price: 18000, description: "Cuci & setrika pakaian anak dengan aman", duration: "4 jam" },
  { id: 10, name: "Sofa & Cushion Refresh", price: 50000, description: "Cuci & pengharum sofa, kursi, dan bantal dekorasi", duration: "10 jam" },
];

// --- Middleware autentikasi ---
function authMiddleware(req, res, next) {
  const auth = req.headers.authorization;
  if (!auth) return res.status(401).json({ msg: "Token missing" });
  const token = auth.split(" ")[1];
  try {
    const user = jwt.verify(token, JWT_SECRET);
    req.user = user;
    next();
  } catch {
    res.status(401).json({ msg: "Invalid token" });
  }
}

// --- Endpoint dasar ---
app.get("/", (req, res) => {
  res.send("👕 Welcome to Gangnam Laundry API – running on Railway!");
});

// --- Layanan ---
app.get("/services", (req, res) => {
  res.json(services);
});

// --- Auth ---
app.post("/auth/register", async (req, res) => {
  const { name, email, password } = req.body;
  if (!name || !email || !password)
    return res.status(400).json({ msg: "All fields required" });

  if (users.find(u => u.email === email))
    return res.status(400).json({ msg: "Email already exists" });

  const passwordHash = await bcrypt.hash(password, 10);
  const user = { id: nextUserId++, name, email, passwordHash };
  users.push(user);
  res.json({ id: user.id, name: user.name, email: user.email });
});

app.post("/auth/login", async (req, res) => {
  const { email, password } = req.body;
  const user = users.find(u => u.email === email);
  if (!user) return res.status(400).json({ msg: "Invalid credentials" });
  const match = await bcrypt.compare(password, user.passwordHash);
  if (!match) return res.status(400).json({ msg: "Invalid credentials" });
  const token = jwt.sign(
    { id: user.id, name: user.name, email: user.email },
    JWT_SECRET,
    { expiresIn: "7d" }
  );
  res.json({ token });
});

// --- Orders ---
app.post("/orders", authMiddleware, (req, res) => {
  const { items } = req.body; // items = [{serviceId, qty}]
  if (!items || !Array.isArray(items) || items.length === 0)
    return res.status(400).json({ msg: "Items required" });

  let total_price = 0;
  const orderItems = items.map(i => {
    const service = services.find(s => s.id === i.serviceId);
    if (!service) throw new Error(`Service ID ${i.serviceId} not found`);
    const price = service.price * i.qty;
    total_price += price;
    return { serviceId: service.id, name: service.name, qty: i.qty, price };
  });

  const order = {
    id: nextOrderId++,
    userId: req.user.id,
    items: orderItems,
    total_price,
    status: "received",
    createdAt: new Date()
  };
  orders.push(order);
  res.status(201).json(order);
});

app.get("/orders/:id", authMiddleware, (req, res) => {
  const order = orders.find(o => o.id === parseInt(req.params.id));
  if (!order) return res.status(404).json({ msg: "Order not found" });
  if (order.userId !== req.user.id) return res.status(403).json({ msg: "Forbidden" });
  res.json(order);
});

// --- Jalankan server ---
const PORT = process.env.PORT || 3000;
app.listen(PORT, "0.0.0.0", () => console.log(`🚀 Server running on port ${PORT}`));
