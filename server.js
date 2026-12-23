const express = require("express");
const { Pool } = require("pg");
const bcrypt = require("bcryptjs");
const jwt = require("jsonwebtoken");
const helmet = require("helmet");
const rateLimit = require("express-rate-limit");

const app = express();

app.use(helmet());
app.use(express.json({ limit: "10kb" }));

app.use((req, res, next) => {
  res.setHeader("Access-Control-Allow-Origin", "*");
  res.setHeader("Access-Control-Allow-Headers", "Content-Type, Authorization");
  res.setHeader("Access-Control-Allow-Methods", "GET, POST, OPTIONS");
  if (req.method === "OPTIONS") return res.sendStatus(204);
  next();
});

const pool = new Pool({
  connectionString: process.env.DATABASE_URL,
  ssl: process.env.DATABASE_URL
    ? { rejectUnauthorized: false }
    : false
});

const JWT_SECRET = process.env.JWT_SECRET;

if (!JWT_SECRET || !process.env.DATABASE_URL) {
  console.error("DATABASE_URL and JWT_SECRET must be configured.");
}

const limiter = rateLimit({
  windowMs: 15 * 60 * 1000,
  limit: 10
});

async function setupDatabase() {
  await pool.query(`
    CREATE TABLE IF NOT EXISTS users (
      id SERIAL PRIMARY KEY,
      phone VARCHAR(20) UNIQUE NOT NULL,
      password_hash TEXT NOT NULL,
      created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP
    )
  `);
}

app.get("/", (req, res) => {
  res.json({ message: "OLDENCASINO API is running" });
});

app.post("/api/register", limiter, async (req, res) => {
  try {
    const { phone, password } = req.body;

    if (
      typeof phone !== "string" ||
      !/^01[3-9][0-9]{8}$/.test(phone) ||
      typeof password !== "string" ||
      password.length < 8 ||
      password.length > 72
    ) {
      return res.status(400).json({
        message: "Valid Bangladesh number and password of 8-72 characters required."
      });
    }

    const passwordHash = await bcrypt.hash(password, 12);

    await pool.query(
      "INSERT INTO users (phone, password_hash) VALUES ($1, $2)",
      [phone, passwordHash]
    );

    res.status(201).json({ message: "Account created successfully" });
  } catch (error) {
    if (error.code === "23505") {
      return res.status(409).json({ message: "Phone number already registered" });
    }
    console.error("Registration error:", error.message);
    res.status(500).json({ message: "Server error" });
  }
});

app.post("/api/login", limiter, async (req, res) => {
  try {
    const { phone, password } = req.body;

    if (typeof phone !== "string" || typeof password !== "string") {
      return res.status(400).json({ message: "Phone and password required" });
    }

    const result = await pool.query(
      "SELECT id, phone, password_hash FROM users WHERE phone = $1",
      [phone]
    );

    if (
      result.rows.length === 0 ||
      !(await bcrypt.compare(password, result.rows[0].password_hash))
    ) {
      return res.status(401).json({ message: "Invalid phone or password" });
    }

    const token = jwt.sign(
      { userId: result.rows[0].id },
      JWT_SECRET,
      { expiresIn: "1h" }
    );

    res.json({ message: "Login successful", token });
  } catch (error) {
    console.error("Login error:", error.message);
    res.status(500).json({ message: "Server error" });
  }
});

const PORT = process.env.PORT || 3000;

setupDatabase()
  .then(() => {
    app.listen(PORT, () => {
      console.log(`OLDENCASINO API listening on port ${PORT}`);
    });
  })
  .catch((error) => {
    console.error("Database setup failed:", error.message);
    process.exit(1);
  });