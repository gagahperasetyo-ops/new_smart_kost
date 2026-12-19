import 'dotenv/config';
import express from 'express';
import cors from 'cors';
import bcrypt from 'bcrypt';
import jwt from 'jsonwebtoken';
import pg from 'pg';
import path from 'path';
import { fileURLToPath } from 'url';

const { Pool } = pg;
const app = express();
const __dirname = path.dirname(fileURLToPath(import.meta.url));

const pool = new Pool({
  connectionString: process.env.DATABASE_URL,
  ssl:
    process.env.NODE_ENV === 'production'
      ? { rejectUnauthorized: false }
      : false,
});

app.use(cors());
app.use(express.json({ limit: '5mb' }));
app.use(express.static(path.join(__dirname, 'public')));

const JWT_SECRET = process.env.JWT_SECRET || 'ganti-secret-di-railway';

// Middleware verifikasi token
function auth(req, res, next) {
  const header = req.headers.authorization || '';
  const token = header.startsWith('Bearer ') ? header.slice(7) : null;
  if (!token) return res.status(401).json({ message: 'Unauthorized' });
  try {
    req.user = jwt.verify(token, JWT_SECRET);
    next();
  } catch {
    res.status(401).json({ message: 'Token tidak valid' });
  }
}

function adminOnly(req, res, next) {
  if (req.user.role !== 'admin')
    return res.status(403).json({ message: 'Khusus admin' });
  next();
}

// Helper auto-billing untuk periode aktif
async function runAutoBilling(client) {
  const {
    rows: [s],
  } = await client.query('SELECT * FROM settings WHERE id = 1');
  if (!s || !s.auto_billing) return 0;

  const dueDate = `${s.active_period}-${String(s.due_day).padStart(2, '0')}`;
  const res = await client.query(
    `INSERT INTO bills (user_id, period, amount, due_date, status)
     SELECT u.id, $1, $2, $3::date, 'Belum Bayar'
     FROM users u
     WHERE u.role = 'user'
       AND NOT EXISTS (
         SELECT 1 FROM bills b WHERE b.user_id = u.id AND b.period = $1
       )`,
    [s.active_period, s.monthly_rent, dueDate],
  );
  return res.rowCount;
}

// Seed admin awal jika belum ada (pakai env di Railway)
async function ensureAdminSeed() {
  const email = (
    process.env.ADMIN_EMAIL || 'admin@smartkost.com'
  ).toLowerCase();
  const pass = process.env.ADMIN_PASSWORD || 'admin123';
  const { rows } = await pool.query('SELECT id FROM users WHERE email = $1', [
    email,
  ]);
  if (rows.length === 0) {
    const hash = await bcrypt.hash(pass, 10);
    await pool.query(
      `INSERT INTO users (name, email, password_hash, role, room, nim)
       VALUES ('Admin Smart Kost', $1, $2, 'admin', '-', '-')`,
      [email, hash],
    );
  }
}

// Register user mandiri
app.post('/api/register', async (req, res) => {
  const { name, email, password, room, nim } = req.body;
  if (!name || !email || !password) {
    return res
      .status(400)
      .json({ message: 'Nama, email, dan password wajib diisi' });
  }

  const client = await pool.connect();
  try {
    await client.query('BEGIN');
    const hash = await bcrypt.hash(password, 10);
    const {
      rows: [user],
    } = await client.query(
      `INSERT INTO users (name, email, password_hash, role, room, nim)
       VALUES ($1, $2, $3, 'user', $4, $5)
       RETURNING id, name, email, role, room, nim`,
      [name.trim(), email.trim().toLowerCase(), hash, room || '-', nim || '-'],
    );

    const {
      rows: [s],
    } = await client.query('SELECT * FROM settings WHERE id = 1');
    const dueDate = `${s.active_period}-${String(s.due_day).padStart(2, '0')}`;
    await client.query(
      `INSERT INTO bills (user_id, period, amount, due_date, status)
       VALUES ($1, $2, $3, $4::date, 'Belum Bayar')`,
      [user.id, s.active_period, s.monthly_rent, dueDate],
    );

    await client.query('COMMIT');
    const token = jwt.sign({ id: user.id, role: user.role }, JWT_SECRET, {
      expiresIn: '7d',
    });
    res.status(201).json({ token, user });
  } catch (err) {
    await client.query('ROLLBACK');
    if (err.code === '23505')
      return res.status(409).json({ message: 'Email sudah terdaftar' });
    res.status(500).json({ message: 'Gagal mendaftar' });
  } finally {
    client.release();
  }
});

// Login (user & admin)
app.post('/api/login', async (req, res) => {
  const { identity, password } = req.body;
  const key = (identity || '').trim().toLowerCase();

  const {
    rows: [user],
  } = await pool.query(
    `SELECT * FROM users WHERE LOWER(email) = $1 OR LOWER(name) = $1 LIMIT 1`,
    [key],
  );
  if (!user) return res.status(401).json({ message: 'Kredensial tidak valid' });

  const ok = await bcrypt.compare(password, user.password_hash);
  if (!ok) return res.status(401).json({ message: 'Kredensial tidak valid' });

  const token = jwt.sign({ id: user.id, role: user.role }, JWT_SECRET, {
    expiresIn: '7d',
  });
  res.json({
    token,
    user: {
      id: user.id,
      name: user.name,
      email: user.email,
      role: user.role,
      room: user.room,
      nim: user.nim,
    },
  });
});

// Data dashboard user
app.get('/api/me/bills', auth, async (req, res) => {
  const {
    rows: [settings],
  } = await pool.query('SELECT * FROM settings WHERE id = 1');
  const { rows: bills } = await pool.query(
    'SELECT * FROM bills WHERE user_id = $1 ORDER BY period DESC',
    [req.user.id],
  );
  res.json({ settings, bills });
});

// Kirim bukti transfer
app.post('/api/bills/:id/proof', auth, async (req, res) => {
  const { proofUrl } = req.body;
  const { rowCount } = await pool.query(
    `UPDATE bills
     SET proof_url = $1, status = 'Proses', updated_at = CURRENT_TIMESTAMP
     WHERE id = $2 AND user_id = $3`,
    [proofUrl, req.params.id, req.user.id],
  );
  if (!rowCount)
    return res.status(404).json({ message: 'Tagihan tidak ditemukan' });
  res.json({ ok: true });
});

// Admin: daftar penghuni + tagihan periode aktif
app.get('/api/admin/overview', auth, adminOnly, async (req, res) => {
  const {
    rows: [settings],
  } = await pool.query('SELECT * FROM settings WHERE id = 1');
  const { rows } = await pool.query(
    `SELECT u.id, u.name, u.email, u.room, u.nim,
            b.id AS bill_id, b.period, b.amount, b.due_date, b.status, b.proof_url
     FROM users u
     LEFT JOIN bills b ON b.user_id = u.id AND b.period = $1
     WHERE u.role = 'user'
     ORDER BY u.room ASC, u.name ASC`,
    [settings.active_period],
  );
  res.json({ settings, residents: rows });
});

// Admin: verifikasi status tagihan
app.patch('/api/admin/bills/:id/status', auth, adminOnly, async (req, res) => {
  const { status } = req.body;
  if (!['Belum Bayar', 'Proses', 'Lunas'].includes(status)) {
    return res.status(400).json({ message: 'Status tidak valid' });
  }
  await pool.query(
    'UPDATE bills SET status = $1, updated_at = CURRENT_TIMESTAMP WHERE id = $2',
    [status, req.params.id],
  );
  res.json({ ok: true });
});

// Admin: terbitkan tagihan bulan depan + update pengaturan
app.post('/api/admin/next-month', auth, adminOnly, async (req, res) => {
  const client = await pool.connect();
  try {
    await client.query('BEGIN');
    const {
      rows: [s],
    } = await client.query('SELECT * FROM settings WHERE id = 1');
    let [y, m] = s.active_period.split('-').map(Number);
    m++;
    if (m > 12) {
      m = 1;
      y++;
    }
    const nextPeriod = `${y}-${String(m).padStart(2, '0')}`;

    await client.query('UPDATE settings SET active_period = $1 WHERE id = 1', [
      nextPeriod,
    ]);
    const added = await runAutoBilling(client);
    await client.query('COMMIT');
    res.json({ activePeriod: nextPeriod, added });
  } catch (err) {
    await client.query('ROLLBACK');
    res.status(500).json({ message: 'Gagal menerbitkan tagihan bulan depan' });
  } finally {
    client.release();
  }
});

const PORT = process.env.PORT || 3000;
ensureAdminSeed()
  .then(() =>
    app.listen(PORT, '0.0.0.0', () =>
      console.log(`Smart Kost jalan di port ${PORT}`),
    ),
  )
  .catch((err) => {
    console.error('Gagal start:', err);
    process.exit(1);
  });
