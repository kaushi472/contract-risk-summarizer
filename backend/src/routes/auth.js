import { Router } from 'express';
import bcrypt from 'bcryptjs';
import jwt from 'jsonwebtoken';
import { pool } from '../db/pool.js';

const router = Router();

router.post('/register', async (req, res) => {
  const email = String(req.body?.email || '').trim().toLowerCase();
  const password = String(req.body?.password || '');

  if (!email || password.length < 6) {
    return res.status(400).json({ error: 'Valid email and 6+ char password required' });
  }

  try {
    const [existing] = await pool.query('SELECT id FROM users WHERE email = ?', [email]);
    if (existing.length > 0) {
      return res.status(409).json({ error: 'Email already registered' });
    }

    const passwordHash = await bcrypt.hash(password, 10);
    const [result] = await pool.query(
      'INSERT INTO users (email, password_hash) VALUES (?, ?)',
      [email, passwordHash]
    );

    const secret = process.env.JWT_SECRET || 'dev_secret_change_me';
    const token = jwt.sign({ userId: result.insertId }, secret, { expiresIn: '7d' });

    return res.status(201).json({ token, user: { id: result.insertId, email } });
  } catch (err) {
    console.error('REGISTER_ERR:', err);
    return res.status(500).json({ error: 'Registration failed', detail: err.message });
  }
});

router.post('/login', async (req, res) => {
  const email = String(req.body?.email || '').trim().toLowerCase();
  const password = String(req.body?.password || '');

  try {
    const [rows] = await pool.query(
      'SELECT id, email, password_hash FROM users WHERE email = ?',
      [email]
    );
    const user = rows[0];
    if (!user) {
      return res.status(401).json({ error: 'Invalid credentials' });
    }

    const ok = await bcrypt.compare(password, user.password_hash);
    if (!ok) {
      return res.status(401).json({ error: 'Invalid credentials' });
    }

    const secret = process.env.JWT_SECRET || 'dev_secret_change_me';
    const token = jwt.sign({ userId: user.id }, secret, { expiresIn: '7d' });

    return res.json({ token, user: { id: user.id, email: user.email } });
  } catch (err) {
    console.error('LOGIN_ERR:', err);
    return res.status(500).json({ error: 'Login failed', detail: err.message });
  }
});

export default router;
