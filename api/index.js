const path = require('path');

process.env.DOTENV_CONFIG_QUIET = 'true';
require('dotenv').config({ path: path.join(__dirname, '../backend/.env') });

const express = require('express');
const cors = require('cors');

const authRoutes = require('../backend/src/routes/auth');
const docsRoutes = require('../backend/src/routes/docs');

const app = express();

app.use(cors({ origin: true, credentials: true }));
app.use(express.json({ limit: '2mb' }));

app.get('/api/health', (req, res) => {
  res.json({ ok: true, service: 'contract-risk-summarizer-api' });
});

app.use('/api/auth', authRoutes);
app.use('/api/docs', docsRoutes);

app.use((req, res) => {
  res.status(404).json({ error: 'Not found' });
});

module.exports = app;
