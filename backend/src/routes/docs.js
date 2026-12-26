import crypto from 'crypto';
import { createRequire } from 'module';
import { Router } from 'express';
import jwt from 'jsonwebtoken';
import { upload } from '../middleware/upload.js';
import { pool } from '../db/pool.js';
import { analyzeContractText } from '../services/riskscanner.js';

const require = createRequire(import.meta.url);
const router = Router();

async function extractPdfInfo(buffer) {
  const zlib = await import('zlib');
  const buf = Buffer.isBuffer(buffer) ? buffer : Buffer.from(buffer);
  const raw = buf.toString('latin1');

  const pageMatches = raw.match(/\/Type\s*\/Page\b(?!\s*s)/g);
  const pageCount = Math.max(1, pageMatches ? pageMatches.length : 1);

  const inflateStream = (streamBuf) => {
    for (const fn of [zlib.inflateSync, zlib.inflateRawSync, zlib.unzipSync]) {
      try {
        return fn(streamBuf).toString('latin1');
      } catch {}
    }
    return null;
  };

  const decodedStreams = [];
  const streamRegex = /stream[\r\n]+([\s\S]*?)[\r\n]+endstream/g;
  for (const m of raw.matchAll(streamRegex)) {
    const dec = inflateStream(Buffer.from(m[1], 'latin1'));
    if (dec) decodedStreams.push(dec);
  }

  const cmap = new Map();
  const allSources = [raw, ...decodedStreams];
  for (const src of allSources) {
    for (const m of src.matchAll(/<([0-9A-Fa-f]+)>\s*<([0-9A-Fa-f]+)>/g)) {
      const codeHex = m[1].toUpperCase();
      const uniHex = m[2].toUpperCase();
      if (uniHex.length >= 2 && uniHex.length <= 8) {
        const str = Buffer.from(uniHex, 'hex').swap16 ? null : null;
        let decoded = '';
        for (let i = 0; i < uniHex.length; i += 4) {
          const part = uniHex.slice(i, i + 4).padEnd(4, '0');
          decoded += String.fromCharCode(parseInt(part, 16));
        }
        if (decoded.trim()) cmap.set(codeHex, decoded);
      }
    }
  }

  const decodePdfEscapes = (s) =>
    s
      .replace(/\\([nrtbf()\\])/g, (_, ch) =>
        ch === 'n' ? '\n' : ch === 'r' ? '\r' : ch === 't' ? '\t' : ch
      )
      .replace(/\\([0-7]{1,3})/g, (_, oct) => String.fromCharCode(parseInt(oct, 8)));

  const decodeHexToken = (hex) => {
    const clean = hex.replace(/\s+/g, '').toUpperCase();
    if (!clean) return '';
    if (cmap.size > 0) {
      const step = [...cmap.keys()][0]?.length || 4;
      let out = '';
      for (let i = 0; i < clean.length; i += step) {
        const token = clean.slice(i, i + step);
        out += cmap.get(token) || '';
      }
      if (out.trim()) return out;
    }
    return Buffer.from(clean, 'hex').toString('latin1').replace(/[^\x20-\x7E]+/g, ' ');
  };

  const chunks = [];
  const extractOperators = (content) => {
    const out = [];
    for (const m of content.matchAll(/\(([^()\\]*(?:\\.[^()\\]*)*)\)\s*Tj/g)) {
      out.push(decodePdfEscapes(m[1]));
    }
    for (const m of content.matchAll(/\[([\s\S]*?)\]\s*TJ/g)) {
      const parts = [];
      for (const tok of m[1].matchAll(/\(([^()\\]*(?:\\.[^()\\]*)*)\)|<([0-9A-Fa-f\s]+)>/g)) {
        if (tok[1] !== undefined) parts.push(decodePdfEscapes(tok[1]));
        else if (tok[2] !== undefined) parts.push(decodeHexToken(tok[2]));
      }
      if (parts.length) out.push(parts.join(''));
    }
    for (const m of content.matchAll(/<([0-9A-Fa-f\s]{2,})>\s*Tj/g)) {
      const dec = decodeHexToken(m[1]);
      if (dec.trim()) out.push(dec);
    }
    return out.join(' ');
  };

  for (const src of allSources) {
    const t = extractOperators(src);
    if (t.trim()) chunks.push(t);
  }

  const text = chunks
    .join('\n')
    .replace(/[^\x20-\x7E\r\n]+/g, ' ')
    .replace(/[ \t]+/g, ' ')
    .replace(/\n{3,}/g, '\n\n')
    .trim()
    .slice(0, 30000);

  return { text, pageCount };
}

function extractKeyDates(text = '') {
  const matches = text.match(
    /\b(?:\d{1,2}[/-]\d{1,2}[/-]\d{2,4}|\d{4}[/-]\d{1,2}[/-]\d{1,2}|(?:Jan|Feb|Mar|Apr|May|Jun|Jul|Aug|Sep|Oct|Nov|Dec)[a-z]*\s+\d{1,2},?\s+\d{4})\b/gi
  );
  return [...new Set(matches || [])].slice(0, 20);
}

function requireAuth(req, res, next) {
  const header = req.headers.authorization || '';
  const token = header.startsWith('Bearer ') ? header.slice(7) : '';
  if (!token) {
    return res.status(401).json({ error: 'Missing token' });
  }
  try {
    const secret = process.env.JWT_SECRET || 'dev_secret_change_me';
    const payload = jwt.verify(token, secret);
    req.userId = payload.userId;
    next();
  } catch {
    return res.status(401).json({ error: 'Invalid token' });
  }
}

router.post('/analyze', requireAuth, upload.single('file'), async (req, res) => {
  const file = req.file;
  if (!file) {
    return res.status(400).json({ error: 'PDF file is required (field: file)' });
  }

  try {
    const buffer = file.buffer || (file.path ? (await import('fs')).readFileSync(file.path) : null);
    if (!buffer) {
      return res.status(400).json({ error: 'Uploaded file buffer is missing' });
    }

    const fileHash = crypto.createHash('sha256').update(buffer).digest('hex');
    const { text: extractedText, pageCount } = await extractPdfInfo(buffer);
    const analysis = analyzeContractText(extractedText);
    const keyDates = extractKeyDates(extractedText);
    const title = String(req.body?.title || file.originalname || 'Untitled Contract').trim();

    const [docResult] = await pool.query(
      'INSERT INTO documents (user_id, title, file_hash, page_count) VALUES (?, ?, ?, ?)',
      [req.userId, title, fileHash, pageCount]
    );

    const documentId = docResult.insertId;

    await pool.query(
      'INSERT INTO analysis_reports (document_id, summary_text, risk_score, red_flags_json, key_dates_json) VALUES (?, ?, ?, ?, ?)',
      [
        documentId,
        analysis.summary,
        analysis.riskScore,
        JSON.stringify(analysis.findings),
        JSON.stringify(keyDates),
      ]
    );

        return res.status(201).json({
      extractedLength: extractedText.length,
      textPreview: extractedText.slice(0, 240),
      documentId,
      title,
      pageCount,
      analysis,
      keyDates,
    });
  } catch (err) {
    console.error('ANALYZE_ERR:', err);
    return res.status(500).json({ error: 'Failed to analyze document', detail: err.message });
  }
});

router.get('/', requireAuth, async (req, res) => {
  try {
    const [rows] = await pool.query(
      `SELECT d.id, d.title, d.page_count, d.uploaded_at,
              r.risk_score, r.summary_text, r.red_flags_json, r.key_dates_json
       FROM documents d
       LEFT JOIN analysis_reports r ON r.document_id = d.id
       WHERE d.user_id = ?
       ORDER BY d.id DESC`,
      [req.userId]
    );
    return res.json({ documents: rows });
  } catch (err) {
    console.error('DOCS_LIST_ERR:', err);
    return res.status(500).json({ error: 'Failed to fetch documents' });
  }
});

router.delete('/', requireAuth, async (req, res) => {
  const conn = await pool.getConnection();
  try {
    await conn.beginTransaction();
    await conn.query(
      `DELETE r FROM analysis_reports r
       INNER JOIN documents d ON r.document_id = d.id
       WHERE d.user_id = ?`,
      [req.userId]
    );
    await conn.query('DELETE FROM documents WHERE user_id = ?', [req.userId]);
    await conn.commit();
    return res.json({ ok: true, message: 'History cleared' });
  } catch (err) {
    await conn.rollback();
    console.error('DOCS_CLEAR_ERR:', err);
    return res.status(500).json({ error: 'Failed to clear history' });
  } finally {
    conn.release();
  }
});

export default router;
