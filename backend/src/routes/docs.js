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
  let pdfParseModule = null;
  try {
    pdfParseModule = await import('pdf-parse');
  } catch {
    try {
      pdfParseModule = require('pdf-parse');
    } catch {
      pdfParseModule = null;
    }
  }

  const bytes = buffer instanceof Uint8Array ? new Uint8Array(buffer) : new Uint8Array(Buffer.from(buffer));

  if (pdfParseModule && typeof pdfParseModule.PDFParse === 'function') {
    const parser = new pdfParseModule.PDFParse({ data: bytes });
    try {
      const result = await parser.getText();
      const text = String(result?.text || '').trim();
      const pageCount = Number(result?.total || result?.numpages || 1) || 1;
      if (text.length > 0) {
        return { text, pageCount };
      }
    } catch (e) {
      console.warn('PDFParse failed, using fallback:', e?.message || e);
    } finally {
      if (typeof parser.destroy === 'function') {
        await parser.destroy().catch(() => {});
      }
    }
  }

  const fn =
    typeof pdfParseModule === 'function'
      ? pdfParseModule
      : typeof pdfParseModule?.default === 'function'
        ? pdfParseModule.default
        : null;

  if (fn) {
    try {
      const parsed = await fn(buffer);
      const text = String(parsed?.text || '').trim();
      const pageCount = Number(parsed?.numpages || parsed?.total || 1) || 1;
      if (text.length > 0) {
        return { text, pageCount };
      }
    } catch (e) {
      console.warn('CJS pdf-parse failed, using fallback:', e?.message || e);
    }
  }

  const zlib = await import('zlib');
  const raw = buffer.toString('latin1');
  const parts = [];

  for (const m of raw.matchAll(/\(([^()\\]{2,})\)/g)) {
    parts.push(m[1]);
  }

  const streamRegex = /stream\r?\n([\s\S]*?)\r?\nendstream/g;
  for (const m of raw.matchAll(streamRegex)) {
    try {
      const inflated = zlib.inflateSync(Buffer.from(m[1], 'latin1')).toString('latin1');
      const textMatches = [...inflated.matchAll(/\(([^()\\]{2,})\)/g)].map((x) => x[1]);
      if (textMatches.length) {
        parts.push(textMatches.join(' '));
      } else {
        parts.push(inflated.replace(/[^\x20-\x7E\r\n]+/g, ' '));
      }
    } catch {
      // ignore non-flate streams
    }
  }

  const extracted = parts
    .join(' ')
    .replace(/\\[nrt]/g, ' ')
    .replace(/[^\x20-\x7E\r\n]+/g, ' ')
    .replace(/\s+/g, ' ')
    .trim()
    .slice(0, 20000);

  return {
    text: extracted || 'PDF uploaded (no readable text extracted).',
    pageCount: 1,
  };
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
