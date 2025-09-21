// backend/src/app.js
require('dotenv').config();
const express = require('express');
const cors = require('cors');
const cookieParser = require('cookie-parser');
const jwt = require('jsonwebtoken');
const { PrismaClient } = require('@prisma/client');
const { OAuth2Client } = require('google-auth-library');
const { Configuration, OpenAIApi } = require('openai');

const prisma = new PrismaClient();
const googleClient = new OAuth2Client(process.env.GOOGLE_CLIENT_ID);
const openai = new OpenAIApi(new Configuration({ apiKey: process.env.OPENAI_API_KEY }));

const app = express();
app.use(express.json());
app.use(cookieParser());

// Allow cross-origin from frontend and allow credentials for cookies
app.use(cors({
  origin: process.env.FRONTEND_URL,
  credentials: true,
}));

// Helper: create JWT and set cookie
function setAuthCookie(res, user) {
  const token = jwt.sign({ userId: user.id }, process.env.JWT_SECRET, { expiresIn: '30d' });
  res.cookie('token', token, {
    httpOnly: true,
    sameSite: 'lax',
    secure: process.env.NODE_ENV === 'production',
    maxAge: 30 * 24 * 3600 * 1000,
  });
}

// Middleware: authenticate
async function authenticateJWT(req, res, next) {
  try {
    const token = req.cookies.token || (req.headers.authorization && req.headers.authorization.split(' ')[1]);
    if (!token) return res.status(401).json({ error: 'Unauthorized' });
    const payload = jwt.verify(token, process.env.JWT_SECRET);
    const user = await prisma.user.findUnique({ where: { id: payload.userId }});
    if (!user) return res.status(401).json({ error: 'Unauthorized' });
    req.user = user;
    next();
  } catch (err) {
    return res.status(401).json({ error: 'Invalid token' });
  }
}

// AUTH: receive id_token from client, verify, create user, set cookie
app.post('/api/auth/google', async (req, res) => {
  try {
    const { id_token } = req.body;
    const ticket = await googleClient.verifyIdToken({
      idToken: id_token,
      audience: process.env.GOOGLE_CLIENT_ID,
    });
    const payload = ticket.getPayload(); // email, sub (google id), name, picture
    const googleId = payload.sub;
    const email = payload.email;
    let user = await prisma.user.findUnique({ where: { googleId }});
    if (!user) {
      user = await prisma.user.create({
        data: {
          googleId,
          email,
          name: payload.name,
          avatarUrl: payload.picture,
        }
      });
    }
    setAuthCookie(res, user);
    res.json({ ok: true, user });
  } catch (err) {
    console.error("Google auth error:", err);
    res.status(400).json({ error: 'Invalid google token' });
  }
});

// LOGOUT
app.post('/api/auth/logout', (req, res) => {
  res.clearCookie('token');
  res.json({ ok: true });
});

// AI parse helper: call OpenAI chat completion to return JSON
async function parseWithLLM(freeText) {
  const system = `You are a JSON-only parser that extracts monetary transactions from a user's natural language sentence.
Return a single JSON object with keys:
- amount (number)
- currency (string, 3-letter code or symbol)
- category (string, simple label)
- description (string)
- merchant (string or null)
- date (YYYY-MM-DD) — default to today if not specified
- type ("expense" or "income")
Return only valid JSON (no surrounding text).`;
  const user = `Parse: "${freeText}"`;
  const resp = await openai.createChatCompletion({
    model: "gpt-4",
    messages: [
      { role: "system", content: system },
      { role: "user", content: user }
    ],
    temperature: 0
  });
  const content = resp.data.choices[0].message.content.trim();
  // try parse JSON
  return JSON.parse(content);
}

// Fallback simple regex parse (if LLM failed)
function fallbackParse(text) {
  const amountMatch = text.match(/(?:\$|₹|€)?\s?(\d+(?:\.\d{1,2})?)/);
  const amount = amountMatch ? parseFloat(amountMatch[1]) : null;
  // crude date detection (if 'yesterday'/'today' etc.)
  let date = new Date();
  if (/yesterday/i.test(text)) {
    date.setDate(date.getDate() - 1);
  } else if (/today/i.test(text)) {
    date = new Date();
  } // more rules can be added
  // classify basic category keywords
  const maps = [
    { cat: 'groceries', re: /grocery|supermarket|aldi|wo?lworth|store/i },
    { cat: 'food', re: /coffee|cafe|restaurant|starbucks|mcdonald/i },
    { cat: 'transport', re: /uber|taxi|bus|train|metro/i },
    { cat: 'electronics', re: /phone|apple|samsung|watch|electronics/i }
  ];
  let category = 'uncategorized';
  for (const m of maps) if (m.re.test(text)) { category = m.cat; break; }
  return {
    amount: amount || 0,
    currency: amountMatch && text.includes('₹') ? 'INR' : amountMatch && text.includes('€') ? 'EUR' : 'USD',
    category,
    description: text,
    merchant: null,
    date: date.toISOString().slice(0,10),
    type: 'expense'
  };
}

// Parse endpoint
app.post('/api/transactions/parse', authenticateJWT, async (req, res) => {
  const { text } = req.body;
  if (!text) return res.status(400).json({ error: 'text required' });
  try {
    let parsed;
    try {
      parsed = await parseWithLLM(text);
    } catch (err) {
      console.warn("LLM parse failed, falling back", err);
      parsed = fallbackParse(text);
    }
    // Basic validation
    if (!parsed.amount) parsed.amount = 0;
    if (!parsed.date) parsed.date = new Date().toISOString().slice(0,10);
    res.json({ parsed, ok: true });
  } catch (err) {
    console.error(err);
    res.status(500).json({ error: 'parse_failed' });
  }
});

// Save transaction (after user confirmation)
app.post('/api/transactions', authenticateJWT, async (req, res) => {
  try {
    const { amount, currency, category, description, merchant, date, type } = req.body;
    // simple validation
    if (amount == null) return res.status(400).json({ error: 'amount required' });
    const tx = await prisma.transaction.create({
      data: {
        userId: req.user.id,
        amount: Number(amount),
        currency: currency || 'USD',
        category: category || 'uncategorized',
        description: description || '',
        merchant,
        date: new Date(date),
        type: type || 'expense'
      }
    });
    res.json({ ok: true, transaction: tx });
  } catch (err) {
    console.error(err);
    res.status(500).json({ error: 'save_failed' });
  }
});

// Get transactions + pagination
app.get('/api/transactions', authenticateJWT, async (req, res) => {
  const { page = 1, pageSize = 20 } = req.query;
  const take = Number(pageSize);
  const skip = (Number(page)-1) * take;
  const txs = await prisma.transaction.findMany({
    where: { userId: req.user.id },
    orderBy: { date: 'desc' },
    take, skip
  });
  res.json({ transactions: txs });
});

// Insights endpoint (simple)
app.get('/api/insights', authenticateJWT, async (req, res) => {
  const userId = req.user.id;
  // total expense this month
  const startOfMonth = new Date(); startOfMonth.setDate(1); startOfMonth.setHours(0,0,0,0);
  const totalExpense = await prisma.transaction.aggregate({
    where: { userId, type: 'expense', date: { gte: startOfMonth } },
    _sum: { amount: true }
  });
  const totalsByCategory = await prisma.transaction.groupBy({
    by: ['category'],
    where: { userId, date: { gte: startOfMonth }},
    _sum: { amount: true },
    orderBy: { _sum: { amount: 'desc' } }
  });
  res.json({ totalExpense: totalExpense._sum.amount || 0, totalsByCategory });
});

const PORT = process.env.PORT || 4000;
app.listen(PORT, () => console.log(`API listening on ${PORT}`));
