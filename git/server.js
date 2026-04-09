require('dotenv').config();
const express  = require('express');
const http     = require('http');
const { Server } = require('socket.io');
const path     = require('path');
const session  = require('express-session');
const passport = require('passport');
const { Strategy: GoogleStrategy } = require('passport-google-oauth20');
const mysql    = require('mysql2/promise');
let bcrypt = null;
try { bcrypt = require('bcryptjs'); } catch(e) { console.warn('⚠️  bcryptjs not installed. Run: npm install bcryptjs'); }
const crypto   = require('crypto');

const app    = express();
const server = http.createServer(app);
const io     = new Server(server, { cors: { origin: '*', methods: ['GET','POST'] } });

// ── DB ──────────────────────────────────────────────────────────
const db = mysql.createPool({
  host: process.env.DB_HOST || 'localhost',
  user: process.env.DB_USER,
  password: process.env.DB_PASSWORD || process.env.DB_PASS,
  database: process.env.DB_NAME,
  waitForConnections: true, connectionLimit: 10,
});

// ── Quiz Sessions History table ───────────────────────────────
(async () => {
  try {
    await db.execute(`
      CREATE TABLE IF NOT EXISTS quiz_sessions (
        id           VARCHAR(16)  PRIMARY KEY,
        quiz_id      VARCHAR(16)  NOT NULL,
        user_id      INT          NOT NULL,
        played_at    DATETIME     DEFAULT CURRENT_TIMESTAMP,
        pin          VARCHAR(10),
        player_count INT          DEFAULT 0,
        players      JSON,
        questions    JSON,
        INDEX idx_quiz (quiz_id),
        INDEX idx_user (user_id)
      ) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4
    `);
  } catch(e) { console.error('quiz_sessions init error:', e.message); }
  try {
    await db.execute(`
      CREATE TABLE IF NOT EXISTS qa_sessions (
        id           VARCHAR(16)  PRIMARY KEY,
        user_id      INT          NOT NULL,
        pin          VARCHAR(10),
        title        VARCHAR(100),
        created_at   DATETIME     DEFAULT CURRENT_TIMESTAMP,
        closed_at    DATETIME,
        player_count INT          DEFAULT 0,
        questions    JSON,
        INDEX idx_qa_user (user_id)
      ) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4
    `);
  } catch(e) { console.error('qa_sessions init error:', e.message); }
  try { await db.execute("ALTER TABLE quizzes ADD COLUMN is_test_mode TINYINT(1) DEFAULT 0"); } catch(e) {}
  try { await db.execute("ALTER TABLE quizzes ADD COLUMN grading_scale VARCHAR(10) DEFAULT '0-10'"); } catch(e) {}
})();

// ── Stripe webhook MUST come before express.json() ──────────────
let subscriptionRouter = null;
try {
  subscriptionRouter = require('./subscription-routes');
  console.log('✅ Stripe subscription routes loaded');
} catch(e) {
  console.warn('⚠️  subscription-routes.js not loaded (stripe not installed?):', e.message);
}

// ── Middleware ──────────────────────────────────────────────────
app.use((req, res, next) => {
  if (req.originalUrl === '/api/subscription/webhook') return next();
  express.json()(req, res, next);
});
app.use(express.urlencoded({ extended: true }));
const sessionMiddleware = session({
  secret: process.env.SESSION_SECRET || 'quizlive_secret_change_me',
  resave: false, saveUninitialized: false,
  cookie: { secure: false, maxAge: 7 * 24 * 60 * 60 * 1000 }
});
app.use(sessionMiddleware);
app.use(passport.initialize());
app.use(passport.session());

// ── Share session with Socket.IO ──────────────────────────
io.use((socket, next) => sessionMiddleware(socket.request, {}, next));
io.use((socket, next) => passport.initialize()(socket.request, {}, next));
io.use((socket, next) => passport.session()(socket.request, {}, next));

// ── Google OAuth ────────────────────────────────────────────────
passport.use(new GoogleStrategy({
  clientID:     process.env.GOOGLE_CLIENT_ID,
  clientSecret: process.env.GOOGLE_CLIENT_SECRET,
  callbackURL:  process.env.GOOGLE_CALLBACK_URL,
}, async (accessToken, refreshToken, profile, done) => {
  try {
    const email  = profile.emails[0].value;
    const name   = profile.displayName;
    const avatar = profile.photos[0]?.value || '';
    const gid    = profile.id;
    await db.execute(
      `INSERT INTO users (email, name, avatar_url, google_id)
       VALUES (?,?,?,?)
       ON DUPLICATE KEY UPDATE name=VALUES(name), avatar_url=VALUES(avatar_url)`,
      [email, name, avatar, gid]
    );
    const [rows] = await db.execute('SELECT * FROM users WHERE google_id=?', [gid]);
    done(null, rows[0]);
  } catch(e) { done(e); }
}));
passport.serializeUser((u, done) => done(null, u.id));
passport.deserializeUser(async (id, done) => {
  try { const [r] = await db.execute('SELECT * FROM users WHERE id=?', [id]); done(null, r[0] || null); }
  catch(e) { done(e); }
});

// ── Auth middleware ─────────────────────────────────────────────
function requireAuth(req, res, next) {
  if (req.user) return next();
  if (req.xhr || req.path.startsWith('/api/')) return res.status(401).json({ error: 'Not authenticated' });
  res.redirect('/?login=required');
}

// ── Auth routes ─────────────────────────────────────────────────
app.get('/auth/google', passport.authenticate('google', { scope: ['profile','email'] }));
app.get('/auth/google/callback',
  passport.authenticate('google', { failureRedirect: '/?error=auth' }),
  (req, res) => res.redirect('/host')
);
app.get('/auth/logout', (req, res) => { req.logout(() => res.redirect('/')); });

// ── Register (email + password) ──────────────────────────────────
app.post('/api/register', async (req, res) => {
  const { name, email, password } = req.body;
  if (!name || !email || !password) return res.json({ ok: false, error: 'Toate câmpurile sunt obligatorii.' });
  if (password.length < 6) return res.json({ ok: false, error: 'Parola trebuie să aibă cel puțin 6 caractere.' });
  if (!/^[^\s@]+@[^\s@]+\.[^\s@]+$/.test(email)) return res.json({ ok: false, error: 'Email invalid.' });
  try {
    const [existing] = await db.execute('SELECT id FROM users WHERE email=?', [email]);
    if (existing.length) return res.json({ ok: false, error: 'Există deja un cont cu acest email.' });
    if (!bcrypt) return res.json({ ok: false, error: 'Modulul bcryptjs nu este instalat pe server. Contactează adminul.' });
    const hash = await bcrypt.hash(password, 12);
    const cleanEmail = email.toLowerCase().trim();
    await db.execute(
      'INSERT INTO users (name, email, password_hash, plan) VALUES (?,?,?,?)',
      [name.trim(), cleanEmail, hash, 'free']
    );
    const [rows] = await db.execute('SELECT * FROM users WHERE email=?', [cleanEmail]);
    await new Promise((resolve, reject) => req.login(rows[0], err => err ? reject(err) : resolve()));
    res.json({ ok: true, redirect: '/host' });
  } catch(e) { console.error(e); res.json({ ok: false, error: 'Eroare la server.' }); }
});

// ── Login (email + password) ─────────────────────────────────────
app.post('/api/login', async (req, res) => {
  const { email, password } = req.body;
  if (!email || !password) return res.json({ ok: false, error: 'Completează email și parola.' });
  try {
    const [rows] = await db.execute('SELECT * FROM users WHERE email=?', [email.toLowerCase().trim()]);
    if (!rows.length) return res.json({ ok: false, error: 'Email sau parolă incorectă.' });
    const user = rows[0];
    if (!user.password_hash) return res.json({ ok: false, error: 'Contul tău folosește autentificare Google. Apasă "Continuă cu Google".' });
    if (!bcrypt) return res.json({ ok: false, error: 'Modulul bcryptjs nu este instalat. Folosește Login cu Google.' });
    const valid = await bcrypt.compare(password, user.password_hash);
    if (!valid) return res.json({ ok: false, error: 'Email sau parolă incorectă.' });
    await new Promise((resolve, reject) => req.login(user, err => err ? reject(err) : resolve()));
    res.json({ ok: true, redirect: '/host' });
  } catch(e) { console.error(e); res.json({ ok: false, error: 'Eroare la server.' }); }
});

// ── Change Password ──────────────────────────────────────────────
app.post('/api/change-password', requireAuth, async (req, res) => {
  const { currentPassword, newPassword } = req.body;
  if (!currentPassword || !newPassword || newPassword.length < 6)
    return res.json({ ok: false, error: 'Date invalide. Parola trebuie să aibă cel puțin 6 caractere.' });
  try {
    if (!bcrypt) return res.json({ ok: false, error: 'Modulul bcryptjs nu este instalat. Contactează adminul.' });
    const [rows] = await db.execute('SELECT password_hash FROM users WHERE id=?', [req.user.id]);
    const user = rows[0];
    if (user.password_hash) {
      const valid = await bcrypt.compare(currentPassword, user.password_hash);
      if (!valid) return res.json({ ok: false, error: 'Parola actuală este greșită.' });
    }
    const hash = await bcrypt.hash(newPassword, 12);
    await db.execute('UPDATE users SET password_hash=? WHERE id=?', [hash, req.user.id]);
    res.json({ ok: true });
  } catch(e) { console.error(e); res.json({ ok: false, error: 'Eroare la server.' }); }
});

// ── API: me ──────────────────────────────────────────────────────
app.get('/api/me', (req, res) => {
  if (!req.user) return res.json({ loggedIn: false });
  res.json({ loggedIn: true, user: {
    id: req.user.id, name: req.user.name, email: req.user.email,
    avatar: req.user.avatar_url || req.user.avatar || '',
    plan: req.user.plan || 'free',
    hasPassword: !!req.user.password_hash,
  }});
});

// ── API: Quizzes ─────────────────────────────────────────────────
function uid() { return Math.random().toString(36).slice(2, 10); }

app.get('/api/quizzes', requireAuth, async (req, res) => {
  const [rows] = await db.execute('SELECT * FROM quizzes WHERE user_id=? ORDER BY created_at DESC', [req.user.id]);
  res.json(rows.map(r => ({ ...r, questions: typeof r.questions === 'string' ? JSON.parse(r.questions) : r.questions, isTestMode: !!r.is_test_mode, gradingScale: r.grading_scale || '0-10' })));
});
app.post('/api/quizzes', requireAuth, async (req, res) => {
  const id = uid();
  const { name, questions, shuffleQuestions, shuffleAnswers, isTestMode, gradingScale } = req.body;
  await db.execute(
    'INSERT INTO quizzes (id, user_id, name, questions, shuffle_questions, shuffle_answers, is_test_mode, grading_scale) VALUES (?,?,?,?,?,?,?,?)',
    [id, req.user.id, name || 'New Quiz', JSON.stringify(questions || []), shuffleQuestions?1:0, shuffleAnswers?1:0, isTestMode?1:0, gradingScale||'0-10']
  );
  const [rows] = await db.execute('SELECT * FROM quizzes WHERE id=?', [id]);
  const r = rows[0];
  res.json({ ...r, questions: typeof r.questions === 'string' ? JSON.parse(r.questions) : r.questions });
});
app.put('/api/quizzes/:id', requireAuth, async (req, res) => {
  const { name, questions, shuffleQuestions, shuffleAnswers, isTestMode, gradingScale } = req.body;
  await db.execute(
    'UPDATE quizzes SET name=?, questions=?, shuffle_questions=?, shuffle_answers=?, is_test_mode=?, grading_scale=? WHERE id=? AND user_id=?',
    [name, JSON.stringify(questions||[]), shuffleQuestions?1:0, shuffleAnswers?1:0, isTestMode?1:0, gradingScale||'0-10', req.params.id, req.user.id]
  );
  const [rows] = await db.execute('SELECT * FROM quizzes WHERE id=?', [req.params.id]);
  const r = rows[0];
  res.json({ ...r, questions: typeof r.questions === 'string' ? JSON.parse(r.questions) : r.questions });
});
app.delete('/api/quizzes/:id', requireAuth, async (req, res) => {
  await db.execute('DELETE FROM quizzes WHERE id=? AND user_id=?', [req.params.id, req.user.id]);
  res.json({ ok: true });
});

// ── API: Quiz Session History ────────────────────────────────
app.get('/api/quiz-history/:quizId', requireAuth, async (req, res) => {
  try {
    const [rows] = await db.execute(
      `SELECT qs.id, qs.quiz_id, qs.played_at, qs.pin, qs.player_count, qs.players, qs.questions
       FROM quiz_sessions qs
       INNER JOIN quizzes q ON q.id = qs.quiz_id AND q.user_id = ?
       WHERE qs.quiz_id = ?
       ORDER BY qs.played_at DESC
       LIMIT 50`,
      [req.user.id, req.params.quizId]
    );
    res.json(rows.map(r => ({
      ...r,
      players:   typeof r.players   === 'string' ? JSON.parse(r.players)   : r.players,
      questions: typeof r.questions === 'string' ? JSON.parse(r.questions) : r.questions,
    })));
  } catch(e) {
    console.error(e);
    res.status(500).json({ error: 'DB error' });
  }
});

app.delete('/api/quiz-history/:sessionId', requireAuth, async (req, res) => {
  try {
    await db.execute(
      'DELETE qs FROM quiz_sessions qs INNER JOIN quizzes q ON q.id=qs.quiz_id AND q.user_id=? WHERE qs.id=?',
      [req.user.id, req.params.sessionId]
    );
    res.json({ ok: true });
  } catch(e) { res.status(500).json({ error: 'DB error' }); }
});

// ── API: Export CSV ──────────────────────────────────────────────
app.get('/api/export/:pin', requireAuth, (req, res) => {
  const g = games[req.params.pin];
  if (!g) return res.status(404).send('Game not found');
  const lb = Object.values(g.players).sort((a,b) => b.score - a.score);
  const csv = ['Rank,Name,Score,Streak', ...lb.map((p,i) => `${i+1},"${p.name}",${p.score},${p.streak||0}`)].join('\n');
  res.setHeader('Content-Type', 'text/csv');
  res.setHeader('Content-Disposition', `attachment; filename="results-${req.params.pin}.csv"`);
  res.send(csv);
});

// ── Aggregate stats ─────────────────────────────────────────────
app.get('/api/stats', requireAuth, async (req, res) => {
  try {
    const uid = req.user.id;
    const [[{ qCount }]] = await db.execute('SELECT COUNT(*) as qCount FROM quizzes WHERE user_id=?', [uid]);
    const [qRows] = await db.execute('SELECT questions FROM quizzes WHERE user_id=?', [uid]);
    const totalQ = qRows.reduce((a, r) => {
      try { return a + (JSON.parse(r.questions||'[]')).length; } catch(e) { return a; }
    }, 0);
    const [[{ sCount, pCount }]] = await db.execute(
      'SELECT COUNT(*) as sCount, COALESCE(SUM(player_count),0) as pCount FROM quiz_sessions WHERE user_id=?', [uid]);
    const [[{ qaCount }]] = await db.execute('SELECT COUNT(*) as qaCount FROM qa_sessions WHERE user_id=?', [uid]);
    res.json({ quizzes: qCount, questions: totalQ, sessions: Number(sCount), players: Number(pCount), qa_sessions: Number(qaCount) });
  } catch(e) {
    res.json({ quizzes: 0, questions: 0, sessions: 0, players: 0, qa_sessions: 0 });
  }
});

// ── Q&A sessions history ─────────────────────────────────────────
app.get('/api/qa-sessions-history', requireAuth, async (req, res) => {
  try {
    const [rows] = await db.execute(
      'SELECT * FROM qa_sessions WHERE user_id=? ORDER BY closed_at DESC LIMIT 100',
      [req.user.id]
    );
    res.json(rows);
  } catch(e) { res.json([]); }
});

// ── Subscription routes ──────────────────────────────────────────
if (subscriptionRouter) {
  app.use('/api/subscription', subscriptionRouter);
} else {
  app.use('/api/subscription', (req, res) => res.json({ error: 'Subscription module not loaded. Run: npm install stripe' }));
}

// ── Static files ─────────────────────────────────────────────────
app.use(express.static(path.join(__dirname, 'public')));

// ── Q&A: Summary page with CSV export ──
app.get('/api/qa-summary/:pin', requireAuth, async (req, res) => {
  const pin = req.params.pin;
  let g = games[pin];
  // If not in memory, try the DB
  if (!g) {
    try {
      const [[row]] = await db.execute('SELECT * FROM qa_sessions WHERE pin=? AND user_id=?', [pin, req.user.id]);
      if (row) {
        g = {
          pin: row.pin,
          title: row.title,
          qaQuestions: typeof row.questions === 'string' ? JSON.parse(row.questions) : (row.questions||[])
        };
      }
    } catch(e) {}
  }

  if (req.query.export === 'csv') {
    if (!g) return res.status(404).send('Session not found');
    const rows = [['Intrebare','Autor','Status','Ora']];
    (g.qaQuestions||[]).forEach(q => {
      rows.push([
        '"' + (q.text||'').replace(/"/g,'""') + '"',
        '"' + (q.author||'Anonim').replace(/"/g,'""') + '"',
        q.status,
        new Date(q.ts||Date.now()).toLocaleTimeString('ro-RO')
      ]);
    });
    res.setHeader('Content-Type','text/csv; charset=utf-8');
    res.setHeader('Content-Disposition', `attachment; filename="qa-${pin}.csv"`);
    return res.send('\uFEFF' + rows.map(r=>r.join(',')).join('\n'));
  }

  const qs = g ? (g.qaQuestions||[]) : [];
  const title = g ? (g.title||'Q&A Session') : 'Sesiune închisă';
  const approved = qs.filter(q=>q.status==='approved');
  const rejected = qs.filter(q=>q.status==='rejected');
  const pending  = qs.filter(q=>q.status==='pending');

  const renderCards = (arr, color) => arr.length === 0
    ? '<p style="opacity:.3;text-align:center;padding:24px">Niciuna</p>'
    : arr.map(q => {
        const t = new Date(q.ts||Date.now()).toLocaleTimeString('ro-RO',{hour:'2-digit',minute:'2-digit'});
        return `<div style="background:rgba(255,255,255,.05);border:1px solid ${color}33;border-radius:12px;padding:14px 16px;margin-bottom:10px">
          <div style="font-size:15px;font-weight:800;margin-bottom:6px">${q.text.replace(/</g,'&lt;')}</div>
          <div style="font-size:12px;opacity:.4;font-weight:700">${q.author||'Anonim'} &middot; ${t}</div>
        </div>`;
      }).join('');

  const html = `<!DOCTYPE html><html lang="ro"><head>
<meta charset="UTF-8"><meta name="viewport" content="width=device-width,initial-scale=1">
<title>Q&A Summary – ${pin}</title>
<link href="https://fonts.googleapis.com/css2?family=Nunito:wght@400;700;800;900&display=swap" rel="stylesheet">
<style>
*{box-sizing:border-box;margin:0;padding:0}
body{font-family:Nunito,sans-serif;background:#1a0538;color:#fff;min-height:100vh;padding:32px 20px}
.wrap{max-width:960px;margin:0 auto}
.page-title{font-size:28px;font-weight:1000;margin-bottom:4px}
.page-sub{opacity:.4;font-size:14px;font-weight:700;margin-bottom:28px}
.stats{display:flex;gap:12px;margin-bottom:28px;flex-wrap:wrap}
.stat{background:rgba(255,255,255,.06);border:1px solid rgba(255,255,255,.1);border-radius:14px;padding:16px 24px;text-align:center;flex:1;min-width:120px}
.stat-n{font-size:32px;font-weight:1000}
.stat-l{font-size:11px;font-weight:900;opacity:.4;text-transform:uppercase;letter-spacing:1.5px;margin-top:4px}
.grid{display:grid;grid-template-columns:repeat(auto-fit,minmax(280px,1fr));gap:20px}
.col-title{font-size:12px;font-weight:900;letter-spacing:2px;text-transform:uppercase;opacity:.5;margin-bottom:12px}
.export-btn{display:inline-flex;align-items:center;gap:8px;background:linear-gradient(135deg,#46178f,#7b2fff);color:#fff;border:none;font-family:Nunito,sans-serif;font-size:14px;font-weight:900;padding:12px 22px;border-radius:12px;cursor:pointer;text-decoration:none;margin-bottom:28px}
.export-btn:hover{filter:brightness(1.1)}
</style></head><body><div class="wrap">
<div class="page-title">💬 ${title}</div>
<div class="page-sub">PIN: ${pin} &nbsp;·&nbsp; Raport sesiune Q&amp;A</div>
<a class="export-btn" href="/api/qa-summary/${pin}?export=csv">⬇️ Export CSV</a>
<div class="stats">
  <div class="stat"><div class="stat-n">${qs.length}</div><div class="stat-l">Total</div></div>
  <div class="stat" style="border-color:rgba(70,211,154,.3)"><div class="stat-n" style="color:#46D39A">${approved.length}</div><div class="stat-l">Aprobate</div></div>
  <div class="stat" style="border-color:rgba(226,27,60,.3)"><div class="stat-n" style="color:#e21b3c">${rejected.length}</div><div class="stat-l">Respinse</div></div>
  <div class="stat" style="border-color:rgba(255,165,0,.3)"><div class="stat-n" style="color:orange">${pending.length}</div><div class="stat-l">În așteptare</div></div>
</div>
<div class="grid">
  <div><div class="col-title">✅ Aprobate</div>${renderCards(approved,'#46D39A')}</div>
  <div><div class="col-title">🗑️ Respinse</div>${renderCards(rejected,'#e21b3c')}</div>
  <div><div class="col-title">⏳ În așteptare</div>${renderCards(pending,'orange')}</div>
</div>
</div></body></html>`;
  res.send(html);
});

app.get('/host',         requireAuth, (req,res) => res.sendFile(path.join(__dirname,'public','host.html')));
app.get('/subscription', requireAuth, (req,res) => res.sendFile(path.join(__dirname,'public','my-subscription.html')));
app.get('/pricing',      (req,res)   => res.sendFile(path.join(__dirname,'public','pricing.html')));
app.get('/login',        (req,res)   => res.sendFile(path.join(__dirname,'public','login.html')));
app.get('/register',     (req,res)   => res.sendFile(path.join(__dirname,'public','register.html')));

// ── Game engine ──────────────────────────────────────────────────
const games = {};
function genPin() {
  let pin;
  do { pin = Math.floor(100000 + Math.random() * 900000).toString(); }
  while (games[pin]);
  return pin;
}

function isCorrect(q, answer) {
  if (q.type === 'poll') return null; // polls have no right/wrong answer
  if (q.type === 'slider') {
    const tol=(q.sliderTolerance!==undefined&&q.sliderTolerance!==null)?Number(q.sliderTolerance):0;
    return Math.abs(Number(answer)-q.sliderCorrect)<=tol;
  }
  if (q.type === 'truefalse') {
    const choseTrue = answer === 0 || answer === true || answer === 'true';
    return q.correct === true ? choseTrue : !choseTrue;
  }
  if (q.type === 'typeAnswer') {
    const accepted = Array.isArray(q.correct) ? q.correct : (Array.isArray(q.acceptedAnswers) ? q.acceptedAnswers : []);
    return accepted.some(a => String(a).toLowerCase().trim() === String(answer).toLowerCase().trim());
  }
  if (q.type === 'order') {
    if (!Array.isArray(answer) || !Array.isArray(q.correct)) return false;
    if (answer.length !== q.correct.length) return false;
    return answer.every((v,i) => String(v).toLowerCase().trim() === String(q.correct[i]).toLowerCase().trim());
  }
  if (q.type === 'multi') {
    const sel = Array.isArray(answer) ? answer : [];
    const cor = Array.isArray(q.correct) ? q.correct : [];
    return sel.length === cor.length && cor.every(c => sel.includes(c));
  }
  const sel = Array.isArray(answer) ? answer : [answer];
  const cor = Array.isArray(q.correct) ? q.correct : [q.correct];
  return sel.length > 0 && cor.includes(sel[0]);
}

function calcScore(q, answer, responseTime) {
  if (q.type === 'poll') return 0;
  if (!isCorrect(q, answer)) return 0;
  const timeFraction = Math.max(0, 1 - responseTime / (q.timeLimit * 1000));
  if (q.type === 'slider') {
    const diff = Math.abs(Number(answer) - q.sliderCorrect);
    const range = q.sliderMax - q.sliderMin;
    const accuracy = Math.max(0, 1 - diff / (range * 0.2));
    return Math.round(q.points * 0.5 * accuracy + q.points * 0.5 * accuracy * timeFraction);
  }
  return Math.round(q.points * 0.5 + q.points * 0.5 * timeFraction);
}

function buildDistribution(q, answers) {
  const dist = {};
  Object.values(answers).forEach(({ answer }) => {
    if (q.type === 'truefalse') {
      const k = (answer === 0 || answer === true || answer === 'true') ? 'true' : 'false';
      dist[k] = (dist[k]||0) + 1;
    } else {
      const keys = Array.isArray(answer) ? answer : [answer];
      keys.forEach(k => { dist[String(k)] = (dist[String(k)]||0) + 1; });
    }
  });
  return dist;
}

function startQuestion(pin) {
  const g = games[pin]; if (!g) return;
  const q = g.quiz[g.currentQ];
  g.state = 'question'; g.answers = {}; g.timeLeft = q.timeLimit; g.questionStartTime = Date.now();
  io.to(g.hostId).emit('game:question', { index: g.currentQ, total: g.quiz.length, ...q });
  // For 'order' questions, send the items (from q.correct) shuffled so players don't see the answer
  const playerAnswers = q.type === 'order'
    ? [...(q.correct || [])].sort(() => Math.random() - 0.5)
    : q.answers;
  Object.keys(g.players).forEach(sid => io.to(sid).emit('game:question', {
    index: g.currentQ, total: g.quiz.length, question: q.question, type: q.type,
    answers: playerAnswers, timeLimit: q.timeLimit, points: q.points, image: q.image||'',
    sliderMin: q.sliderMin, sliderMax: q.sliderMax, sliderStep: q.sliderStep,
  }));
  g.timerRef = setInterval(() => {
    g.timeLeft = Math.max(0, g.timeLeft - 1);
    io.to(pin).emit('game:tick', g.timeLeft);
    if (g.timeLeft <= 0) { clearInterval(g.timerRef); revealAnswers(pin); }
  }, 1000);
}

function revealAnswers(pin) {
  const g = games[pin]; if (!g || g.state === 'reveal') return;
  clearInterval(g.timerRef); g.state = 'reveal';
  const q = g.quiz[g.currentQ];
  const prevRanks = {};
  Object.values(g.players).sort((a,b) => b.score - a.score).forEach((p,i) => { prevRanks[p.name] = i+1; });
  const results = {};
  const isPoll = q.type === 'poll';
  Object.entries(g.answers).forEach(([sid,{answer,responseTime}]) => {
    const p = g.players[sid]; if (!p) return;
    const pts = isPoll ? 0 : (g.isTestMode
      ? (isCorrect(q, answer) ? q.points : 0)
      : calcScore(q, answer, responseTime||0));
    const correct = isCorrect(q, answer); // null for poll
    if (!isPoll) p.streak = correct ? (p.streak||0)+1 : 0;
    p.score += pts;
    results[sid] = { pts, correct, streak: p.streak, score: p.score };
  });
  Object.keys(g.players).forEach(sid => {
    if (!results[sid]) {
      if (!isPoll) g.players[sid].streak = 0;
      results[sid] = { pts:0, correct: isPoll ? null : false, streak:0, score:g.players[sid].score };
    }
  });
  if (g.questionLog) {
    g.questionLog.push({
      question: q.question,
      type:     q.type,
      answers:  q.answers || [],
      correct:  q.correct,
      playerAnswers: Object.entries(g.answers).map(([sid, {answer}]) => ({
        name:    (g.players[sid] || {}).name    || '?',
        avatar:  (g.players[sid] || {}).avatar  || '❓',
        answer,
        correct: isCorrect(q, answer),
        pts:     results[sid] ? results[sid].pts : 0
      }))
    });
  }

  const leaderboard = Object.values(g.players).sort((a,b) => b.score - a.score)
    .map((p,i) => ({ rank:i+1, name:p.name, score:p.score, avatar:p.avatar, change: (prevRanks[p.name]||1)-(i+1) }));
  io.to(g.hostId).emit('game:reveal', {
    correct: q.correct, sliderCorrect: q.sliderCorrect, leaderboard,
    answerCount: Object.keys(g.answers).length, totalPlayers: Object.keys(g.players).length,
    correctCount: Object.values(results).filter(r => r.correct).length,
    distribution: buildDistribution(q, g.answers), answers: q.answers,
    explanation: q.explanation||'', question: q.question||'',
    qType: q.type, questionIdx: g.currentQ, totalQuestions: g.quiz.length,
    isTestMode: !!g.isTestMode, showReveal: !!g.showReveal,
  });
  Object.entries(results).forEach(([sid, res]) => io.to(sid).emit('player:result', { ...res, leaderboard, testMode:g.isTestMode }));
}

function endGame(pin) {
  const g = games[pin]; if (!g) return;
  g.state = 'finished';
  const maxPossible = g.isTestMode ? g.quiz.reduce((sum,q)=>sum+(q.points||1000),0) : null;
  const leaderboard = Object.values(g.players).sort((a,b) => b.score - a.score)
    .map((p,i) => {
      let grade = null;
      if (g.isTestMode && maxPossible > 0) {
        const pct = p.score / maxPossible;
        const base = g.basePoints || 0;
        const maxG = g.gradingScale === '0-100' ? 100 : 10;
        grade = g.gradingScale === '0-100'
          ? Math.round(base + pct*(maxG-base))
          : +(base + pct*(maxG-base)).toFixed(2);
      }
      return { rank:i+1, name:p.name, score:p.score, avatar:p.avatar, grade };
    });
  if (g.quizId && g.questionLog && g.questionLog.length > 0) {
    const sessId = uid();
    const saveUserId = g.userId || 0;
    db.execute(
      `INSERT INTO quiz_sessions (id, quiz_id, user_id, pin, player_count, players, questions)
       VALUES (?, ?, ?, ?, ?, ?, ?)`,
      [sessId, g.quizId, saveUserId, pin, leaderboard.length,
       JSON.stringify(leaderboard), JSON.stringify(g.questionLog)]
    ).catch(e => console.error('save session error:', e.message));
  }
  io.to(pin).emit('game:finished', { leaderboard, testMode:g.isTestMode });
}

// ── Socket.io events ─────────────────────────────────────────────
io.on('connection', socket => {
  socket.on('host:create', (payload, cb) => {
    const quiz         = Array.isArray(payload) ? payload : (payload.quiz || []);
    const quizId       = Array.isArray(payload) ? null    : (payload.quizId || null);
    const isTestMode   = Array.isArray(payload) ? false   : !!(payload.isTestMode);
    const gradingScale = Array.isArray(payload) ? '0-10'  : (payload.gradingScale || '0-10');
    const showReveal   = Array.isArray(payload) ? true    : (payload.showReveal !== undefined ? !!payload.showReveal : !isTestMode);
    const basePoints   = Array.isArray(payload) ? 0       : (parseFloat(payload.basePoints) || 0);
    const rawCustomPin = Array.isArray(payload) ? null    : (payload.customPin || null);
    const userId = socket.request?.user?.id || null;
    let pin;
    if (rawCustomPin) {
      const cp = String(rawCustomPin).trim().replace(/\D/g, '');
      if (cp.length >= 4 && cp.length <= 8) {
        if (games[cp]) return cb({ error: 'PIN-ul ales este deja în uz. Alege altul.' });
        pin = cp;
      } else {
        return cb({ error: 'PIN-ul trebuie să fie 4-8 cifre.' });
      }
    } else {
      pin = genPin();
    }
    games[pin] = {
      pin, quiz, quizId, userId, isTestMode, gradingScale, showReveal, basePoints,
      hostId: socket.id, players:{}, state:'lobby',
      currentQ:0, answers:{}, timeLeft:0, timerRef:null,
      questionLog: []
    };
    socket.join(pin); socket.data.pin = pin; socket.data.role = 'host';
    cb({ pin });
  });
  socket.on('host:updateQuiz', quiz => {
    const g = games[socket.data.pin];
    if (g && g.hostId === socket.id && g.state === 'lobby') g.quiz = quiz;
  });
  socket.on('host:start', () => {
    const g = games[socket.data.pin];
    if (!g || g.hostId !== socket.id || g.quiz.length === 0) return;
    g.state = 'starting'; io.to(socket.data.pin).emit('game:starting');
    setTimeout(() => startQuestion(socket.data.pin), 3000);
  });
  socket.on('host:updateSettings', (data) => {
    const g = games[socket.data.pin];
    if (!g || g.hostId !== socket.id) return;
    if (data.showReveal !== undefined) g.showReveal = !!data.showReveal;
    if (data.basePoints !== undefined) g.basePoints = Math.max(0, parseFloat(data.basePoints) || 0);
  });
  socket.on('host:next', () => {
    const g = games[socket.data.pin];
    if (!g || g.hostId !== socket.id || g.state !== 'reveal') return;
    g.currentQ++;
    if (g.currentQ >= g.quiz.length) endGame(socket.data.pin);
    else startQuestion(socket.data.pin);
  });
  socket.on('host:reveal', () => {
    const g = games[socket.data.pin];
    if (!g || g.hostId !== socket.id || g.state !== 'question') return;
    clearInterval(g.timerRef); revealAnswers(socket.data.pin);
  });
  socket.on('host:end', () => {
    const pin = socket.data.pin; const g = games[pin];
    if (!g || g.hostId !== socket.id) return;
    clearInterval(g.timerRef); io.to(pin).emit('game:hostLeft');
    delete games[pin]; socket.data.pin = null;
  });
  socket.on('host:kick', playerId => {
    const g = games[socket.data.pin]; if (!g || g.hostId !== socket.id) return;
    io.to(playerId).emit('player:kicked');
    delete g.players[playerId];
    io.to(g.hostId).emit('lobby:update', Object.values(g.players));
  });
  socket.on('player:join', ({ pin, name, avatar, email }, cb) => {
    const g = games[pin]; if (!g) return cb({ error: 'Jocul nu a fost găsit. Verifică PIN-ul.' });
    const existing = Object.entries(g.players).find(([, p]) => p.name.toLowerCase() === name.trim().toLowerCase());
    if (existing) {
      const [oldSid, oldPlayer] = existing;
      if (g.state === 'lobby') return cb({ error: 'Acest nickname este deja luat!' });
      delete g.players[oldSid];
      if (g.answers[oldSid] !== undefined) { g.answers[socket.id] = g.answers[oldSid]; delete g.answers[oldSid]; }
      g.players[socket.id] = { ...oldPlayer, id: socket.id };
      socket.join(pin); socket.data.pin = pin; socket.data.role = 'player'; socket.data.name = name.trim();
      const q = g.quiz[g.currentQ];
      if (g.state === 'question') {
        io.to(socket.id).emit('game:question', { index:g.currentQ, total:g.quiz.length, question:q.question, type:q.type, answers:q.answers, timeLimit:q.timeLimit, points:q.points, image:q.image||'', sliderMin:q.sliderMin, sliderMax:q.sliderMax, sliderStep:q.sliderStep });
        io.to(socket.id).emit('game:tick', g.timeLeft);
      } else if (g.state === 'reveal' || g.state === 'finished') {
        const lb = Object.values(g.players).sort((a,b)=>b.score-a.score).map((p,i)=>({rank:i+1,...p}));
        io.to(socket.id).emit('player:result', { pts:0, correct:false, streak:oldPlayer.streak, score:oldPlayer.score, testMode:g.isTestMode, leaderboard:lb, reconnected:true });
      }
      return cb({ success:true, reconnected:true, score:oldPlayer.score });
    }
    if (g.mode === 'qaonly') {
      const anonName = name && name.trim().length ? name.trim().slice(0,20) : ('Anonim_' + Math.random().toString(36).slice(2,6).toUpperCase());
      const anonAvatar = avatar || '😀';
      g.players[socket.id] = { id:socket.id, name:anonName, avatar:anonAvatar, score:0, streak:0 };
      socket.join(pin); socket.data.pin=pin; socket.data.role='player'; socket.data.name=anonName;
      const approved=(g.qaQuestions||[]).filter(q=>q.status==='approved');
      const playerCount = Object.keys(g.players).length;
      io.to(g.hostId).emit('lobby:update', Object.values(g.players));
      io.to(pin).emit('qa:count', { count: playerCount });
      return cb({ success:true, mode:'qaonly', title:g.title, approvedQuestions:approved, count: playerCount });
    }
    if (g.state !== 'lobby') return cb({ error: 'Jocul a inceput deja.' });
    if (!name.trim().length || name.length > 20) return cb({ error: 'Numele trebuie să aibă 1-20 caractere.' });
    const playerEmail = email && /^[^\s@]+@[^\s@]+\.[^\s@]+$/.test(email.trim()) ? email.trim() : '';
    g.players[socket.id] = { id:socket.id, name:name.trim(), avatar, email:playerEmail, score:0, streak:0 };
    socket.join(pin); socket.data.pin = pin; socket.data.role = 'player'; socket.data.name = name.trim();
    const playerList = Object.values(g.players);
    io.to(g.hostId).emit('lobby:update', playerList);
    io.to(pin).emit('lobby:players', playerList);
    cb({ success: true, mode: g.mode || 'quiz', isTestMode: !!g.isTestMode });
  });
  socket.on('player:answer', answer => {
    const g = games[socket.data.pin]; if (!g || g.state !== 'question') return;
    if (g.answers[socket.id] !== undefined) return;
    g.answers[socket.id] = { answer, responseTime: Date.now() - (g.questionStartTime || Date.now()) };
    const count = Object.keys(g.answers).length, total = Object.keys(g.players).length;
    io.to(g.hostId).emit('host:answerCount', { count, total });
    // For poll type: emit live distribution to host after every vote
    const q = g.quiz[g.currentQ];
    if (q && q.type === 'poll') {
      io.to(g.hostId).emit('host:pollUpdate', {
        distribution: buildDistribution(q, g.answers),
        answers: q.answers,
        count, total
      });
    }
    if (count >= total) { clearInterval(g.timerRef); io.to(g.hostId).emit('host:allAnswered'); revealAnswers(socket.data.pin); }
  });

  socket.on('qa:submit', ({ pin, text, author }) => {
    const g = games[pin];
    if (!g) return;
    if (!text || text.trim().length < 3) return;
    if (!g.qaQuestions) g.qaQuestions = [];
    const q = {
      id: Math.random().toString(36).slice(2, 9),
      text: text.trim().slice(0, 300),
      author: (author || 'Anonim').slice(0, 40),
      status: 'pending',
      ts: Date.now()
    };
    g.qaQuestions.push(q);
    io.to(g.hostId).emit('qaQuestion', q);
    socket.emit('qa:submitted', { id: q.id });
  });

  socket.on('screen:join', ({ pin }) => {
    const g = games[pin];
    if (!g) return;
    socket.join(pin);
    socket.data.pin  = pin;
    socket.data.role = 'screen';
    const approved = (g.qaQuestions || []).filter(q => q.status === 'approved');
    socket.emit('screen:init', {
      title: g.title || 'Q&A Session',
      players: Object.keys(g.players).length,
      approvedQuestions: approved
    });
  });

  socket.on('session:type', ({ pin }, cb) => {
    const g = games[pin];
    if (!g) return cb({ error: 'not found' });
    cb({ mode: g.mode || 'quiz', title: g.title || '' });
  });

  socket.on('qaModerate', ({ pin, id, action }) => {
    const g = games[pin]; if (!g || !g.qaQuestions || g.hostId !== socket.id) return;
    const q = g.qaQuestions.find(x => x.id === id); if (!q) return;
    q.status = action === 'approve' ? 'approved' : 'rejected';
    io.to(g.hostId).emit('qaModerated', { id, status: q.status });
    if (q.status === 'approved') io.to(pin).emit('qaApproved', { id: q.id, text: q.text, author: q.author, avatar: q.avatar||'😀', ts: q.ts||Date.now() });
  });
  socket.on('qa:moderate', ({ pin, id, action }) => {
    const g = games[pin];
    if (!g || !g.qaQuestions) return;
    if (g.hostId !== socket.id) return;
    const q = g.qaQuestions.find(x => x.id === id);
    if (!q) return;
    q.status = action === 'approve' ? 'approved' : 'rejected';
    io.to(g.hostId).emit('qaModerated', { id, status: q.status });
    if (q.status === 'approved') {
      io.to(pin).emit('qaApproved', { id: q.id, text: q.text, author: q.author, avatar: q.avatar||'😀', ts: q.ts||Date.now() });
    }
  });

  socket.on('qa:react', ({ pin, qId, emoji }) => {
    const g = games[pin];
    if (!g || !g.qaQuestions) return;
    const q = g.qaQuestions.find(x => x.id === qId && x.status === 'approved');
    if (!q) return;
    const allowed = ['👍','❤️','🔥','😂','👏'];
    if (!allowed.includes(emoji)) return;
    if (!q.reactions) q.reactions = {};
    q.reactions[emoji] = (q.reactions[emoji] || 0) + 1;
    io.to(g.hostId).emit('qa:reacted', { qId, reactions: q.reactions });
  });

  socket.on('qaroom:create', ({ title }, cb) => {
    const pin = genPin();
    games[pin] = {
      pin, quiz: [], hostId: socket.id, players: {}, state: 'lobby',
      currentQ: 0, answers: {}, timeLeft: 0, timerRef: null,
      qaQuestions: [],
      mode: 'qaonly',
      title: (title || 'Q&A Session').slice(0, 60),
      userId: socket.request.user ? socket.request.user.id : null,
      createdAt: Date.now(),
      hostOffline: false
    };
    socket.join(pin);
    socket.data.pin = pin;
    socket.data.role = 'host';
    cb({ pin });
  });

  socket.on('qaroom:rejoin', ({ pin }, cb) => {
    const g = games[pin];
    if (!g)                    return cb({ error: 'Sesiunea nu mai există.' });
    if (g.mode !== 'qaonly')   return cb({ error: 'Nu este o sesiune Q&A.' });
    g.hostId      = socket.id;
    g.hostOffline = false;
    socket.join(pin);
    socket.data.pin  = pin;
    socket.data.role = 'host';
    cb({
      success:     true,
      pin:         g.pin,
      title:       g.title,
      questions:   g.qaQuestions || [],
      playerCount: Object.keys(g.players).length
    });
  });

  socket.on('qaroom:join', ({ pin, name }, cb) => {
    const g = games[pin];
    if (!g) return cb({ error: 'Sesiunea Q&A nu a fost găsită. Verifică codul.' });
    if (g.mode !== 'qaonly') return cb({ error: 'Acesta nu este un room Q&A.' });
    if (!name || !name.trim().length || name.length > 20)
      return cb({ error: 'Numele trebuie să aibă 1-20 caractere.' });
    g.players[socket.id] = { id: socket.id, name: name.trim(), score: 0, streak: 0 };
    socket.join(pin);
    socket.data.pin = pin;
    socket.data.role = 'player';
    socket.data.name = name.trim();
    const playerList = Object.values(g.players);
    io.to(g.hostId).emit('lobby:update', playerList);
    const approved = (g.qaQuestions || []).filter(q => q.status === 'approved');
    cb({ success: true, title: g.title, approvedQuestions: approved });
  });

  socket.on('qaroom:close', async ({ pin }) => {
    const g = games[pin];
    if (!g || g.hostId !== socket.id) return;
    io.to(pin).emit('qaroom:closed');
    clearInterval(g.timerRef);
    // Persist Q&A session to DB before removing from memory
    if (g.userId && !g._qaSaved) {
      g._qaSaved = true;
      try {
        const sid = Math.random().toString(36).slice(2,9) + Math.random().toString(36).slice(2,9);
        await db.execute(
          `INSERT INTO qa_sessions (id, user_id, pin, title, created_at, closed_at, player_count, questions)
           VALUES (?, ?, ?, ?, ?, NOW(), ?, ?)`,
          [sid, g.userId, g.pin, g.title||'Q&A Session',
           g.createdAt ? new Date(g.createdAt) : new Date(),
           Object.keys(g.players).length,
           JSON.stringify(g.qaQuestions||[])]
        );
      } catch(e) { console.error('qa_sessions save error:', e.message); }
    }
    delete games[pin];
  });

  socket.on('disconnect', () => {
    const { pin, role } = socket.data; if (!pin || !games[pin]) return;
    const g = games[pin];
    if (role === 'host') {
      if (g.mode === 'qaonly') {
        g.hostOffline = true;
        g.hostSocketId = null;
      } else {
        io.to(pin).emit('game:hostLeft'); clearInterval(g.timerRef); delete games[pin];
      }
    } else if (g.players[socket.id]) {
      delete g.players[socket.id];
      if (g.state === 'lobby') {
        const pl = Object.values(g.players);
        io.to(g.hostId).emit('lobby:update', pl); io.to(pin).emit('lobby:players', pl);
        if (g.mode === 'qaonly') io.to(pin).emit('qa:count', { count: pl.length });
      }
    }
  });
});

// ── SPA catch-all ────────────────────────────────────────────────
app.get('/screen',  (_,   res) => res.sendFile(path.join(__dirname, 'public', 'screen.html')));

app.get('/api/qa-sessions', requireAuth, (req, res) => {
  const knownPins = (req.query.pins || '').split(',').filter(Boolean);
  const sessions = Object.values(games)
    .filter(g => g.mode === 'qaonly' && knownPins.includes(g.pin))
    .map(g => ({
      pin:         g.pin,
      title:       g.title || 'Q&A Session',
      createdAt:   g.createdAt,
      hostOffline: g.hostOffline || false,
      playerCount: Object.keys(g.players).length,
      approved:    (g.qaQuestions||[]).filter(q=>q.status==='approved').length,
      pending:     (g.qaQuestions||[]).filter(q=>q.status==='pending').length,
      total:       (g.qaQuestions||[]).length
    }));
  res.json(sessions);
});

app.get('/qa-host', requireAuth, (req, res) => res.sendFile(path.join(__dirname, 'public', 'qa-host.html')));
app.get('/play*', (_, res) => res.sendFile(path.join(__dirname, 'public', 'player.html')));
app.get('*',      (_, res) => res.sendFile(path.join(__dirname, 'public', 'index.html')));

const PORT = process.env.PORT || 3000;
server.listen(PORT, () => {
  console.log(`\n🎮 QuizLive running at http://localhost:${PORT}`);
  console.log(`  Host  → http://localhost:${PORT}/host`);
  console.log(`  Play  → http://localhost:${PORT}/play\n`);
});
