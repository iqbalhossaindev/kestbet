const express = require('express');
const multer = require('multer');
const path = require('path');
const fs = require('fs');
const crypto = require('crypto');

const app = express();
const PORT = process.env.PORT || 3000;
const ROOT = __dirname;
const DB_PATH = path.join(ROOT, 'data', 'db.json');
const UPLOAD_DIR = path.join(ROOT, 'uploads');

if (!fs.existsSync(path.dirname(DB_PATH))) fs.mkdirSync(path.dirname(DB_PATH), { recursive: true });
if (!fs.existsSync(UPLOAD_DIR)) fs.mkdirSync(UPLOAD_DIR, { recursive: true });

app.use(express.json({ limit: '10mb' }));
app.use(express.urlencoded({ extended: true }));
app.use('/uploads', express.static(UPLOAD_DIR));
app.use(express.static(path.join(ROOT, 'public')));

const storage = multer.diskStorage({
  destination: (req, file, cb) => cb(null, UPLOAD_DIR),
  filename: (req, file, cb) => {
    const safe = file.originalname.replace(/[^a-zA-Z0-9._-]/g, '-');
    cb(null, `${Date.now()}-${crypto.randomBytes(4).toString('hex')}-${safe}`);
  }
});
const upload = multer({
  storage,
  limits: { fileSize: 5 * 1024 * 1024 },
  fileFilter: (req, file, cb) => {
    const allowed = ['image/png', 'image/jpeg', 'image/webp', 'image/svg+xml'];
    if (!allowed.includes(file.mimetype)) return cb(new Error('Only PNG, JPG, WEBP, or SVG files are allowed.'));
    cb(null, true);
  }
});

function nowIso() {
  return new Date().toISOString();
}

function id(prefix) {
  return `${prefix}_${crypto.randomBytes(8).toString('hex')}`;
}

function hashPassword(password, salt = crypto.randomBytes(12).toString('hex')) {
  const hash = crypto.pbkdf2Sync(password, salt, 120000, 64, 'sha512').toString('hex');
  return `${salt}:${hash}`;
}

function verifyPassword(password, stored) {
  if (!stored || !stored.includes(':')) return false;
  const [salt, hash] = stored.split(':');
  const test = crypto.pbkdf2Sync(password, salt, 120000, 64, 'sha512').toString('hex');
  return crypto.timingSafeEqual(Buffer.from(hash, 'hex'), Buffer.from(test, 'hex'));
}

function readDb() {
  if (!fs.existsSync(DB_PATH)) seedDb();
  return JSON.parse(fs.readFileSync(DB_PATH, 'utf8'));
}

function writeDb(db) {
  fs.writeFileSync(DB_PATH, JSON.stringify(db, null, 2));
}

function sanitizeUser(user) {
  if (!user) return null;
  const { password_hash, two_factor_secret, ...safe } = user;
  return safe;
}

function planExpiry(durationDays) {
  const d = new Date();
  d.setDate(d.getDate() + Number(durationDays || 0));
  return d.toISOString();
}

function activeSubscriptionFor(db, userId) {
  const subs = db.subscriptions.filter(s => s.user_id === userId && s.status === 'Active');
  const active = subs.find(s => new Date(s.expiry_date).getTime() > Date.now());
  if (!active) return null;
  const plan = db.plans.find(p => p.id === active.plan_id);
  return { ...active, plan };
}

function latestPaymentFor(db, userId) {
  return db.payments
    .filter(p => p.user_id === userId)
    .sort((a, b) => new Date(b.submitted_at) - new Date(a.submitted_at))[0] || null;
}

function requireAdmin(db, adminId) {
  const user = db.users.find(u => u.id === adminId);
  return user && user.role === 'admin' && user.account_status === 'active';
}

function validatePredictionPayload(body) {
  const percent = Number(body.win_possibility);
  const level = String(body.possibility_level || '').toLowerCase();
  if (!Number.isFinite(percent)) return 'Win possibility must be a number.';
  if (level === 'high' && (percent < 80 || percent > 100)) return 'High possibility must be between 80% and 100%.';
  if (level === 'medium' && (percent < 60 || percent > 79)) return 'Medium possibility must be between 60% and 79%.';
  if (level === 'low' && (percent < 50 || percent > 59)) return 'Low possibility must be between 50% and 59%.';
  if (!['high', 'medium', 'low'].includes(level)) return 'Possibility level must be high, medium, or low.';
  if (!['Elite', 'Pro', 'Smart'].includes(body.prediction_tag)) return 'Prediction tag must be Elite, Pro, or Smart.';
  return null;
}

function makeQrSvg(secret) {
  const cells = 13;
  let rects = '';
  for (let y = 0; y < cells; y++) {
    for (let x = 0; x < cells; x++) {
      const n = crypto.createHash('sha1').update(`${secret}:${x}:${y}`).digest()[0];
      if (n % 3 === 0 || (x < 3 && y < 3) || (x > 9 && y < 3) || (x < 3 && y > 9)) {
        rects += `<rect x="${x * 8}" y="${y * 8}" width="8" height="8"/>`;
      }
    }
  }
  return `<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 104 104" width="180" height="180"><rect width="104" height="104" fill="#ffffff"/><g fill="#06245c">${rects}</g></svg>`;
}

function seedDb() {
  const created = nowIso();
  const plans = [
    { id: 'plan_silver', name: 'Silver Plan', price: 2, duration_days: 1, status: 'active', created_at: created, updated_at: created },
    { id: 'plan_gold', name: 'Gold Plan', price: 10, duration_days: 7, status: 'active', created_at: created, updated_at: created },
    { id: 'plan_diamond', name: 'Diamond Plan', price: 40, duration_days: 30, status: 'active', created_at: created, updated_at: created },
    { id: 'plan_elite', name: 'Elite Plan', price: 200, duration_days: 365, status: 'active', created_at: created, updated_at: created }
  ];
  const adminId = 'usr_admin';
  const memberId = 'usr_member';
  const userId = 'usr_user';
  const db = {
    users: [
      { id: adminId, name: 'KestBet Panel', email: 'admin@kestbet.local', password_hash: hashPassword('admin123'), auth_provider: 'email', role: 'admin', two_factor_enabled: false, two_factor_secret: '', account_status: 'active', violation_note: '', created_at: created, updated_at: created },
      { id: memberId, name: 'Active Member', email: 'member@kestbet.local', password_hash: hashPassword('member123'), auth_provider: 'email', role: 'user', two_factor_enabled: false, two_factor_secret: '', account_status: 'active', violation_note: '', created_at: created, updated_at: created },
      { id: userId, name: 'Trial User', email: 'user@kestbet.local', password_hash: hashPassword('user123'), auth_provider: 'email', role: 'user', two_factor_enabled: false, two_factor_secret: '', account_status: 'active', violation_note: '', created_at: created, updated_at: created }
    ],
    plans,
    subscriptions: [
      { id: 'sub_member', user_id: memberId, plan_id: 'plan_gold', status: 'Active', start_date: created, expiry_date: planExpiry(7), created_at: created, updated_at: created }
    ],
    payments: [],
    predictions: [
      { id: 'pred_1', match_title: 'Blue City vs Royal United', sport_type: 'Football', team_one_name: 'Blue City', team_one_logo: '/assets/logos/blue-city.svg', team_two_name: 'Royal United', team_two_logo: '/assets/logos/royal-united.svg', predicted_winner: 'Blue City', win_possibility: 86, possibility_level: 'high', prediction_tag: 'Elite', prediction_date: created.slice(0, 10), onexbet_betslip: 'KB-ELITE-1X-83491', melbet_betslip: 'https://example.com/melbet-slip', status: 'Active', result_status: 'Pending', result_note: '', result_updated_at: '', created_at: created, updated_at: created },
      { id: 'pred_2', match_title: 'Dhaka Titans vs Karachi Stars', sport_type: 'Cricket', team_one_name: 'Dhaka Titans', team_one_logo: '/assets/logos/dhaka-titans.svg', team_two_name: 'Karachi Stars', team_two_logo: '/assets/logos/karachi-stars.svg', predicted_winner: 'Dhaka Titans', win_possibility: 72, possibility_level: 'medium', prediction_tag: 'Pro', prediction_date: created.slice(0, 10), onexbet_betslip: 'https://example.com/1xbet-slip', melbet_betslip: 'KB-PRO-MB-21908', status: 'Active', result_status: 'Won', result_note: 'Result updated by panel.', result_updated_at: created, created_at: created, updated_at: created },
      { id: 'pred_3', match_title: 'Yellow FC vs North Riders', sport_type: 'Football', team_one_name: 'Yellow FC', team_one_logo: '/assets/logos/yellow-fc.svg', team_two_name: 'North Riders', team_two_logo: '/assets/logos/north-riders.svg', predicted_winner: 'North Riders', win_possibility: 55, possibility_level: 'low', prediction_tag: 'Smart', prediction_date: created.slice(0, 10), onexbet_betslip: 'KB-SMART-1X-55201', melbet_betslip: 'KB-SMART-MB-55201', status: 'Active', result_status: 'Lost', result_note: 'Previous sample result.', result_updated_at: created, created_at: created, updated_at: created }
    ],
    reviews: [
      { id: 'rev_1', name: 'Aarav Sharma', country: 'India', rating: 5, review_text: 'KestBet has a clean layout and the prediction details are easy to understand. The subscription page is simple and professional.', status: 'active', created_at: created, updated_at: created },
      { id: 'rev_2', name: 'Rohan Mehta', country: 'India', rating: 5, review_text: 'The betting page is well organized. I like that the predictions, win possibility, and bet slip options are shown clearly.', status: 'active', created_at: created, updated_at: created },
      { id: 'rev_3', name: 'Arjun Patel', country: 'India', rating: 4, review_text: 'The website feels premium and easy to use. The plan system is clear, and the payment submission process is simple.', status: 'active', created_at: created, updated_at: created },
      { id: 'rev_4', name: 'Vikram Singh', country: 'India', rating: 5, review_text: 'KestBet looks professional and gives a smooth user experience. The bet slip loading feature is useful for subscribed users.', status: 'active', created_at: created, updated_at: created },
      { id: 'rev_5', name: 'Rahim Uddin', country: 'Bangladesh', rating: 5, review_text: 'The subscription plans are clear and affordable. The crypto payment system with TXID submission is easy to follow.', status: 'active', created_at: created, updated_at: created },
      { id: 'rev_6', name: 'Tanvir Hasan', country: 'Bangladesh', rating: 4, review_text: 'I like the clean blue and yellow design. The website looks serious, premium, and simple to navigate.', status: 'active', created_at: created, updated_at: created },
      { id: 'rev_7', name: 'Mahmud Rahman', country: 'Bangladesh', rating: 5, review_text: 'The prediction cards are well designed. Team logos, win possibility, and date are shown in a professional way.', status: 'active', created_at: created, updated_at: created },
      { id: 'rev_8', name: 'Sajid Islam', country: 'Bangladesh', rating: 5, review_text: 'The account area is simple and useful. I can see my active plan, expiry date, and available predictions clearly.', status: 'active', created_at: created, updated_at: created },
      { id: 'rev_9', name: 'Hamza Khan', country: 'Pakistan', rating: 5, review_text: 'The platform looks clean and trustworthy. The plan page feels premium, especially the Diamond and Elite plans.', status: 'active', created_at: created, updated_at: created },
      { id: 'rev_10', name: 'Bilal Ahmed', country: 'Pakistan', rating: 4, review_text: 'KestBet has a smooth flow from login to subscription and betting page. The review system makes payment confirmation clear.', status: 'active', created_at: created, updated_at: created }
    ]
  };
  writeDb(db);
}

seedDbIfMissing();
function seedDbIfMissing() {
  if (!fs.existsSync(DB_PATH)) seedDb();
}

app.get('/', (req, res) => res.redirect('/login.html'));

app.get('/api/public/plans', (req, res) => {
  const db = readDb();
  res.json(db.plans.filter(p => p.status === 'active'));
});

app.get('/api/public/reviews', (req, res) => {
  const db = readDb();
  res.json(db.reviews.filter(r => r.status === 'active'));
});

app.post('/api/auth/register', (req, res) => {
  const db = readDb();
  const { name, email, password } = req.body;
  if (!name || !email || !password) return res.status(400).json({ error: 'Name, email, and password are required.' });
  if (db.users.some(u => u.email.toLowerCase() === email.toLowerCase())) return res.status(409).json({ error: 'This email is already registered.' });
  const user = { id: id('usr'), name, email: email.toLowerCase(), password_hash: hashPassword(password), auth_provider: 'email', role: 'user', two_factor_enabled: false, two_factor_secret: '', account_status: 'active', violation_note: '', created_at: nowIso(), updated_at: nowIso() };
  db.users.push(user);
  writeDb(db);
  res.json({ user: sanitizeUser(user), activeSubscription: null, latestPayment: null });
});

app.post('/api/auth/login', (req, res) => {
  const db = readDb();
  const { email, password } = req.body;
  const user = db.users.find(u => u.email.toLowerCase() === String(email || '').toLowerCase());
  if (!user || !verifyPassword(password || '', user.password_hash)) return res.status(401).json({ error: 'Invalid email or password.' });
  if (user.account_status === 'suspended' || user.account_status === 'deactivated') return res.status(403).json({ error: 'Your account access has been restricted. Please contact support.', user: sanitizeUser(user) });
  res.json({ user: sanitizeUser(user), requiresTwoFactor: user.two_factor_enabled, activeSubscription: activeSubscriptionFor(db, user.id), latestPayment: latestPaymentFor(db, user.id) });
});

app.post('/api/auth/social', (req, res) => {
  const db = readDb();
  const provider = ['google', 'microsoft'].includes(req.body.provider) ? req.body.provider : 'google';
  const email = String(req.body.email || '').toLowerCase();
  const name = req.body.name || email.split('@')[0] || `${provider} user`;
  if (!email || !email.includes('@')) return res.status(400).json({ error: 'Enter an email address to simulate social login locally.' });
  let user = db.users.find(u => u.email.toLowerCase() === email);
  if (!user) {
    user = { id: id('usr'), name, email, password_hash: hashPassword(crypto.randomBytes(12).toString('hex')), auth_provider: provider, role: 'user', two_factor_enabled: false, two_factor_secret: '', account_status: 'active', violation_note: '', created_at: nowIso(), updated_at: nowIso() };
    db.users.push(user);
    writeDb(db);
  }
  res.json({ user: sanitizeUser(user), requiresTwoFactor: user.two_factor_enabled, activeSubscription: activeSubscriptionFor(db, user.id), latestPayment: latestPaymentFor(db, user.id) });
});

app.get('/api/me/:userId', (req, res) => {
  const db = readDb();
  const user = db.users.find(u => u.id === req.params.userId);
  if (!user) return res.status(404).json({ error: 'User not found.' });
  res.json({ user: sanitizeUser(user), activeSubscription: activeSubscriptionFor(db, user.id), latestPayment: latestPaymentFor(db, user.id) });
});

app.post('/api/auth/2fa/setup', (req, res) => {
  const db = readDb();
  const user = db.users.find(u => u.id === req.body.userId);
  if (!user) return res.status(404).json({ error: 'User not found.' });
  const secret = crypto.randomBytes(10).toString('hex').toUpperCase();
  user.two_factor_secret = secret;
  user.updated_at = nowIso();
  writeDb(db);
  res.json({ secret, qrSvg: makeQrSvg(secret), demoCode: secret.slice(-6) });
});

app.post('/api/auth/2fa/enable', (req, res) => {
  const db = readDb();
  const user = db.users.find(u => u.id === req.body.userId);
  if (!user) return res.status(404).json({ error: 'User not found.' });
  const expected = String(user.two_factor_secret || '').slice(-6);
  if (String(req.body.code || '').trim().toUpperCase() !== expected) return res.status(400).json({ error: 'Invalid authentication code.' });
  user.two_factor_enabled = true;
  user.updated_at = nowIso();
  writeDb(db);
  res.json({ user: sanitizeUser(user) });
});

app.post('/api/auth/2fa/verify', (req, res) => {
  const db = readDb();
  const user = db.users.find(u => u.id === req.body.userId);
  if (!user) return res.status(404).json({ error: 'User not found.' });
  const expected = String(user.two_factor_secret || '').slice(-6);
  if (String(req.body.code || '').trim().toUpperCase() !== expected) return res.status(400).json({ error: 'Invalid authentication code.' });
  res.json({ ok: true, user: sanitizeUser(user), activeSubscription: activeSubscriptionFor(db, user.id), latestPayment: latestPaymentFor(db, user.id) });
});

app.post('/api/auth/2fa/disable', (req, res) => {
  const db = readDb();
  const user = db.users.find(u => u.id === req.body.userId);
  if (!user) return res.status(404).json({ error: 'User not found.' });
  user.two_factor_enabled = false;
  user.two_factor_secret = '';
  user.updated_at = nowIso();
  writeDb(db);
  res.json({ user: sanitizeUser(user) });
});

app.post('/api/payments/submit', upload.single('screenshot'), (req, res) => {
  const db = readDb();
  const user = db.users.find(u => u.id === req.body.user_id);
  const plan = db.plans.find(p => p.id === req.body.plan_id);
  if (!user || !plan) return res.status(400).json({ error: 'Valid user and plan are required.' });
  if (!['BSC BEP20', 'TRON TRC20'].includes(req.body.network)) return res.status(400).json({ error: 'Select BSC BEP20 or TRON TRC20.' });
  if (!req.body.txid || req.body.txid.trim().length < 8) return res.status(400).json({ error: 'Enter a valid TXID or transaction hash.' });
  const payment = { id: id('pay'), user_id: user.id, plan_id: plan.id, amount: plan.price, network: req.body.network, txid: req.body.txid.trim(), screenshot: req.file ? `/uploads/${req.file.filename}` : '', status: 'Pending Admin Review', admin_note: '', submitted_at: nowIso(), reviewed_at: '' };
  db.payments.push(payment);
  writeDb(db);
  res.json({ payment });
});

app.get('/api/predictions', (req, res) => {
  const db = readDb();
  const user = db.users.find(u => u.id === req.query.userId);
  if (!user || user.account_status !== 'active') return res.status(403).json({ error: 'Access restricted.' });
  const active = activeSubscriptionFor(db, user.id);
  if (!active) return res.status(403).json({ error: 'Subscription required.' });
  const predictions = db.predictions.filter(p => p.status === 'Active');
  res.json(predictions);
});

app.get('/api/results', (req, res) => {
  const db = readDb();
  const user = db.users.find(u => u.id === req.query.userId);
  if (!user || user.account_status !== 'active') return res.status(403).json({ error: 'Access restricted.' });
  const active = activeSubscriptionFor(db, user.id);
  if (!active) return res.status(403).json({ error: 'Subscription required.' });
  const results = db.predictions.filter(p => p.status === 'Active' && ['Pending', 'Won', 'Lost'].includes(p.result_status));
  res.json(results);
});

app.get('/api/dashboard/all', (req, res) => {
  const db = readDb();
  if (!requireAdmin(db, req.query.adminId)) return res.status(403).json({ error: 'Panel access denied.' });
  const safeUsers = db.users.map(sanitizeUser);
  res.json({ users: safeUsers, plans: db.plans, subscriptions: db.subscriptions, payments: db.payments, predictions: db.predictions, reviews: db.reviews });
});

app.post('/api/dashboard/payments/:paymentId/review', (req, res) => {
  const db = readDb();
  if (!requireAdmin(db, req.body.adminId)) return res.status(403).json({ error: 'Panel access denied.' });
  const payment = db.payments.find(p => p.id === req.params.paymentId);
  if (!payment) return res.status(404).json({ error: 'Payment not found.' });
  const action = req.body.action;
  payment.admin_note = req.body.admin_note || '';
  payment.reviewed_at = nowIso();
  if (action === 'approve') {
    const plan = db.plans.find(p => p.id === payment.plan_id);
    if (!plan) return res.status(400).json({ error: 'Plan not found.' });
    payment.status = 'Approved';
    db.subscriptions.filter(s => s.user_id === payment.user_id).forEach(s => {
      if (s.status === 'Active') s.status = 'Expired';
    });
    db.subscriptions.push({ id: id('sub'), user_id: payment.user_id, plan_id: plan.id, status: 'Active', start_date: nowIso(), expiry_date: planExpiry(plan.duration_days), created_at: nowIso(), updated_at: nowIso() });
  } else if (action === 'reject') {
    payment.status = 'Rejected';
  } else {
    return res.status(400).json({ error: 'Action must be approve or reject.' });
  }
  writeDb(db);
  res.json({ payment });
});

app.post('/api/dashboard/users/:userId/status', (req, res) => {
  const db = readDb();
  if (!requireAdmin(db, req.body.adminId)) return res.status(403).json({ error: 'Panel access denied.' });
  const user = db.users.find(u => u.id === req.params.userId);
  if (!user) return res.status(404).json({ error: 'User not found.' });
  if (!['active', 'suspended', 'deactivated'].includes(req.body.account_status)) return res.status(400).json({ error: 'Invalid account status.' });
  user.account_status = req.body.account_status;
  user.violation_note = req.body.violation_note || '';
  user.updated_at = nowIso();
  if (user.account_status !== 'active') {
    db.subscriptions.filter(s => s.user_id === user.id && s.status === 'Active').forEach(s => {
      s.status = 'Expired';
      s.updated_at = nowIso();
    });
  }
  writeDb(db);
  res.json({ user: sanitizeUser(user) });
});

app.post('/api/dashboard/predictions', upload.fields([{ name: 'team_one_logo', maxCount: 1 }, { name: 'team_two_logo', maxCount: 1 }]), (req, res) => {
  const db = readDb();
  if (!requireAdmin(db, req.body.adminId)) return res.status(403).json({ error: 'Panel access denied.' });
  const validation = validatePredictionPayload(req.body);
  if (validation) return res.status(400).json({ error: validation });
  const prediction = {
    id: id('pred'),
    match_title: req.body.match_title,
    sport_type: req.body.sport_type,
    team_one_name: req.body.team_one_name,
    team_one_logo: req.files?.team_one_logo?.[0] ? `/uploads/${req.files.team_one_logo[0].filename}` : req.body.team_one_logo_url || '/assets/logos/blue-city.svg',
    team_two_name: req.body.team_two_name,
    team_two_logo: req.files?.team_two_logo?.[0] ? `/uploads/${req.files.team_two_logo[0].filename}` : req.body.team_two_logo_url || '/assets/logos/royal-united.svg',
    predicted_winner: req.body.predicted_winner,
    win_possibility: Number(req.body.win_possibility),
    possibility_level: req.body.possibility_level.toLowerCase(),
    prediction_tag: req.body.prediction_tag,
    prediction_date: req.body.prediction_date,
    onexbet_betslip: req.body.onexbet_betslip || '',
    melbet_betslip: req.body.melbet_betslip || '',
    status: req.body.status || 'Active',
    result_status: req.body.result_status || 'Pending',
    result_note: req.body.result_note || '',
    result_updated_at: '',
    created_at: nowIso(),
    updated_at: nowIso()
  };
  db.predictions.push(prediction);
  writeDb(db);
  res.json({ prediction });
});

app.post('/api/dashboard/predictions/:predictionId/result', (req, res) => {
  const db = readDb();
  if (!requireAdmin(db, req.body.adminId)) return res.status(403).json({ error: 'Panel access denied.' });
  const prediction = db.predictions.find(p => p.id === req.params.predictionId);
  if (!prediction) return res.status(404).json({ error: 'Prediction not found.' });
  if (!['Pending', 'Won', 'Lost'].includes(req.body.result_status)) return res.status(400).json({ error: 'Invalid result status.' });
  prediction.result_status = req.body.result_status;
  prediction.result_note = req.body.result_note || '';
  prediction.result_updated_at = nowIso();
  prediction.updated_at = nowIso();
  writeDb(db);
  res.json({ prediction });
});

app.delete('/api/dashboard/predictions/:predictionId', (req, res) => {
  const db = readDb();
  if (!requireAdmin(db, req.query.adminId)) return res.status(403).json({ error: 'Panel access denied.' });
  db.predictions = db.predictions.filter(p => p.id !== req.params.predictionId);
  writeDb(db);
  res.json({ ok: true });
});

app.post('/api/dashboard/plans/:planId', (req, res) => {
  const db = readDb();
  if (!requireAdmin(db, req.body.adminId)) return res.status(403).json({ error: 'Panel access denied.' });
  const plan = db.plans.find(p => p.id === req.params.planId);
  if (!plan) return res.status(404).json({ error: 'Plan not found.' });
  plan.name = req.body.name || plan.name;
  plan.price = Number(req.body.price ?? plan.price);
  plan.duration_days = Number(req.body.duration_days ?? plan.duration_days);
  plan.status = req.body.status || plan.status;
  plan.updated_at = nowIso();
  writeDb(db);
  res.json({ plan });
});

app.use((err, req, res, next) => {
  res.status(400).json({ error: err.message || 'Request failed.' });
});

app.listen(PORT, () => {
  console.log(`KestBet is running at http://localhost:${PORT}`);
});
