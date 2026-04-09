require('dotenv').config();
const express = require('express');
const router  = express.Router();
const Stripe  = require('stripe');
const db      = require('./db');

const stripe = Stripe(process.env.STRIPE_SECRET_KEY);

// ── Plan definitions ────────────────────────────────────────────
const PLANS = {
  free: { features:['quiz_basic','leaderboard'], limits:{ quizzes:3, participants:20, admins:1 } },
  pro:  { features:['quiz_basic','quiz_advanced','leaderboard','export_csv','slido_polls','slido_qa','slido_wordcloud','branding'], limits:{ quizzes:-1, participants:200, admins:1 },
    prices:{ monthly: process.env.STRIPE_PRO_MONTHLY, annual: process.env.STRIPE_PRO_ANNUAL } },
  team: { features:['quiz_basic','quiz_advanced','leaderboard','export_csv','slido_polls','slido_qa','slido_wordcloud','branding','team_library','advanced_reports','priority_support'], limits:{ quizzes:-1, participants:500, admins:10 },
    prices:{ monthly: process.env.STRIPE_TEAM_MONTHLY, annual: process.env.STRIPE_TEAM_ANNUAL } }
};
module.exports.PLANS = PLANS;

function requireAuth(req, res, next) {
  if (req.user) return next();
  res.status(401).json({ error: 'Not authenticated' });
}

// ── Helper: ensure Stripe customer exists for user ──────────────
async function ensureCustomer(user) {
  if (user.stripe_customer_id) return user.stripe_customer_id;
  const customer = await stripe.customers.create({ email: user.email, name: user.name, metadata: { userId: String(user.id) } });
  await db.execute('UPDATE users SET stripe_customer_id=? WHERE id=?', [customer.id, user.id]);
  return customer.id;
}

// ── GET /api/subscription ───────────────────────────────────────
router.get('/', requireAuth, async (req, res) => {
  try {
    const [rows] = await db.execute(
      `SELECT * FROM subscriptions WHERE user_id=? AND status IN ('active','trialing','past_due') ORDER BY created_at DESC LIMIT 1`,
      [req.user.id]
    );
    const sub = rows[0];
    const plan = sub ? sub.plan : (req.user.plan || 'free');
    res.json({
      plan,
      status:            sub ? sub.status : 'active',
      billing:           sub ? sub.billing_interval : 'monthly',
      amount:            sub ? sub.amount : 0,
      currency:          sub ? sub.currency : 'eur',
      currentPeriodEnd:  sub ? new Date(sub.current_period_end * 1000).toISOString() : null,
      currentPeriodStart:sub ? new Date(sub.current_period_start * 1000).toISOString() : null,
      trialEnd:          sub && sub.trial_end ? new Date(sub.trial_end * 1000).toISOString() : null,
      cancel_at_period_end: sub ? !!sub.cancel_at_period_end : false,
      features:          PLANS[plan]?.features || PLANS.free.features,
      limits:            PLANS[plan]?.limits   || PLANS.free.limits,
    });
  } catch(e) { console.error(e); res.status(500).json({ error: 'Server error' }); }
});

// ── POST /api/subscription/checkout ────────────────────────────
// Creates Checkout Session (new) OR upgrades existing subscription (proration)
router.post('/checkout', requireAuth, async (req, res) => {
  const { plan, interval = 'monthly' } = req.body;
  if (!PLANS[plan] || plan === 'free') return res.status(400).json({ error: 'Invalid plan' });

  const priceId = PLANS[plan].prices[interval];
  if (!priceId) return res.status(400).json({ error: 'Price not configured' });

  try {
    const customerId = await ensureCustomer(req.user);

    // Check if user already has an active subscription → upgrade/downgrade
    const [rows] = await db.execute(
      `SELECT * FROM subscriptions WHERE user_id=? AND status IN ('active','trialing') LIMIT 1`,
      [req.user.id]
    );
    const existing = rows[0];

    if (existing && existing.stripe_subscription_id) {
      // UPGRADE/DOWNGRADE — Stripe handles proration automatically
      const stripeSub = await stripe.subscriptions.retrieve(existing.stripe_subscription_id);
      const updatedSub = await stripe.subscriptions.update(existing.stripe_subscription_id, {
        items: [{ id: stripeSub.items.data[0].id, price: priceId }],
        proration_behavior: 'always_invoice',
        payment_behavior: 'default_incomplete',
        expand: ['latest_invoice.payment_intent'],
      });

      const newAmount = updatedSub.items.data[0].price.unit_amount;
      await db.execute(
        `UPDATE subscriptions SET plan=?, billing_interval=?, amount=?, status=? WHERE id=?`,
        [plan, interval, newAmount, updatedSub.status, existing.id]
      );
      await db.execute('UPDATE users SET plan=? WHERE id=?', [plan, req.user.id]);

      return res.json({ upgraded: true, plan });
    }

    // NEW subscription → Stripe Checkout Session with 14-day trial
    const session = await stripe.checkout.sessions.create({
      customer: customerId,
      mode: 'subscription',
      payment_method_types: ['card'],
      line_items: [{ price: priceId, quantity: 1 }],
      subscription_data: { trial_period_days: 10, metadata: { userId: String(req.user.id), plan } },
      success_url: `${process.env.APP_URL}/host?subscribed=1&plan=${plan}`,
      cancel_url:  `${process.env.APP_URL}/pricing?cancelled=1`,
      metadata: { userId: String(req.user.id), plan },
      allow_promotion_codes: true,
    });
    res.json({ url: session.url });
  } catch(e) { console.error(e); res.status(500).json({ error: e.message }); }
});

// ── POST /api/subscription/cancel ──────────────────────────────
router.post('/cancel', requireAuth, async (req, res) => {
  try {
    const [rows] = await db.execute(
      `SELECT * FROM subscriptions WHERE user_id=? AND status IN ('active','trialing') LIMIT 1`,
      [req.user.id]
    );
    if (!rows[0]) return res.json({ error: 'No active subscription' });
    const sub = rows[0];
    await stripe.subscriptions.update(sub.stripe_subscription_id, { cancel_at_period_end: true });
    await db.execute('UPDATE subscriptions SET cancel_at_period_end=1 WHERE id=?', [sub.id]);
    res.json({ cancelled: true, accessUntil: new Date(sub.current_period_end * 1000).toISOString() });
  } catch(e) { console.error(e); res.status(500).json({ error: e.message }); }
});

// ── POST /api/subscription/resume ──────────────────────────────
router.post('/resume', requireAuth, async (req, res) => {
  try {
    const [rows] = await db.execute(
      `SELECT * FROM subscriptions WHERE user_id=? AND cancel_at_period_end=1 LIMIT 1`,
      [req.user.id]
    );
    if (!rows[0]) return res.json({ error: 'No subscription to resume' });
    const sub = rows[0];
    await stripe.subscriptions.update(sub.stripe_subscription_id, { cancel_at_period_end: false });
    await db.execute('UPDATE subscriptions SET cancel_at_period_end=0 WHERE id=?', [sub.id]);
    res.json({ resumed: true });
  } catch(e) { console.error(e); res.status(500).json({ error: e.message }); }
});

// ── POST /api/subscription/portal ──────────────────────────────
router.post('/portal', requireAuth, async (req, res) => {
  try {
    if (!req.user.stripe_customer_id) return res.json({ error: 'No billing account' });
    const session = await stripe.billingPortal.sessions.create({
      customer: req.user.stripe_customer_id,
      return_url: `${process.env.APP_URL}/subscription`,
    });
    res.json({ url: session.url });
  } catch(e) { console.error(e); res.status(500).json({ error: e.message }); }
});

// ── GET /api/subscription/usage ─────────────────────────────────
router.get('/usage', requireAuth, async (req, res) => {
  try {
    const [rows] = await db.execute('SELECT COUNT(*) as cnt FROM quizzes WHERE user_id=?', [req.user.id]);
    res.json({ quizCount: rows[0].cnt });
  } catch(e) { res.status(500).json({ error: e.message }); }
});

// ── GET /api/subscription/invoices ──────────────────────────────
router.get('/invoices', requireAuth, async (req, res) => {
  try {
    const [rows] = await db.execute(
      'SELECT * FROM invoices WHERE user_id=? ORDER BY created_at DESC LIMIT 20',
      [req.user.id]
    );
    res.json({ invoices: rows });
  } catch(e) { res.status(500).json({ error: e.message }); }
});

// ── POST /api/subscription/webhook ──────────────────────────────
// !! Mount BEFORE express.json() with raw body parser !!
router.post('/webhook', express.raw({ type: 'application/json' }), async (req, res) => {
  const sig = req.headers['stripe-signature'];
  let event;
  try {
    event = stripe.webhooks.constructEvent(req.body, sig, process.env.STRIPE_WEBHOOK_SECRET);
  } catch(e) {
    console.error('Webhook signature failed:', e.message);
    return res.status(400).send(`Webhook Error: ${e.message}`);
  }

  try {
    switch (event.type) {

      case 'checkout.session.completed': {
        const session = event.data.object;
        if (session.mode !== 'subscription') break;
        const userId = session.metadata?.userId || session.subscription_data?.metadata?.userId;
        const plan   = session.metadata?.plan   || session.subscription_data?.metadata?.plan || 'pro';
        if (!userId) break;
        const stripeSub = await stripe.subscriptions.retrieve(session.subscription);
        const item = stripeSub.items.data[0];
        await db.execute(`
          INSERT INTO subscriptions
            (user_id, stripe_subscription_id, stripe_customer_id, plan, status, billing_interval,
             amount, currency, current_period_start, current_period_end, trial_end)
          VALUES (?,?,?,?,?,?,?,?,?,?,?)
          ON DUPLICATE KEY UPDATE
            plan=VALUES(plan), status=VALUES(status), billing_interval=VALUES(billing_interval),
            amount=VALUES(amount), current_period_start=VALUES(current_period_start),
            current_period_end=VALUES(current_period_end), trial_end=VALUES(trial_end)`,
          [userId, session.subscription, session.customer, plan,
           stripeSub.status,
           item.price.recurring.interval === 'year' ? 'annual' : 'monthly',
           item.price.unit_amount, item.price.currency,
           stripeSub.current_period_start, stripeSub.current_period_end,
           stripeSub.trial_end || null]
        );
        await db.execute('UPDATE users SET plan=? WHERE id=?', [plan, userId]);
        break;
      }

      case 'invoice.payment_succeeded': {
        const inv = event.data.object;
        if (inv.billing_reason === 'subscription_create' || inv.billing_reason === 'subscription_cycle') {
          const [rows] = await db.execute(
            'SELECT id, user_id FROM subscriptions WHERE stripe_subscription_id=? LIMIT 1',
            [inv.subscription]
          );
          if (rows[0]) {
            const stripeSub = await stripe.subscriptions.retrieve(inv.subscription);
            await db.execute(
              `UPDATE subscriptions SET status=?, current_period_start=?, current_period_end=? WHERE id=?`,
              [stripeSub.status, stripeSub.current_period_start, stripeSub.current_period_end, rows[0].id]
            );
            await db.execute(`
              INSERT IGNORE INTO invoices (user_id, stripe_invoice_id, amount_paid, currency, status, invoice_pdf, period_start, period_end)
              VALUES (?,?,?,?,?,?,?,?)`,
              [rows[0].user_id, inv.id, inv.amount_paid, inv.currency, 'paid', inv.invoice_pdf, inv.period_start, inv.period_end]
            );
          }
        }
        break;
      }

      case 'invoice.payment_failed': {
        const inv = event.data.object;
        await db.execute(
          `UPDATE subscriptions SET status='past_due' WHERE stripe_subscription_id=?`,
          [inv.subscription]
        );
        const [rows] = await db.execute('SELECT user_id FROM subscriptions WHERE stripe_subscription_id=? LIMIT 1', [inv.subscription]);
        if (rows[0]) {
          await db.execute(`INSERT IGNORE INTO invoices (user_id, stripe_invoice_id, amount_paid, currency, status) VALUES (?,?,?,?,?)`,
            [rows[0].user_id, inv.id, 0, inv.currency, 'failed']);
        }
        break;
      }

      case 'customer.subscription.updated': {
        const s = event.data.object;
        const plan = s.metadata?.plan || 'pro';
        const item = s.items.data[0];
        await db.execute(`
          UPDATE subscriptions SET
            status=?, plan=?, cancel_at_period_end=?,
            current_period_start=?, current_period_end=?,
            amount=?, billing_interval=?, trial_end=?
          WHERE stripe_subscription_id=?`,
          [s.status, plan, s.cancel_at_period_end ? 1 : 0,
           s.current_period_start, s.current_period_end,
           item.price.unit_amount,
           item.price.recurring.interval === 'year' ? 'annual' : 'monthly',
           s.trial_end || null, s.id]
        );
        const [rows] = await db.execute('SELECT user_id FROM subscriptions WHERE stripe_subscription_id=? LIMIT 1', [s.id]);
        if (rows[0]) await db.execute('UPDATE users SET plan=? WHERE id=?', [plan, rows[0].user_id]);
        break;
      }

      case 'customer.subscription.deleted': {
        const s = event.data.object;
        await db.execute(`UPDATE subscriptions SET status='canceled' WHERE stripe_subscription_id=?`, [s.id]);
        const [rows] = await db.execute('SELECT user_id FROM subscriptions WHERE stripe_subscription_id=? LIMIT 1', [s.id]);
        if (rows[0]) await db.execute("UPDATE users SET plan='free' WHERE id=?", [rows[0].user_id]);
        break;
      }
    }
  } catch(e) { console.error('Webhook handler error:', e); }

  res.json({ received: true });
});

module.exports = router;
