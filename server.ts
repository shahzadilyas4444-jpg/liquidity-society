import 'dotenv/config';
import express, { type NextFunction, type Request, type Response } from 'express';
import fs from 'node:fs';
import path from 'node:path';
import crypto from 'node:crypto';
import { createServer as createViteServer } from 'vite';
import {
  extractBearer,
  hashSecret,
  signToken,
  verifySecret,
  verifyToken,
} from './server/auth.ts';
import { askTradingAssistant, type ChatTurn } from './server/gemini.ts';
import {
  ALL_ADMIN_PERMISSIONS,
  DEFAULT_DESIGN,
  DEFAULT_PLATFORM_INFO,
  DEFAULT_PRICES,
  DEFAULT_SECTION_ORDER,
  generateReferralCode,
  store,
  stripAdminSecrets,
  stripMemberSecrets,
} from './server/store.ts';
import { buildZipBuffer, collectProjectFiles } from './server/zip.ts';
import type {
  AdminDashboardData,
  AdminPermission,
  BrokerInfo,
  CurrentAdminSession,
  MarketCategory,
  PlanTier,
  PublicSiteData,
  ReviewSentiment,
  SectionId,
  SignalSide,
  UpgradeRequest,
} from './src/types.ts';

const PORT = Number(process.env.PORT) || 3000;
const EMAIL_RE = /^[^\s@]+@[^\s@]+\.[^\s@]+$/;
const VALID_PLANS: PlanTier[] = ['Basic', 'Pro', 'Elite'];
const VALID_MARKETS: MarketCategory[] = ['Forex', 'Gold', 'Crypto'];
const VALID_SIDES: SignalSide[] = ['Buy', 'Sell'];

interface AuthedRequest extends Request {
  authSub?: string;
  authRole?: 'member' | 'admin';
  adminSession?: CurrentAdminSession;
}

function getAdminStatus(): { source: 'env' | 'claimed' | 'unclaimed'; claimed: boolean } {
  const envPass = process.env.ADMIN_PASSCODE?.trim();
  if (envPass) return { source: 'env', claimed: true };
  if (store.getState().adminPassHash) return { source: 'claimed', claimed: true };
  return { source: 'unclaimed', claimed: false };
}

function requireMember(req: AuthedRequest, res: Response, next: NextFunction): void {
  const token = extractBearer(req.headers.authorization);
  const payload = verifyToken(token);
  if (!payload || payload.role !== 'member') {
    res.status(401).json({ error: 'Please sign in to access your member account.' });
    return;
  }
  req.authSub = payload.sub;
  req.authRole = payload.role;
  next();
}

function requireAdmin(req: AuthedRequest, res: Response, next: NextFunction): void {
  const token = extractBearer(req.headers.authorization);
  const payload = verifyToken(token);
  if (!payload || payload.role !== 'admin') {
    res.status(401).json({ error: 'Admin authentication required.' });
    return;
  }

  if (payload.isSuperAdmin) {
    req.authSub = payload.sub;
    req.authRole = 'admin';
    req.adminSession = {
      id: 'owner',
      name: 'Super Admin',
      roleTitle: 'Owner & Lead Desk',
      isSuperAdmin: true,
      permissions: [...ALL_ADMIN_PERMISSIONS],
    };
    next();
    return;
  }

  const record = store.getState().admins.find((a) => a.id === payload.adminId);
  if (!record || !record.active) {
    res.status(403).json({ error: 'This admin account is inactive or was removed.' });
    return;
  }

  req.authSub = payload.sub;
  req.authRole = 'admin';
  req.adminSession = {
    id: record.id,
    name: record.name,
    roleTitle: record.roleTitle,
    isSuperAdmin: false,
    permissions: record.permissions,
  };
  next();
}

function requireAdminPerm(perm: AdminPermission) {
  return (req: AuthedRequest, res: Response, next: NextFunction): void => {
    const sess = req.adminSession;
    if (!sess) {
      res.status(401).json({ error: 'Admin authentication required.' });
      return;
    }
    if (!sess.isSuperAdmin && !sess.permissions.includes(perm)) {
      res.status(403).json({ error: `Permission "${perm}" was not granted to your admin account.` });
      return;
    }
    next();
  };
}

function requireSuperAdmin(req: AuthedRequest, res: Response, next: NextFunction): void {
  if (!req.adminSession?.isSuperAdmin) {
    res.status(403).json({ error: 'Only the Super Admin (Owner) can perform this action.' });
    return;
  }
  next();
}

function buildPublicData(): PublicSiteData {
  const s = store.getState();
  const adminStatus = getAdminStatus();
  const liveSignals = s.signals.filter((sig) => sig.published);
  const rrValues = liveSignals
    .map((sig) => {
      const risk = Math.abs(sig.entry - sig.stopLoss);
      return risk > 0 ? Math.abs(sig.takeProfit - sig.entry) / risk : 0;
    })
    .filter((n) => n > 0);
  const avgRR = rrValues.length
    ? Number((rrValues.reduce((a, b) => a + b, 0) / rrValues.length).toFixed(1))
    : 2.3;

  const activeTeamAdmins = s.admins.filter((a) => a.active);
  return {
    prices: s.prices,
    signals: liveSignals,
    reviews: s.reviews.filter((r) => r.approved),
    platformInfo: s.platformInfo,
    adminCount: 1 + activeTeamAdmins.length,
    adminsPublic: [
      { id: 'owner', name: 'Founder · Super Admin', roleTitle: 'Owner & Lead Desk' },
      ...activeTeamAdmins.map((a) => ({
        id: a.id,
        name: a.name,
        roleTitle: a.roleTitle,
      })),
    ],
    content: s.content,
    sectionOrder: s.sectionOrder,
    hiddenSections: s.hiddenSections,
    design: s.design,
    adminClaimed: adminStatus.claimed,
    stats: {
      membersCount: 50000 + s.members.length,
      liveSignalsCount: liveSignals.length,
      winRatePct: 78,
      avgRR,
    },
  };
}

function buildAdminData(session: CurrentAdminSession): AdminDashboardData {
  const s = store.getState();
  const adminStatus = getAdminStatus();
  return {
    currentAdmin: session,
    admins: session.isSuperAdmin ? s.admins.map(stripAdminSecrets) : [],
    members: session.isSuperAdmin || session.permissions.includes('members') ? s.members.map(stripMemberSecrets) : [],
    signals: session.isSuperAdmin || session.permissions.includes('signals') ? s.signals : [],
    messages: session.isSuperAdmin || session.permissions.includes('messages') ? s.messages : [],
    upgradeRequests: session.isSuperAdmin || session.permissions.includes('members') ? s.upgradeRequests : [],
    reviews: session.isSuperAdmin || session.permissions.includes('reviews') ? s.reviews : [],
    platformInfo: s.platformInfo,
    prices: s.prices,
    content: s.content,
    sectionOrder: s.sectionOrder,
    hiddenSections: s.hiddenSections,
    design: s.design,
    adminSource: adminStatus.source,
  };
}

async function startServer(): Promise<void> {
  const app = express();
  app.use(express.json({ limit: '1mb' }));

  // Public bootstrap
  app.get('/api/site', (_req, res) => {
    res.json(buildPublicData());
  });

  // Public star rating ($1/star) & positive/negative comment submission
  app.post('/api/reviews', (req, res) => {
    const authorName = typeof req.body?.authorName === 'string' ? req.body.authorName.trim() : '';
    const starsNum = Number(req.body?.stars);
    const sentiment: ReviewSentiment =
      req.body?.sentiment === 'negative' ? 'negative' : 'positive';
    const comment = typeof req.body?.comment === 'string' ? req.body.comment.trim() : '';
    const paymentMethod =
      typeof req.body?.paymentMethod === 'string' && req.body.paymentMethod.trim()
        ? req.body.paymentMethod.trim().slice(0, 60)
        : 'USDT TRC20 ($1/star)';
    const referenceNote =
      typeof req.body?.referenceNote === 'string' ? req.body.referenceNote.trim().slice(0, 120) : '';

    if (!authorName || authorName.length < 2 || authorName.length > 50) {
      res.status(400).json({ error: 'Please enter your name (2–50 characters).' });
      return;
    }
    if (![1, 2, 3, 4, 5].includes(starsNum)) {
      res.status(400).json({ error: 'Select between 1 and 5 stars ($1 per star).' });
      return;
    }
    if (!comment || comment.length < 4 || comment.length > 320) {
      res.status(400).json({ error: 'Please write a short comment (4–320 characters).' });
      return;
    }

    const stars = starsNum as 1 | 2 | 3 | 4 | 5;
    const review = {
      id: `rev_${crypto.randomUUID().slice(0, 8)}`,
      authorName,
      stars,
      amountUsd: stars * 1,
      sentiment,
      comment,
      paymentMethod,
      referenceNote: referenceNote || undefined,
      approved: true,
      createdAt: new Date().toISOString(),
    };

    const s = store.getState();
    s.reviews.unshift(review);
    store.commit();
    res.status(201).json({ review, site: buildPublicData() });
  });

  // Contact form submission
  app.post('/api/contact', (req, res) => {
    const name = typeof req.body?.name === 'string' ? req.body.name.trim() : '';
    const email = typeof req.body?.email === 'string' ? req.body.email.trim() : '';
    const message = typeof req.body?.message === 'string' ? req.body.message.trim() : '';

    if (!name || name.length > 60) {
      res.status(400).json({ error: 'Please enter your name (max 60 characters).' });
      return;
    }
    if (!EMAIL_RE.test(email) || email.length > 100) {
      res.status(400).json({ error: 'Please enter a valid email address.' });
      return;
    }
    if (!message || message.length > 500) {
      res.status(400).json({ error: 'Please enter a message (max 500 characters).' });
      return;
    }

    const s = store.getState();
    s.messages.unshift({
      id: `msg_${crypto.randomUUID().slice(0, 8)}`,
      name,
      email,
      message,
      read: false,
      createdAt: new Date().toISOString(),
    });
    store.commit();
    res.status(201).json({ ok: true, message: 'Message delivered to Liquidity Society support.' });
  });

  // Member Registration
  app.post('/api/auth/register', (req, res) => {
    const name = typeof req.body?.name === 'string' ? req.body.name.trim() : '';
    const email = typeof req.body?.email === 'string' ? req.body.email.trim().toLowerCase() : '';
    const password = typeof req.body?.password === 'string' ? req.body.password : '';
    const referralInput =
      typeof req.body?.referralCode === 'string' ? req.body.referralCode.trim().toUpperCase() : '';
    const requestedPlan: PlanTier = VALID_PLANS.includes(req.body?.plan) ? req.body.plan : 'Basic';

    if (!name || name.length < 2 || name.length > 60) {
      res.status(400).json({ error: 'Enter your full name (2-60 characters).' });
      return;
    }
    if (!EMAIL_RE.test(email)) {
      res.status(400).json({ error: 'Enter a valid email address.' });
      return;
    }
    if (password.length < 6) {
      res.status(400).json({ error: 'Password must be at least 6 characters.' });
      return;
    }

    const s = store.getState();
    if (s.members.some((m) => m.email.toLowerCase() === email)) {
      res.status(409).json({ error: 'An account with this email already exists. Please sign in.' });
      return;
    }

    let referredBy: string | undefined;
    if (referralInput) {
      const referrer = s.members.find((m) => m.referralCode.toUpperCase() === referralInput);
      if (referrer) {
        referredBy = referrer.referralCode;
        referrer.directReferrals += 1;
        referrer.teamSize += 1;
      }
    }

    const member = {
      id: `mem_${crypto.randomUUID().slice(0, 8)}`,
      name,
      email,
      passwordHash: hashSecret(password),
      plan: 'Basic' as PlanTier,
      active: true,
      referralCode: generateReferralCode(name),
      referredBy,
      directReferrals: 0,
      teamSize: 0,
      xp: 0,
      doneModules: [],
      riskCap: 2,
      dailyLimit: 3,
      tfaEnabled: false,
      notifications: { signals: true, news: true, rank: false },
      language: 'English' as const,
      currency: 'USD' as const,
      signalFilters: { minRR: 1.5, market: 'All' as const, alerts: 'Push' as const },
      onboarded: false,
      createdAt: new Date().toISOString(),
    };

    if (requestedPlan !== 'Basic') {
      s.upgradeRequests.unshift({
        id: `upg_${crypto.randomUUID().slice(0, 8)}`,
        memberId: member.id,
        memberName: member.name,
        memberEmail: member.email,
        fromPlan: 'Basic',
        toPlan: requestedPlan,
        paymentMethod: 'Free Demo Activation',
        referenceNote: 'Requested during registration',
        amountUsd: s.prices[requestedPlan],
        status: 'pending',
        createdAt: new Date().toISOString(),
      });
    }

    s.members.unshift(member);
    store.commit();

    const token = signToken(member.id, 'member');
    res.status(201).json({ token, member: stripMemberSecrets(member) });
  });

  // Member Login
  app.post('/api/auth/login', (req, res) => {
    const email = typeof req.body?.email === 'string' ? req.body.email.trim().toLowerCase() : '';
    const password = typeof req.body?.password === 'string' ? req.body.password : '';
    if (!email || !password) {
      res.status(400).json({ error: 'Email and password are required.' });
      return;
    }

    const member = store.getState().members.find((m) => m.email.toLowerCase() === email);
    if (!member || !member.passwordHash || !verifySecret(password, member.passwordHash)) {
      res.status(401).json({ error: 'Invalid email or password.' });
      return;
    }
    if (!member.active) {
      res.status(403).json({ error: 'This account is currently suspended. Contact support.' });
      return;
    }

    const token = signToken(member.id, 'member');
    res.json({ token, member: stripMemberSecrets(member) });
  });

  // Get current member
  app.get('/api/member/me', requireMember, (req: AuthedRequest, res) => {
    const member = store.getState().members.find((m) => m.id === req.authSub);
    if (!member) {
      res.status(404).json({ error: 'Member not found.' });
      return;
    }
    res.json({ member: stripMemberSecrets(member) });
  });

  // Update member profile / progress / risk settings
  app.patch('/api/member/me', requireMember, (req: AuthedRequest, res) => {
    const member = store.getState().members.find((m) => m.id === req.authSub);
    if (!member) {
      res.status(404).json({ error: 'Member not found.' });
      return;
    }

    const b = req.body || {};
    if (typeof b.xp === 'number' && b.xp >= 0 && b.xp <= 1000) member.xp = Math.round(b.xp);
    if (Array.isArray(b.doneModules)) {
      member.doneModules = b.doneModules.filter((k: unknown): k is string => typeof k === 'string').slice(0, 50);
    }
    if (typeof b.riskCap === 'number' && b.riskCap >= 0.5 && b.riskCap <= 5) member.riskCap = b.riskCap;
    if (typeof b.dailyLimit === 'number' && b.dailyLimit >= 1 && b.dailyLimit <= 10) member.dailyLimit = b.dailyLimit;
    if (typeof b.tfaEnabled === 'boolean') member.tfaEnabled = b.tfaEnabled;
    if (typeof b.onboarded === 'boolean') member.onboarded = b.onboarded;
    if (['English', 'Urdu', 'Arabic'].includes(b.language)) member.language = b.language;
    if (['USD', 'PKR', 'AED', 'EUR'].includes(b.currency)) member.currency = b.currency;
    if (b.notifications && typeof b.notifications === 'object') {
      member.notifications = {
        signals: Boolean(b.notifications.signals),
        news: Boolean(b.notifications.news),
        rank: Boolean(b.notifications.rank),
      };
    }
    if (b.signalFilters && typeof b.signalFilters === 'object') {
      const minRR = Number(b.signalFilters.minRR);
      const market = ['All', 'Forex', 'Gold', 'Crypto'].includes(b.signalFilters.market)
        ? b.signalFilters.market
        : member.signalFilters.market;
      const alerts = ['Push', 'Email', 'Both'].includes(b.signalFilters.alerts)
        ? b.signalFilters.alerts
        : member.signalFilters.alerts;
      member.signalFilters = {
        minRR: Number.isFinite(minRR) && minRR >= 1 && minRR <= 5 ? minRR : member.signalFilters.minRR,
        market,
        alerts,
      };
    }

    store.commit();
    res.json({ member: stripMemberSecrets(member) });
  });

  // Member plan upgrade / activation request
  app.post('/api/member/upgrade', requireMember, (req: AuthedRequest, res) => {
    const s = store.getState();
    const member = s.members.find((m) => m.id === req.authSub);
    if (!member) {
      res.status(404).json({ error: 'Member not found.' });
      return;
    }

    const toPlan: PlanTier | undefined = VALID_PLANS.includes(req.body?.toPlan) ? req.body.toPlan : undefined;
    const paymentMethod = typeof req.body?.paymentMethod === 'string' ? req.body.paymentMethod.trim() : 'Free Demo Activation';
    const referenceNote = typeof req.body?.referenceNote === 'string' ? req.body.referenceNote.trim().slice(0, 160) : '';
    const instantFreeDemo = Boolean(req.body?.instantDemo);

    if (!toPlan) {
      res.status(400).json({ error: 'Select a valid membership plan.' });
      return;
    }

    if (instantFreeDemo || toPlan === 'Basic') {
      member.plan = toPlan;
      store.commit();
      res.json({ member: stripMemberSecrets(member), activated: true });
      return;
    }

    if (!referenceNote) {
      res.status(400).json({ error: 'Please provide a transaction reference or activation note.' });
      return;
    }

    const requestItem: UpgradeRequest = {
      id: `upg_${crypto.randomUUID().slice(0, 8)}`,
      memberId: member.id,
      memberName: member.name,
      memberEmail: member.email,
      fromPlan: member.plan,
      toPlan,
      paymentMethod,
      referenceNote,
      amountUsd: s.prices[toPlan],
      status: 'pending',
      createdAt: new Date().toISOString(),
    };
    s.upgradeRequests.unshift(requestItem);
    store.commit();
    res.status(201).json({ request: requestItem, activated: false });
  });

  // Gemini AI Trading Assistant
  app.post('/api/ai/chat', async (req, res) => {
    const message = typeof req.body?.message === 'string' ? req.body.message.trim() : '';
    const history: ChatTurn[] = Array.isArray(req.body?.history)
      ? req.body.history
          .filter(
            (item: unknown): item is ChatTurn =>
              Boolean(item) &&
              typeof item === 'object' &&
              ((item as ChatTurn).role === 'user' || (item as ChatTurn).role === 'model') &&
              typeof (item as ChatTurn).text === 'string'
          )
          .slice(-8)
      : [];
    const contextNote = typeof req.body?.context === 'string' ? req.body.context.slice(0, 300) : undefined;

    if (!message || message.length > 1000) {
      res.status(400).json({ error: 'Please enter a question (max 1000 characters).' });
      return;
    }

    try {
      const reply = await askTradingAssistant(message, history, contextNote);
      res.json({ reply });
    } catch (error) {
      const msg = error instanceof Error ? error.message : 'Unable to reach AI Assistant right now.';
      res.status(502).json({ error: msg });
    }
  });

  // Admin: check whether super admin passcode is configured/claimed
  app.get('/api/admin/status', (_req, res) => {
    res.json(getAdminStatus());
  });

  // Admin: first-run claim when ADMIN_PASSCODE env is unset and no hash is stored
  app.post('/api/admin/claim', (req, res) => {
    const status = getAdminStatus();
    if (status.claimed) {
      res.status(409).json({ error: 'Super Admin passcode is already configured. Please log in.' });
      return;
    }
    const passcode = typeof req.body?.passcode === 'string' ? req.body.passcode : '';
    if (passcode.length < 6) {
      res.status(400).json({ error: 'Passcode must be at least 6 characters.' });
      return;
    }
    const s = store.getState();
    s.adminPassHash = hashSecret(passcode);
    store.commit();
    const session: CurrentAdminSession = {
      id: 'owner',
      name: 'Super Admin',
      roleTitle: 'Owner & Lead Desk',
      isSuperAdmin: true,
      permissions: [...ALL_ADMIN_PERMISSIONS],
    };
    const token = signToken('admin', 'admin', {
      adminId: 'owner',
      isSuperAdmin: true,
      permissions: [...ALL_ADMIN_PERMISSIONS],
    });
    res.status(201).json({ token, admin: buildAdminData(session) });
  });

  // Admin: login (Super Admin OR Owner-Invited Team Admin)
  app.post('/api/admin/login', (req, res) => {
    const mode = req.body?.mode === 'team' ? 'team' : 'super';
    const passcode = typeof req.body?.passcode === 'string' ? req.body.passcode : '';
    const username = typeof req.body?.username === 'string' ? req.body.username.trim().toLowerCase() : '';
    const s = store.getState();

    if (mode === 'team') {
      if (!username || !passcode) {
        res.status(400).json({ error: 'Enter your assigned admin username and passcode.' });
        return;
      }
      const record = s.admins.find((a) => a.username.toLowerCase() === username);
      if (!record || !verifySecret(passcode, record.passwordHash)) {
        res.status(401).json({ error: 'Invalid team admin username or passcode.' });
        return;
      }
      if (!record.active) {
        res.status(403).json({ error: 'Your admin access has been paused by the Super Admin.' });
        return;
      }
      const session: CurrentAdminSession = {
        id: record.id,
        name: record.name,
        roleTitle: record.roleTitle,
        isSuperAdmin: false,
        permissions: record.permissions,
      };
      const token = signToken(record.id, 'admin', {
        adminId: record.id,
        isSuperAdmin: false,
        permissions: record.permissions,
      });
      res.json({ token, admin: buildAdminData(session) });
      return;
    }

    // Super Admin Login
    const envPass = process.env.ADMIN_PASSCODE?.trim();
    const superSession: CurrentAdminSession = {
      id: 'owner',
      name: 'Super Admin',
      roleTitle: 'Owner & Lead Desk',
      isSuperAdmin: true,
      permissions: [...ALL_ADMIN_PERMISSIONS],
    };

    if (envPass) {
      const a = Buffer.from(passcode);
      const b = Buffer.from(envPass);
      if (a.length !== b.length || !crypto.timingSafeEqual(a, b)) {
        res.status(401).json({ error: 'Invalid Super Admin passcode.' });
        return;
      }
      const token = signToken('admin', 'admin', {
        adminId: 'owner',
        isSuperAdmin: true,
        permissions: [...ALL_ADMIN_PERMISSIONS],
      });
      res.json({ token, admin: buildAdminData(superSession) });
      return;
    }

    if (!s.adminPassHash) {
      res.status(409).json({ error: 'Super Admin passcode has not been claimed yet.' });
      return;
    }

    if (!verifySecret(passcode, s.adminPassHash)) {
      res.status(401).json({ error: 'Wrong Super Admin passcode.' });
      return;
    }

    const token = signToken('admin', 'admin', {
      adminId: 'owner',
      isSuperAdmin: true,
      permissions: [...ALL_ADMIN_PERMISSIONS],
    });
    res.json({ token, admin: buildAdminData(superSession) });
  });

  // Admin: dashboard state
  app.get('/api/admin/state', requireAdmin, (req: AuthedRequest, res) => {
    res.json(buildAdminData(req.adminSession!));
  });

  // Super Admin ONLY: create invite-only Team Admin & grant controls
  app.post('/api/admin/admins', requireAdmin, requireSuperAdmin, (req: AuthedRequest, res) => {
    const name = typeof req.body?.name === 'string' ? req.body.name.trim() : '';
    const username = typeof req.body?.username === 'string' ? req.body.username.trim().toLowerCase() : '';
    const roleTitle = typeof req.body?.roleTitle === 'string' ? req.body.roleTitle.trim() : 'Team Admin';
    const password = typeof req.body?.password === 'string' ? req.body.password : '';
    const permissions: AdminPermission[] = Array.isArray(req.body?.permissions)
      ? req.body.permissions.filter((p: unknown): p is AdminPermission =>
          ALL_ADMIN_PERMISSIONS.includes(p as AdminPermission)
        )
      : ['signals'];

    if (!name || name.length < 2 || name.length > 40) {
      res.status(400).json({ error: 'Admin name must be 2–40 characters.' });
      return;
    }
    if (!/^[a-z0-9_.-]{3,24}$/.test(username)) {
      res.status(400).json({ error: 'Username must be 3–24 letters, numbers, or _.-' });
      return;
    }
    if (password.length < 6) {
      res.status(400).json({ error: 'Assigned passcode must be at least 6 characters.' });
      return;
    }

    const s = store.getState();
    if (s.admins.some((a) => a.username.toLowerCase() === username)) {
      res.status(409).json({ error: 'An admin with this username already exists.' });
      return;
    }

    s.admins.unshift({
      id: `adm_${crypto.randomUUID().slice(0, 8)}`,
      name,
      username,
      roleTitle: roleTitle || 'Desk Admin',
      passwordHash: hashSecret(password),
      active: true,
      permissions,
      createdAt: new Date().toISOString(),
    });
    store.commit();
    res.status(201).json({ admin: buildAdminData(req.adminSession!), site: buildPublicData() });
  });

  // Super Admin ONLY: update team admin permissions / status / passcode
  app.patch('/api/admin/admins/:id', requireAdmin, requireSuperAdmin, (req: AuthedRequest, res) => {
    const s = store.getState();
    const record = s.admins.find((a) => a.id === req.params.id);
    if (!record) {
      res.status(404).json({ error: 'Admin account not found.' });
      return;
    }
    if (Array.isArray(req.body?.permissions)) {
      record.permissions = req.body.permissions.filter((p: unknown): p is AdminPermission =>
        ALL_ADMIN_PERMISSIONS.includes(p as AdminPermission)
      );
    }
    if (typeof req.body?.active === 'boolean') {
      record.active = req.body.active;
    }
    if (typeof req.body?.roleTitle === 'string' && req.body.roleTitle.trim()) {
      record.roleTitle = req.body.roleTitle.trim().slice(0, 40);
    }
    if (typeof req.body?.password === 'string' && req.body.password.length >= 6) {
      record.passwordHash = hashSecret(req.body.password);
    }
    store.commit();
    res.json({ admin: buildAdminData(req.adminSession!), site: buildPublicData() });
  });

  // Super Admin ONLY: remove team admin
  app.delete('/api/admin/admins/:id', requireAdmin, requireSuperAdmin, (req: AuthedRequest, res) => {
    const s = store.getState();
    s.admins = s.admins.filter((a) => a.id !== req.params.id);
    store.commit();
    res.json({ admin: buildAdminData(req.adminSession!), site: buildPublicData() });
  });

  // Admin: update Platform Launch Date & Partner Brokers
  app.put('/api/admin/platform', requireAdmin, requireAdminPerm('cms'), (req: AuthedRequest, res) => {
    const s = store.getState();
    const launchedAt =
      typeof req.body?.launchedAt === 'string' && req.body.launchedAt.trim()
        ? req.body.launchedAt.trim().slice(0, 50)
        : DEFAULT_PLATFORM_INFO.launchedAt;

    let brokers: BrokerInfo[] = s.platformInfo.brokers;
    if (Array.isArray(req.body?.brokers)) {
      brokers = req.body.brokers
        .filter((b: unknown): b is BrokerInfo => Boolean(b) && typeof b === 'object')
        .map((b: BrokerInfo) => ({
          id: typeof b.id === 'string' && b.id ? b.id : `brk_${crypto.randomUUID().slice(0, 6)}`,
          name: String(b.name || '').trim().slice(0, 50),
          regulation: String(b.regulation || '').trim().slice(0, 60),
          note: String(b.note || '').trim().slice(0, 100),
        }))
        .filter((b: BrokerInfo) => b.name.length > 0)
        .slice(0, 12);
    }

    s.platformInfo = { launchedAt, brokers };
    store.commit();
    res.json({ admin: buildAdminData(req.adminSession!), site: buildPublicData() });
  });

  // Admin: moderate reviews
  app.patch('/api/admin/reviews/:id', requireAdmin, requireAdminPerm('reviews'), (req: AuthedRequest, res) => {
    const s = store.getState();
    const rev = s.reviews.find((r) => r.id === req.params.id);
    if (!rev) {
      res.status(404).json({ error: 'Review not found.' });
      return;
    }
    if (typeof req.body?.approved === 'boolean') rev.approved = req.body.approved;
    if (req.body?.sentiment === 'positive' || req.body?.sentiment === 'negative') {
      rev.sentiment = req.body.sentiment;
    }
    store.commit();
    res.json({ admin: buildAdminData(req.adminSession!), site: buildPublicData() });
  });

  app.delete('/api/admin/reviews/:id', requireAdmin, requireAdminPerm('reviews'), (req: AuthedRequest, res) => {
    const s = store.getState();
    s.reviews = s.reviews.filter((r) => r.id !== req.params.id);
    store.commit();
    res.json({ admin: buildAdminData(req.adminSession!), site: buildPublicData() });
  });

  // Admin: add member
  app.post('/api/admin/members', requireAdmin, requireAdminPerm('members'), (req: AuthedRequest, res) => {
    const name = typeof req.body?.name === 'string' ? req.body.name.trim() : '';
    const email = typeof req.body?.email === 'string' ? req.body.email.trim().toLowerCase() : '';
    const plan: PlanTier = VALID_PLANS.includes(req.body?.plan) ? req.body.plan : 'Basic';
    if (!name || !EMAIL_RE.test(email)) {
      res.status(400).json({ error: 'Enter a valid name and email.' });
      return;
    }
    const s = store.getState();
    if (s.members.some((m) => m.email.toLowerCase() === email)) {
      res.status(409).json({ error: 'A member with this email already exists.' });
      return;
    }
    s.members.unshift({
      id: `mem_${crypto.randomUUID().slice(0, 8)}`,
      name,
      email,
      passwordHash: '',
      plan,
      active: true,
      referralCode: generateReferralCode(name),
      directReferrals: 0,
      teamSize: 0,
      xp: 0,
      doneModules: [],
      riskCap: 2,
      dailyLimit: 3,
      tfaEnabled: false,
      notifications: { signals: true, news: true, rank: false },
      language: 'English',
      currency: 'USD',
      signalFilters: { minRR: 1.5, market: 'All', alerts: 'Push' },
      onboarded: false,
      createdAt: new Date().toISOString(),
    });
    store.commit();
    res.status(201).json(buildAdminData(req.adminSession!));
  });

  // Admin: update member plan/status
  app.patch('/api/admin/members/:id', requireAdmin, requireAdminPerm('members'), (req: AuthedRequest, res) => {
    const s = store.getState();
    const member = s.members.find((m) => m.id === req.params.id);
    if (!member) {
      res.status(404).json({ error: 'Member not found.' });
      return;
    }
    if (VALID_PLANS.includes(req.body?.plan)) member.plan = req.body.plan;
    if (typeof req.body?.active === 'boolean') member.active = req.body.active;
    store.commit();
    res.json(buildAdminData(req.adminSession!));
  });

  // Admin: delete member
  app.delete('/api/admin/members/:id', requireAdmin, requireAdminPerm('members'), (req: AuthedRequest, res) => {
    const s = store.getState();
    s.members = s.members.filter((m) => m.id !== req.params.id);
    store.commit();
    res.json(buildAdminData(req.adminSession!));
  });

  // Admin: approve/reject upgrade request
  app.patch('/api/admin/upgrades/:id', requireAdmin, requireAdminPerm('members'), (req: AuthedRequest, res) => {
    const s = store.getState();
    const reqItem = s.upgradeRequests.find((u) => u.id === req.params.id);
    if (!reqItem) {
      res.status(404).json({ error: 'Upgrade request not found.' });
      return;
    }
    const status = req.body?.status;
    if (status !== 'approved' && status !== 'rejected') {
      res.status(400).json({ error: 'Invalid status.' });
      return;
    }
    reqItem.status = status;
    if (status === 'approved') {
      const member = s.members.find((m) => m.id === reqItem.memberId);
      if (member) member.plan = reqItem.toPlan;
    }
    store.commit();
    res.json(buildAdminData(req.adminSession!));
  });

  // Admin: post signal
  app.post('/api/admin/signals', requireAdmin, requireAdminPerm('signals'), (req: AuthedRequest, res) => {
    const pair = typeof req.body?.pair === 'string' ? req.body.pair.trim().toUpperCase() : '';
    const side: SignalSide = VALID_SIDES.includes(req.body?.side) ? req.body.side : 'Buy';
    const market: MarketCategory = VALID_MARKETS.includes(req.body?.market) ? req.body.market : 'Forex';
    const entry = Number(req.body?.entry);
    const stopLoss = Number(req.body?.stopLoss);
    const takeProfit = Number(req.body?.takeProfit);
    const notes = typeof req.body?.notes === 'string' ? req.body.notes.trim().slice(0, 240) : '';

    if (
      !pair ||
      !Number.isFinite(entry) ||
      !Number.isFinite(stopLoss) ||
      !Number.isFinite(takeProfit) ||
      entry === stopLoss
    ) {
      res.status(400).json({ error: 'Provide valid pair, entry, stop loss, and take profit.' });
      return;
    }

    const s = store.getState();
    s.signals.unshift({
      id: `sig_${crypto.randomUUID().slice(0, 8)}`,
      pair,
      side,
      market,
      entry,
      stopLoss,
      takeProfit,
      notes,
      published: true,
      createdAt: new Date().toISOString(),
    });
    store.commit();
    res.status(201).json(buildAdminData(req.adminSession!));
  });

  // Admin: toggle/delete signal
  app.patch('/api/admin/signals/:id', requireAdmin, requireAdminPerm('signals'), (req: AuthedRequest, res) => {
    const s = store.getState();
    const sig = s.signals.find((x) => x.id === req.params.id);
    if (!sig) {
      res.status(404).json({ error: 'Signal not found.' });
      return;
    }
    if (typeof req.body?.published === 'boolean') sig.published = req.body.published;
    store.commit();
    res.json(buildAdminData(req.adminSession!));
  });

  app.delete('/api/admin/signals/:id', requireAdmin, requireAdminPerm('signals'), (req: AuthedRequest, res) => {
    const s = store.getState();
    s.signals = s.signals.filter((x) => x.id !== req.params.id);
    store.commit();
    res.json(buildAdminData(req.adminSession!));
  });

  // Admin: messages
  app.patch('/api/admin/messages/:id', requireAdmin, requireAdminPerm('messages'), (req: AuthedRequest, res) => {
    const s = store.getState();
    const msg = s.messages.find((x) => x.id === req.params.id);
    if (!msg) {
      res.status(404).json({ error: 'Message not found.' });
      return;
    }
    if (typeof req.body?.read === 'boolean') msg.read = req.body.read;
    store.commit();
    res.json(buildAdminData(req.adminSession!));
  });

  app.delete('/api/admin/messages/:id', requireAdmin, requireAdminPerm('messages'), (req: AuthedRequest, res) => {
    const s = store.getState();
    s.messages = s.messages.filter((x) => x.id !== req.params.id);
    store.commit();
    res.json(buildAdminData(req.adminSession!));
  });

  // Admin: CMS content, layout, design, prices
  app.put('/api/admin/cms', requireAdmin, (req: AuthedRequest, res) => {
    const s = store.getState();
    const sess = req.adminSession!;
    const b = req.body || {};

    const hasPerm = (p: AdminPermission) => sess.isSuperAdmin || sess.permissions.includes(p);

    if (b.content && typeof b.content === 'object') {
      if (!hasPerm('cms')) {
        res.status(403).json({ error: 'Missing permission: cms' });
        return;
      }
      const clean: Record<string, string> = {};
      for (const [k, v] of Object.entries(b.content)) {
        if (typeof v === 'string' && v.trim()) clean[k] = v;
      }
      s.content = clean;
    }

    if (Array.isArray(b.sectionOrder) || Array.isArray(b.hiddenSections) || b.resetLayout) {
      if (!hasPerm('layout')) {
        res.status(403).json({ error: 'Missing permission: layout' });
        return;
      }
      if (Array.isArray(b.sectionOrder)) {
        const valid = b.sectionOrder.filter((id: unknown): id is SectionId =>
          DEFAULT_SECTION_ORDER.includes(id as SectionId)
        );
        if (valid.length === DEFAULT_SECTION_ORDER.length) s.sectionOrder = valid;
      }
      if (Array.isArray(b.hiddenSections)) {
        s.hiddenSections = b.hiddenSections.filter((id: unknown): id is SectionId =>
          DEFAULT_SECTION_ORDER.includes(id as SectionId)
        );
      }
      if (b.resetLayout) {
        s.sectionOrder = [...DEFAULT_SECTION_ORDER];
        s.hiddenSections = [];
      }
    }

    if ((b.design && typeof b.design === 'object') || b.resetDesign) {
      if (!hasPerm('design')) {
        res.status(403).json({ error: 'Missing permission: design' });
        return;
      }
      if (b.design && typeof b.design === 'object') {
        s.design = {
          ...s.design,
          fx: ['mix', 'aurora', 'candles', 'flow', 'off'].includes(b.design.fx) ? b.design.fx : s.design.fx,
          speed: typeof b.design.speed === 'number' ? Math.min(2.5, Math.max(0.3, b.design.speed)) : s.design.speed,
          c1: typeof b.design.c1 === 'string' ? b.design.c1 : s.design.c1,
          c2: typeof b.design.c2 === 'string' ? b.design.c2 : s.design.c2,
          brandName: typeof b.design.brandName === 'string' ? b.design.brandName.slice(0, 50) : s.design.brandName,
          googlePlayUrl: typeof b.design.googlePlayUrl === 'string' ? b.design.googlePlayUrl : s.design.googlePlayUrl,
          appStoreUrl: typeof b.design.appStoreUrl === 'string' ? b.design.appStoreUrl : s.design.appStoreUrl,
          referralBaseUrl:
            typeof b.design.referralBaseUrl === 'string' ? b.design.referralBaseUrl : s.design.referralBaseUrl,
          introMode: ['always', 'session', 'off'].includes(b.design.introMode)
            ? b.design.introMode
            : s.design.introMode,
          introDuration:
            typeof b.design.introDuration === 'number'
              ? Math.min(7, Math.max(2, b.design.introDuration))
              : s.design.introDuration,
        };
      }
      if (b.resetDesign) s.design = { ...DEFAULT_DESIGN };
    }

    if (b.prices && typeof b.prices === 'object') {
      if (!hasPerm('settings')) {
        res.status(403).json({ error: 'Missing permission: settings' });
        return;
      }
      s.prices = {
        Basic: Math.max(0, Number(b.prices.Basic) || DEFAULT_PRICES.Basic),
        Pro: Math.max(0, Number(b.prices.Pro) || DEFAULT_PRICES.Pro),
        Elite: Math.max(0, Number(b.prices.Elite) || DEFAULT_PRICES.Elite),
      };
    }

    store.commit();
    res.json({ admin: buildAdminData(sess), site: buildPublicData() });
  });

  app.post('/api/admin/passcode', requireAdmin, requireSuperAdmin, (req, res) => {
    if (process.env.ADMIN_PASSCODE?.trim()) {
      res.status(400).json({ error: 'Admin passcode is managed via Settings > Secrets (ADMIN_PASSCODE).' });
      return;
    }
    const newPass = typeof req.body?.passcode === 'string' ? req.body.passcode : '';
    if (newPass.length < 6) {
      res.status(400).json({ error: 'Use at least 6 characters.' });
      return;
    }
    store.getState().adminPassHash = hashSecret(newPass);
    store.commit();
    res.json({ ok: true });
  });

  app.post('/api/admin/reset', requireAdmin, requireSuperAdmin, (req: AuthedRequest, res) => {
    store.resetDemoData();
    res.json({ admin: buildAdminData(req.adminSession!), site: buildPublicData() });
  });

  // Super Admin ONLY: Download full project ZIP for Desktop & Free Live Hosting
  app.get('/api/admin/export-project', requireAdmin, requireSuperAdmin, (_req, res) => {
    const files = collectProjectFiles(process.cwd());
    const zipBuffer = buildZipBuffer(files);
    res.setHeader('Content-Type', 'application/zip');
    res.setHeader('Content-Disposition', 'attachment; filename="liquidity-society-site.zip"');
    res.setHeader('Content-Length', String(zipBuffer.length));
    res.send(zipBuffer);
  });

  // Super Admin ONLY: Download live database backup JSON (without secrets)
  app.get('/api/admin/export-backup', requireAdmin, requireSuperAdmin, (_req, res) => {
    const s = store.getState();
    const safeBackup = {
      exportedAt: new Date().toISOString(),
      prices: s.prices,
      platformInfo: s.platformInfo,
      signals: s.signals,
      reviews: s.reviews,
      messages: s.messages,
      content: s.content,
      sectionOrder: s.sectionOrder,
      hiddenSections: s.hiddenSections,
      design: s.design,
      members: s.members.map(stripMemberSecrets),
    };
    const body = Buffer.from(JSON.stringify(safeBackup, null, 2), 'utf8');
    res.setHeader('Content-Type', 'application/json; charset=utf-8');
    res.setHeader('Content-Disposition', 'attachment; filename="liquidity-society-backup.json"');
    res.send(body);
  });

  // Super Admin ONLY: Restore live site configuration, signals, brokers, reviews, and copy from JSON backup
  app.post('/api/admin/import-backup', requireAdmin, requireSuperAdmin, (req: AuthedRequest, res) => {
    const b = req.body;
    if (!b || typeof b !== 'object') {
      res.status(400).json({ error: 'Invalid backup file.' });
      return;
    }
    const s = store.getState();
    if (b.prices && typeof b.prices === 'object') {
      s.prices = {
        Basic: Math.max(0, Number(b.prices.Basic) || DEFAULT_PRICES.Basic),
        Pro: Math.max(0, Number(b.prices.Pro) || DEFAULT_PRICES.Pro),
        Elite: Math.max(0, Number(b.prices.Elite) || DEFAULT_PRICES.Elite),
      };
    }
    if (b.platformInfo && typeof b.platformInfo === 'object' && Array.isArray(b.platformInfo.brokers)) {
      s.platformInfo = {
        launchedAt: String(b.platformInfo.launchedAt || DEFAULT_PLATFORM_INFO.launchedAt).slice(0, 50),
        brokers: b.platformInfo.brokers
          .filter((x: unknown): x is BrokerInfo => Boolean(x) && typeof x === 'object' && typeof (x as BrokerInfo).name === 'string')
          .slice(0, 12),
      };
    }
    if (Array.isArray(b.signals)) s.signals = b.signals.slice(0, 100);
    if (Array.isArray(b.reviews)) s.reviews = b.reviews.slice(0, 200);
    if (Array.isArray(b.messages)) s.messages = b.messages.slice(0, 200);
    if (b.content && typeof b.content === 'object') {
      const clean: Record<string, string> = {};
      for (const [k, v] of Object.entries(b.content)) {
        if (typeof v === 'string') clean[k] = v;
      }
      s.content = clean;
    }
    if (Array.isArray(b.sectionOrder)) {
      const valid = b.sectionOrder.filter((id: unknown): id is SectionId =>
        DEFAULT_SECTION_ORDER.includes(id as SectionId)
      );
      if (valid.length === DEFAULT_SECTION_ORDER.length) s.sectionOrder = valid;
    }
    if (Array.isArray(b.hiddenSections)) {
      s.hiddenSections = b.hiddenSections.filter((id: unknown): id is SectionId =>
        DEFAULT_SECTION_ORDER.includes(id as SectionId)
      );
    }
    if (b.design && typeof b.design === 'object') {
      s.design = { ...s.design, ...b.design };
    }
    store.commit();
    res.json({ admin: buildAdminData(req.adminSession!), site: buildPublicData() });
  });

  const isProd = process.env.NODE_ENV === 'production';
  const distDir = path.resolve(process.cwd(), 'dist');

  if (!isProd) {
    const vite = await createViteServer({
      server: { middlewareMode: true },
      appType: 'spa',
    });
    app.use(vite.middlewares);
  } else if (fs.existsSync(distDir)) {
    app.use(express.static(distDir));
    app.get('*', (_req, res) => {
      res.sendFile(path.join(distDir, 'index.html'));
    });
  }

  app.listen(PORT, '0.0.0.0', () => {
    console.log(`Liquidity Society server running on http://0.0.0.0:${PORT}`);
  });
}

startServer().catch((err) => {
  console.error('Failed to start server:', err);
  process.exit(1);
});
