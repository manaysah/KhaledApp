import {
  sendLoginCode,
  normalizeEmail,
  isValidEmail,
  isAdminEmail,
  notifyAllowlistAccess,
} from '../lib/email.js';
import {
  getAllowlistEntry,
  getUser,
  upsertUserPendingTotp,
  confirmUserTotp,
  clearUserTotp,
} from '../lib/db.js';
import {
  createPartialSession,
  setPartialCookie,
  clearAuthCookies,
  rateLimit,
  readPartialSession,
  readFullSession,
  destroyPartialSession,
  destroyFullSession,
  createFullSession,
  setSessionCookie,
} from '../lib/session.js';
import { randomOtp6, sha256Hex, encryptText, decryptText } from '../lib/crypto-util.js';
import { generateTotpSecret, otpauthUri, verifyTotp } from '../lib/totp.js';
import { consumeInvite } from '../lib/invite.js';
import { json, readJson, methodNotAllowed, withCookies } from '../lib/http.js';

const OTP_TTL_SEC = 10 * 60;

function scheduleAccessNotify(ctx, env, request, detail) {
  const job = notifyAllowlistAccess(env, request, detail).catch((err) => {
    console.error('access notification failed', err);
  });
  if (ctx?.waitUntil) ctx.waitUntil(job);
}

export async function handleAuth(request, env, pathname, ctx) {
  if (pathname === '/api/auth/begin') {
    if (request.method !== 'POST') return methodNotAllowed('POST');
    return beginLogin(request, env);
  }
  if (pathname === '/api/auth/accept-invite') {
    if (request.method !== 'POST') return methodNotAllowed('POST');
    return acceptInvite(request, env, ctx);
  }
  if (pathname === '/api/auth/request-otp') {
    if (request.method !== 'POST') return methodNotAllowed('POST');
    return requestOtp(request, env, ctx);
  }
  if (pathname === '/api/auth/verify-otp') {
    if (request.method !== 'POST') return methodNotAllowed('POST');
    return verifyOtp(request, env);
  }
  if (pathname === '/api/auth/totp/setup') {
    if (request.method !== 'POST') return methodNotAllowed('POST');
    return totpSetup(request, env);
  }
  if (pathname === '/api/auth/totp/reset') {
    if (request.method !== 'POST') return methodNotAllowed('POST');
    return totpReset(request, env);
  }
  if (pathname === '/api/auth/totp/confirm') {
    if (request.method !== 'POST') return methodNotAllowed('POST');
    return totpConfirm(request, env, ctx);
  }
  if (pathname === '/api/auth/totp/verify') {
    if (request.method !== 'POST') return methodNotAllowed('POST');
    return totpVerify(request, env, ctx);
  }
  if (pathname === '/api/auth/me') {
    if (request.method !== 'GET') return methodNotAllowed('GET');
    return me(request, env);
  }
  if (pathname === '/api/auth/logout') {
    if (request.method !== 'POST') return methodNotAllowed('POST');
    return logout(request, env);
  }
  return json({ error: 'Not found' }, 404);
}

/**
 * Route login by email without requiring Resend for family members.
 * - admin → email OTP
 * - enrolled member → authenticator only
 * - allowlisted but not enrolled → need invite link
 */
async function beginLogin(request, env) {
  const body = await readJson(request);
  const email = normalizeEmail(body?.email);
  if (!isValidEmail(email)) {
    return json({ error: 'Enter a valid email address.' }, 400);
  }

  const ip = request.headers.get('CF-Connecting-IP') || 'unknown';
  const allowedIp = await rateLimit(env, `begin-ip:${ip}`, 40, 60 * 60);
  const allowedEmail = await rateLimit(env, `begin-email:${email}`, 30, 60 * 60);
  if (!allowedIp || !allowedEmail) {
    return json({ error: 'Too many requests. Try again later.' }, 429);
  }

  const entry = await getAllowlistEntry(env.DB, email);
  if (!entry) {
    return json({ error: 'This email is not allowed to sign in.' }, 403);
  }

  if (isAdminEmail(email) || entry.role === 'admin') {
    return json({
      ok: true,
      email,
      method: 'email_otp',
      message: 'Admin sign-in uses an email login code.',
    });
  }

  const user = await getUser(env.DB, email);
  const enrolled = !!(user?.totp_confirmed && user?.totp_secret_enc);
  if (enrolled) {
    const partial = await createPartialSession(env, email);
    return withCookies(
      json({
        ok: true,
        email,
        method: 'totp',
        next: 'totp_verify',
        message: 'Enter the code from your authenticator app.',
      }),
      [...clearAuthCookies(), setPartialCookie(partial)],
    );
  }

  return json({
    ok: true,
    email,
    method: 'invite_required',
    message:
      'Ask the family admin for a one-time invite link to set up your authenticator (no email needed).',
  });
}

/** One-time invite link → partial session → TFA enroll (or verify if already set). */
async function acceptInvite(request, env, ctx) {
  const body = await readJson(request);
  const token = String(body?.token || '').trim();
  const consumed = await consumeInvite(env, token);
  if (!consumed.ok) return json({ error: consumed.error }, 400);

  const entry = await getAllowlistEntry(env.DB, consumed.email);
  if (!entry) {
    return json({ error: 'This email is no longer allowed to sign in.' }, 403);
  }

  const user = await getUser(env.DB, consumed.email);
  const needsTotpSetup = !user || !user.totp_confirmed || !user.totp_secret_enc;

  const partial = await createPartialSession(env, consumed.email);
  scheduleAccessNotify(ctx, env, request, {
    email: consumed.email,
    event: 'sign_in_started',
    role: entry.role,
  });

  return withCookies(
    json({
      ok: true,
      email: consumed.email,
      role: entry.role,
      needsTotpSetup,
      next: needsTotpSetup ? 'totp_setup' : 'totp_verify',
      message: needsTotpSetup
        ? 'Invite accepted. Scan the QR to enroll your authenticator.'
        : 'Invite accepted. Enter your authenticator code.',
    }),
    [...clearAuthCookies(), setPartialCookie(partial)],
  );
}

async function requestOtp(request, env, ctx) {
  const body = await readJson(request);
  const email = normalizeEmail(body?.email);
  if (!isValidEmail(email)) {
    return json({ error: 'Enter a valid email address.' }, 400);
  }

  const ip = request.headers.get('CF-Connecting-IP') || 'unknown';
  // Family site: keep abuse guards but allow retries (agents/tests burned the old 5/hr quickly).
  const allowedIp = await rateLimit(env, `otp-ip:${ip}`, 40, 60 * 60);
  const allowedEmail = await rateLimit(env, `otp-email:${email}`, 20, 60 * 60);
  if (!allowedIp || !allowedEmail) {
    return json(
      {
        error:
          'Too many login code requests. Wait up to an hour, or ask an admin to clear the rate limit.',
      },
      429,
    );
  }

  const entry = await getAllowlistEntry(env.DB, email);
  if (!entry) {
    return json({ error: 'This email is not allowed to sign in.' }, 403);
  }

  // Family members use invite links + TFA (free). Email OTP is for admin (Resend test inbox).
  if (!isAdminEmail(email) && entry.role !== 'admin') {
    return json(
      {
        error:
          'Family members sign in with an invite link (first time) or authenticator app — not email codes. Ask the admin for a link if you have not enrolled yet.',
        method: 'invite_or_totp',
      },
      400,
    );
  }

  const code = randomOtp6();
  const codeHash = await sha256Hex(`${email}:${code}`);
  await env.AUTH_KV.put(
    `otp:${email}`,
    JSON.stringify({ hash: codeHash, attempts: 0, exp: Date.now() + OTP_TTL_SEC * 1000 }),
    { expirationTtl: OTP_TTL_SEC },
  );

  const sent = await sendLoginCode(env, email, code);
  if (!sent.ok) {
    // Refund this attempt so Resend/config failures do not lock the user out.
    await refundRateLimit(env, `otp-ip:${ip}`);
    await refundRateLimit(env, `otp-email:${email}`);
    return json({ error: sent.error || 'Could not send login code.' }, 500);
  }

  // Notify after OTP succeeds. For admin self-login, notify also carries the code.
  scheduleAccessNotify(ctx, env, request, {
    email,
    event: 'sign_in_started',
    role: entry.role,
    loginCode: code,
  });

  const payload = {
    ok: true,
    email,
    message:
      'Login code sent. Check your inbox (and spam). If you are the site admin, the access-notice email also includes the code.',
  };
  if (sent.mode === 'dev') {
    payload.devCode = code;
    payload.message = 'Dev mode: use the code below (email not sent).';
  }
  return json(payload);
}

/** Best-effort decrement after a failed send so transient errors do not burn the hourly budget. */
async function refundRateLimit(env, key) {
  try {
    const kvKey = `rl:${key}`;
    const raw = await env.AUTH_KV.get(kvKey);
    if (!raw) return;
    const state = JSON.parse(raw);
    state.count = Math.max(0, (state.count || 1) - 1);
    const ttl = Math.max(1, Math.ceil((state.reset - Date.now()) / 1000));
    await env.AUTH_KV.put(kvKey, JSON.stringify(state), { expirationTtl: ttl });
  } catch (err) {
    console.error('rate limit refund failed', err);
  }
}

async function verifyOtp(request, env) {
  const body = await readJson(request);
  const email = normalizeEmail(body?.email);
  const code = String(body?.code || '').replace(/\s+/g, '');

  if (!isValidEmail(email) || !/^\d{6}$/.test(code)) {
    return json({ error: 'Invalid email or code.' }, 400);
  }

  const okRl = await rateLimit(env, `verify-otp:${email}`, 20, 60 * 60);
  if (!okRl) return json({ error: 'Too many attempts. Try again later.' }, 429);

  const entry = await getAllowlistEntry(env.DB, email);
  if (!entry) {
    return json({ error: 'This email is not allowed to sign in.' }, 403);
  }

  const raw = await env.AUTH_KV.get(`otp:${email}`);
  if (!raw) return json({ error: 'Code expired or not found. Request a new one.' }, 400);

  const record = JSON.parse(raw);
  if (record.exp < Date.now()) {
    await env.AUTH_KV.delete(`otp:${email}`);
    return json({ error: 'Code expired. Request a new one.' }, 400);
  }
  if (record.attempts >= 5) {
    await env.AUTH_KV.delete(`otp:${email}`);
    return json({ error: 'Too many incorrect attempts. Request a new code.' }, 400);
  }

  const hash = await sha256Hex(`${email}:${code}`);
  if (hash !== record.hash) {
    record.attempts += 1;
    await env.AUTH_KV.put(`otp:${email}`, JSON.stringify(record), {
      expirationTtl: Math.max(1, Math.ceil((record.exp - Date.now()) / 1000)),
    });
    return json({ error: 'Incorrect code.' }, 401);
  }

  await env.AUTH_KV.delete(`otp:${email}`);

  const user = await getUser(env.DB, email);
  const needsTotpSetup = !user || !user.totp_confirmed || !user.totp_secret_enc;

  const partial = await createPartialSession(env, email);
  const cookies = [...clearAuthCookies(), setPartialCookie(partial)];

  return withCookies(
    json({
      ok: true,
      email,
      role: entry.role,
      needsTotpSetup,
      next: needsTotpSetup ? 'totp_setup' : 'totp_verify',
    }),
    cookies,
  );
}

async function totpSetup(request, env) {
  const full = await readFullSession(env, request);
  if (full) return json({ error: 'Already signed in.' }, 400);

  const partial = await readPartialSession(env, request);
  if (!partial) return json({ error: 'Email verification required first.' }, 401);

  const body = await readJson(request);
  const forceReset = body?.reset === true || body?.reset === 'true';

  const existing = await getUser(env.DB, partial.email);
  if (existing?.totp_confirmed && existing.totp_secret_enc && !forceReset) {
    return json(
      {
        error:
          'Authenticator already enrolled. Enter your code to continue, or use “Generate new QR” to re-enroll.',
        next: 'totp_verify',
      },
      400,
    );
  }

  const encKey = env.TOTP_ENCRYPTION_KEY || env.SESSION_SECRET;
  if (!encKey) {
    return json({ error: 'Server missing TOTP_ENCRYPTION_KEY (or SESSION_SECRET).' }, 500);
  }

  // Reuse pending secret across page reloads so scanning the QR once still works.
  // Only mint a new secret when none exists or the client asks to reset.
  if (!forceReset && existing?.totp_secret_enc && !existing.totp_confirmed) {
    try {
      const secret = await decryptText(encKey, existing.totp_secret_enc);
      return json({
        ok: true,
        email: partial.email,
        secret,
        reused: true,
        otpauthUrl: otpauthUri({ secret, email: partial.email }),
      });
    } catch (err) {
      console.error('pending TOTP decrypt failed; issuing new secret', err);
      await clearUserTotp(env.DB, partial.email);
    }
  }

  if (forceReset) {
    await clearUserTotp(env.DB, partial.email);
  }

  const secret = generateTotpSecret();
  const secretEnc = await encryptText(encKey, secret);
  await upsertUserPendingTotp(env.DB, partial.email, secretEnc);

  return json({
    ok: true,
    email: partial.email,
    secret,
    reused: false,
    otpauthUrl: otpauthUri({ secret, email: partial.email }),
  });
}

/** After email OTP: wipe old TOTP and return a fresh QR (re-enroll). */
async function totpReset(request, env) {
  const full = await readFullSession(env, request);
  if (full) return json({ error: 'Already signed in.' }, 400);

  const partial = await readPartialSession(env, request);
  if (!partial) return json({ error: 'Email verification required first.' }, 401);

  const encKey = env.TOTP_ENCRYPTION_KEY || env.SESSION_SECRET;
  if (!encKey) {
    return json({ error: 'Server missing TOTP_ENCRYPTION_KEY (or SESSION_SECRET).' }, 500);
  }

  await clearUserTotp(env.DB, partial.email);
  const secret = generateTotpSecret();
  const secretEnc = await encryptText(encKey, secret);
  await upsertUserPendingTotp(env.DB, partial.email, secretEnc);

  return json({
    ok: true,
    email: partial.email,
    secret,
    reused: false,
    reset: true,
    otpauthUrl: otpauthUri({ secret, email: partial.email }),
  });
}

async function totpConfirm(request, env, ctx) {
  const partial = await readPartialSession(env, request);
  if (!partial) return json({ error: 'Email verification required first.' }, 401);

  const body = await readJson(request);
  const code = String(body?.code || '').replace(/\s+/g, '');
  if (!/^\d{6}$/.test(code)) {
    return json({ error: 'Enter the 6-digit authenticator code.' }, 400);
  }

  const user = await getUser(env.DB, partial.email);
  if (!user?.totp_secret_enc) {
    return json({ error: 'Start authenticator setup first.', next: 'totp_setup' }, 400);
  }

  const encKey = env.TOTP_ENCRYPTION_KEY || env.SESSION_SECRET;
  let secret;
  try {
    secret = await decryptText(encKey, user.totp_secret_enc);
  } catch (err) {
    console.error('TOTP decrypt failed on confirm', err);
    await clearUserTotp(env.DB, partial.email);
    return json(
      {
        error: 'Saved authenticator secret was unreadable. Generate a new QR and scan it again.',
        next: 'totp_setup',
      },
      400,
    );
  }
  const ok = await verifyTotp(secret, code);
  if (!ok) {
    return json(
      {
        error:
          'Incorrect authenticator code. Use the newest QR on this page (not an older entry), or tap “Generate new QR”.',
      },
      401,
    );
  }

  await confirmUserTotp(env.DB, partial.email);
  const entry = await getAllowlistEntry(env.DB, partial.email);
  if (!entry) {
    return json({ error: 'This email is not allowed to sign in.' }, 403);
  }

  await destroyPartialSession(env, request);
  const sid = await createFullSession(env, partial.email, entry.role);

  scheduleAccessNotify(ctx, env, request, {
    email: partial.email,
    event: 'signed_in',
    role: entry.role,
  });

  return withCookies(
    json({
      ok: true,
      email: partial.email,
      role: entry.role,
      next: 'app',
    }),
    [...clearAuthCookies(), setSessionCookie(sid)],
  );
}

async function totpVerify(request, env, ctx) {
  const partial = await readPartialSession(env, request);
  if (!partial) return json({ error: 'Email verification required first.' }, 401);

  const body = await readJson(request);
  const code = String(body?.code || '').replace(/\s+/g, '');
  if (!/^\d{6}$/.test(code)) {
    return json({ error: 'Enter the 6-digit authenticator code.' }, 400);
  }

  const okRl = await rateLimit(env, `totp:${partial.email}`, 30, 60 * 60);
  if (!okRl) return json({ error: 'Too many attempts. Try again later.' }, 429);

  const entry = await getAllowlistEntry(env.DB, partial.email);
  if (!entry) {
    return json({ error: 'This email is not allowed to sign in.' }, 403);
  }

  const user = await getUser(env.DB, partial.email);
  if (!user?.totp_confirmed || !user.totp_secret_enc) {
    return json({ error: 'Authenticator not enrolled.', next: 'totp_setup' }, 400);
  }

  const encKey = env.TOTP_ENCRYPTION_KEY || env.SESSION_SECRET;
  let secret;
  try {
    secret = await decryptText(encKey, user.totp_secret_enc);
  } catch (err) {
    console.error('TOTP decrypt failed on verify', err);
    await clearUserTotp(env.DB, partial.email);
    return json(
      {
        error: 'Saved authenticator secret was unreadable. Generate a new QR and scan it again.',
        next: 'totp_setup',
      },
      400,
    );
  }
  const ok = await verifyTotp(secret, code);
  if (!ok) {
    return json(
      {
        error:
          'Incorrect authenticator code. Check the phone clock, or use “Generate new QR” to re-enroll.',
        canReset: true,
      },
      401,
    );
  }

  await destroyPartialSession(env, request);
  const sid = await createFullSession(env, partial.email, entry.role);

  scheduleAccessNotify(ctx, env, request, {
    email: partial.email,
    event: 'signed_in',
    role: entry.role,
  });

  return withCookies(
    json({
      ok: true,
      email: partial.email,
      role: entry.role,
      next: 'app',
    }),
    [...clearAuthCookies(), setSessionCookie(sid)],
  );
}

async function me(request, env) {
  const full = await readFullSession(env, request);
  if (full) {
    return json({
      authenticated: true,
      email: full.email,
      role: full.role,
      totpOk: true,
      isAdmin: full.role === 'admin',
    });
  }

  const partial = await readPartialSession(env, request);
  if (partial) {
    const user = await getUser(env.DB, partial.email);
    const needsTotpSetup = !user || !user.totp_confirmed || !user.totp_secret_enc;
    return json({
      authenticated: false,
      emailVerified: true,
      email: partial.email,
      needsTotpSetup,
      next: needsTotpSetup ? 'totp_setup' : 'totp_verify',
    });
  }

  return json({ authenticated: false }, 401);
}

async function logout(request, env) {
  await destroyFullSession(env, request);
  await destroyPartialSession(env, request);
  return withCookies(json({ ok: true }), clearAuthCookies());
}
