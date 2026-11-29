import { normalizeEmail, isValidEmail, isAdminEmail } from '../lib/email.js';
import { listAllowlist, addAllowlist, removeAllowlist, getAllowlistEntry } from '../lib/db.js';
import { readFullSession } from '../lib/session.js';
import { createInvite, inviteUrl } from '../lib/invite.js';
import { json, readJson, methodNotAllowed } from '../lib/http.js';

async function requireAdmin(request, env) {
  const session = await readFullSession(env, request);
  if (!session) return { error: json({ error: 'Sign in required.' }, 401) };
  if (session.role !== 'admin' && !isAdminEmail(session.email)) {
    return { error: json({ error: 'Admin only.' }, 403) };
  }
  return { session };
}

export async function handleAdmin(request, env) {
  const url = new URL(request.url);
  const pathname = url.pathname.replace(/\/$/, '') || '/';

  const auth = await requireAdmin(request, env);
  if (auth.error) return auth.error;

  const method = request.method;

  // POST /api/admin/invite — one-time shareable enroll link (no email send)
  if (pathname === '/api/admin/invite' || pathname.endsWith('/invite')) {
    if (method !== 'POST') return methodNotAllowed('POST');
    const body = await readJson(request);
    const email = normalizeEmail(body?.email);
    if (!isValidEmail(email)) {
      return json({ error: 'Enter a valid email address.' }, 400);
    }
    if (isAdminEmail(email)) {
      return json({ error: 'Admin signs in with email OTP, not an invite link.' }, 400);
    }
    // Ensure allowlisted (create if missing when createIfMissing)
    let entry = await getAllowlistEntry(env.DB, email);
    if (!entry && body?.addToAllowlist !== false) {
      entry = await addAllowlist(env.DB, email, auth.session.email);
    }
    if (!entry) {
      return json({ error: 'Email is not on the allowlist.' }, 403);
    }
    const invite = await createInvite(env, { email, createdBy: auth.session.email });
    return json({
      ok: true,
      email: invite.email,
      entry,
      inviteUrl: inviteUrl(request, invite.token),
      expiresAt: invite.expiresAt,
      message: 'Share this one-time link (WhatsApp, etc.). It expires in 7 days.',
    });
  }

  if (pathname === '/api/admin/allowlist' || pathname.endsWith('/allowlist')) {
    if (method === 'GET') {
      const entries = await listAllowlist(env.DB);
      return json({ ok: true, entries });
    }

    if (method === 'POST') {
      const body = await readJson(request);
      const email = normalizeEmail(body?.email);
      if (!isValidEmail(email)) {
        return json({ error: 'Enter a valid email address.' }, 400);
      }
      const entry = await addAllowlist(env.DB, email, auth.session.email);
      let invitePayload = null;
      if (!isAdminEmail(email)) {
        const invite = await createInvite(env, { email, createdBy: auth.session.email });
        invitePayload = {
          inviteUrl: inviteUrl(request, invite.token),
          expiresAt: invite.expiresAt,
        };
      }
      return json({
        ok: true,
        entry,
        ...invitePayload,
        message: invitePayload
          ? 'Allowed. Copy the invite link and send it to them — no email required.'
          : 'Allowed.',
      });
    }

    if (method === 'DELETE') {
      const email = normalizeEmail(url.searchParams.get('email') || '');
      if (!isValidEmail(email)) {
        return json({ error: 'Email required.' }, 400);
      }
      const result = await removeAllowlist(env.DB, email);
      if (!result.ok) return json({ error: result.error }, 400);
      return json({ ok: true });
    }

    return methodNotAllowed('GET, POST, DELETE');
  }

  return json({ error: 'Not found' }, 404);
}
