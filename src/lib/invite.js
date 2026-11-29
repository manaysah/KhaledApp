import { randomToken } from './crypto-util.js';
import { normalizeEmail } from './email.js';

/** Invite links last 7 days; each token is single-use. */
export const INVITE_TTL_SEC = 60 * 60 * 24 * 7;

export async function createInvite(env, { email, createdBy }) {
  const normalized = normalizeEmail(email);
  const token = randomToken(24);
  const payload = {
    email: normalized,
    createdBy: normalizeEmail(createdBy) || 'admin',
    createdAt: Date.now(),
    exp: Date.now() + INVITE_TTL_SEC * 1000,
  };
  await env.AUTH_KV.put(`invite:${token}`, JSON.stringify(payload), {
    expirationTtl: INVITE_TTL_SEC,
  });
  return { token, email: normalized, expiresAt: new Date(payload.exp).toISOString() };
}

export async function consumeInvite(env, token) {
  if (!token || typeof token !== 'string') return { ok: false, error: 'Invite link is missing.' };
  const key = `invite:${token.trim()}`;
  const raw = await env.AUTH_KV.get(key);
  if (!raw) return { ok: false, error: 'Invite link is invalid or already used.' };
  const data = JSON.parse(raw);
  if (!data?.email || data.exp < Date.now()) {
    await env.AUTH_KV.delete(key);
    return { ok: false, error: 'Invite link has expired. Ask the admin for a new one.' };
  }
  await env.AUTH_KV.delete(key);
  return { ok: true, email: normalizeEmail(data.email), createdBy: data.createdBy };
}

export function inviteUrl(request, token) {
  const url = new URL('/login.html', request.url);
  url.searchParams.set('invite', token);
  return url.toString();
}
