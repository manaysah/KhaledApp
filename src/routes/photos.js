import { randomToken } from '../lib/crypto-util.js';
import { insertPhoto, getPhoto, listPhotos, deletePhoto } from '../lib/photos.js';
import { isAdminEmail } from '../lib/email.js';
import { readFullSession } from '../lib/session.js';
import { json, methodNotAllowed } from '../lib/http.js';

const MAX_BYTES = 12 * 1024 * 1024; // 12 MB — family phone photos
const ALLOWED_TYPES = new Set([
  'image/jpeg',
  'image/jpg',
  'image/png',
  'image/webp',
  'image/gif',
  'image/heic',
  'image/heif',
]);

function extFor(type, filename) {
  const fromName = (filename || '').split('.').pop()?.toLowerCase();
  if (fromName && /^[a-z0-9]{2,5}$/.test(fromName)) return fromName;
  const map = {
    'image/jpeg': 'jpg',
    'image/jpg': 'jpg',
    'image/png': 'png',
    'image/webp': 'webp',
    'image/gif': 'gif',
    'image/heic': 'heic',
    'image/heif': 'heif',
  };
  return map[type] || 'bin';
}

async function requireSession(request, env) {
  const session = await readFullSession(env, request);
  if (!session) return { error: json({ error: 'Sign in required.' }, 401) };
  return { session };
}

async function requireAdmin(request, env) {
  const auth = await requireSession(request, env);
  if (auth.error) return auth;
  if (auth.session.role !== 'admin' && !isAdminEmail(auth.session.email)) {
    return { error: json({ error: 'Admin only.' }, 403) };
  }
  return auth;
}

function photoDto(row) {
  return {
    id: row.id,
    filename: row.filename,
    contentType: row.content_type,
    sizeBytes: row.size_bytes,
    title: row.title,
    uploadedBy: row.uploaded_by,
    createdAt: row.created_at,
    url: `/api/photos/${row.id}`,
  };
}

/** GET/POST/DELETE under /api/photos and /api/admin/photos */
export async function handlePhotos(request, env, pathname) {
  if (!env.PHOTOS) {
    return json(
      {
        error:
          'PHOTOS (R2) binding missing. Enable R2 in the Cloudflare dashboard, create bucket khaledapp-photos, and redeploy.',
      },
      503,
    );
  }
  if (!env.DB) {
    return json({ error: 'DB (D1) binding missing.' }, 503);
  }

  const method = request.method;
  const path = pathname.replace(/\/$/, '') || '/';

  // Admin upload + delete
  if (path === '/api/admin/photos') {
    const auth = await requireAdmin(request, env);
    if (auth.error) return auth.error;

    if (method === 'POST') {
      let form;
      try {
        form = await request.formData();
      } catch {
        return json({ error: 'Expected multipart form upload.' }, 400);
      }
      const file = form.get('file') || form.get('photo');
      if (!file || typeof file === 'string' || !file.stream) {
        return json({ error: 'Choose a photo file to upload.' }, 400);
      }
      const contentType = (file.type || 'application/octet-stream').toLowerCase();
      if (!ALLOWED_TYPES.has(contentType)) {
        return json(
          { error: 'Only JPEG, PNG, WebP, GIF, or HEIC photos are allowed.' },
          400,
        );
      }
      const size = Number(file.size) || 0;
      if (size <= 0) return json({ error: 'Empty file.' }, 400);
      if (size > MAX_BYTES) {
        return json({ error: 'Photo too large (max 12 MB).' }, 413);
      }

      const id = randomToken(16);
      const filename = (file.name || 'photo').slice(0, 180);
      const objectKey = `photos/${id}.${extFor(contentType, filename)}`;
      const titleRaw = form.get('title');
      const title =
        typeof titleRaw === 'string' && titleRaw.trim()
          ? titleRaw.trim().slice(0, 120)
          : null;

      await env.PHOTOS.put(objectKey, file.stream(), {
        httpMetadata: { contentType },
        customMetadata: {
          id,
          filename,
          uploadedBy: auth.session.email,
        },
      });

      try {
        const row = await insertPhoto(env.DB, {
          id,
          object_key: objectKey,
          filename,
          content_type: contentType,
          size_bytes: size,
          title,
          uploaded_by: auth.session.email,
        });
        return json({ ok: true, photo: photoDto(row), message: 'Photo uploaded.' });
      } catch (err) {
        // Roll back object if metadata insert fails
        try {
          await env.PHOTOS.delete(objectKey);
        } catch {
          /* ignore */
        }
        return json({ error: 'Could not save photo metadata.' }, 500);
      }
    }

    if (method === 'DELETE') {
      const url = new URL(request.url);
      const id = (url.searchParams.get('id') || '').trim();
      if (!id) return json({ error: 'Photo id required.' }, 400);
      const row = await deletePhoto(env.DB, id);
      if (!row) return json({ error: 'Photo not found.' }, 404);
      try {
        await env.PHOTOS.delete(row.object_key);
      } catch {
        /* metadata already gone */
      }
      return json({ ok: true, id });
    }

    if (method === 'GET') {
      const rows = await listPhotos(env.DB);
      return json({ ok: true, photos: rows.map(photoDto) });
    }

    return methodNotAllowed('GET, POST, DELETE');
  }

  // Authenticated family: list
  if (path === '/api/photos') {
    const auth = await requireSession(request, env);
    if (auth.error) return auth.error;
    if (method !== 'GET') return methodNotAllowed('GET');
    const rows = await listPhotos(env.DB);
    return json({ ok: true, photos: rows.map(photoDto) });
  }

  // Authenticated family: stream one photo
  const match = path.match(/^\/api\/photos\/([a-zA-Z0-9_-]+)$/);
  if (match) {
    const auth = await requireSession(request, env);
    if (auth.error) return auth.error;
    if (method !== 'GET' && method !== 'HEAD') return methodNotAllowed('GET, HEAD');

    const row = await getPhoto(env.DB, match[1]);
    if (!row) return json({ error: 'Photo not found.' }, 404);
    const obj = await env.PHOTOS.get(row.object_key);
    if (!obj) return json({ error: 'Photo file missing.' }, 404);

    const headers = new Headers();
    headers.set('Content-Type', row.content_type || 'application/octet-stream');
    headers.set('Cache-Control', 'private, max-age=3600');
    headers.set(
      'Content-Disposition',
      `inline; filename="${(row.filename || 'photo').replace(/"/g, '')}"`,
    );
    if (obj.size != null) headers.set('Content-Length', String(obj.size));
    if (method === 'HEAD') {
      return new Response(null, { status: 200, headers });
    }
    return new Response(obj.body, { status: 200, headers });
  }

  return json({ error: 'Not found' }, 404);
}
