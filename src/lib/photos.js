function nowIso() {
  return new Date().toISOString();
}

export async function insertPhoto(db, row) {
  await db
    .prepare(
      `INSERT INTO photos (id, object_key, filename, content_type, size_bytes, title, uploaded_by, created_at)
       VALUES (?, ?, ?, ?, ?, ?, ?, ?)`,
    )
    .bind(
      row.id,
      row.object_key,
      row.filename,
      row.content_type,
      row.size_bytes,
      row.title || null,
      row.uploaded_by,
      row.created_at || nowIso(),
    )
    .run();
  return getPhoto(db, row.id);
}

export async function getPhoto(db, id) {
  return db
    .prepare(
      `SELECT id, object_key, filename, content_type, size_bytes, title, uploaded_by, created_at
       FROM photos WHERE id = ?`,
    )
    .bind(id)
    .first();
}

export async function listPhotos(db, limit = 100) {
  const safe = Math.min(Math.max(Number(limit) || 100, 1), 200);
  const { results } = await db
    .prepare(
      `SELECT id, object_key, filename, content_type, size_bytes, title, uploaded_by, created_at
       FROM photos ORDER BY created_at DESC LIMIT ?`,
    )
    .bind(safe)
    .all();
  return results || [];
}

export async function deletePhoto(db, id) {
  const row = await getPhoto(db, id);
  if (!row) return null;
  await db.prepare('DELETE FROM photos WHERE id = ?').bind(id).run();
  return row;
}
