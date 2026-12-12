import { createHash, timingSafeEqual } from 'node:crypto';

export const MAX_BODY = 16 * 1024;
export const sha = value => createHash('sha256').update(value).digest();
export const same = (a, b) => typeof a === 'string' && typeof b === 'string' && timingSafeEqual(sha(a), sha(b));

export function fail(status, message) {
  throw Object.assign(new Error(message), { status });
}

export function send(res, code, data, extra = {}) {
  res.writeHead(code, { 'Content-Type': 'application/json; charset=utf-8', ...extra });
  res.end(JSON.stringify(data));
}

export async function readBody(req, limit = MAX_BODY) {
  if (Number(req.headers['content-length']) > limit) fail(413, 'Request too large');
  const chunks = [];
  let size = 0;
  // Leave the socket open so the caller can still receive a 413 response.
  for await (const part of req.iterator({ destroyOnReturn: false })) {
    size += part.length;
    if (size > limit) fail(413, 'Request too large');
    chunks.push(part);
  }
  return Buffer.concat(chunks, size).toString('utf8');
}

export function perMinute(count, gapMs = 0) {
  if (count === null && gapMs === 0) return () => true;
  let last = -Infinity;
  let times = [];
  return () => {
    const now = Date.now();
    if (gapMs > 0 && now - last < gapMs) return false;
    if (count !== null) {
      times = times.filter(t => now - t < 60_000);
      if (times.length >= count) return false;
      times.push(now);
    }
    last = now;
    return true;
  };
}

export function checkRate(admit) {
  if (!admit()) fail(429, 'Too many requests');
}
