import type { ApiCode } from '../../api/types';

// Stored file metadata is authoritative; repository-root and old blob URLs share this one path.
export function codeFileUrl(code: ApiCode): string | null {
  if (typeof code.url !== 'string' || !code.url || typeof code.repo !== 'string' || !code.repo ||
      typeof code.commit !== 'string' || !/^[a-f\d]{40}$/i.test(code.commit) ||
      typeof code.file !== 'string' || !code.file || typeof code.line !== 'number' ||
      !Number.isSafeInteger(code.line) || code.line <= 0) return null;
  const file = code.file;
  if (/^[A-Za-z]:/.test(file) || /[\\\u0000-\u001f\u007f]/.test(file) || /%[a-f\d]{2}/i.test(file) ||
      file.split('/').some(part => !part || part === '.' || part === '..')) return null;
  const repo = code.repo.split('/');
  if (repo.length !== 2 || repo.some(part => !/^[A-Za-z\d_.-]+$/.test(part) || part === '.' || part === '..')) return null;
  if (code.url !== code.url.trim() || /[\\\u0000-\u001f\u007f]/.test(code.url)) return null;
  try {
    const url = new URL(code.url);
    if (!['https:', 'http:'].includes(url.protocol) || url.username || url.password) return null;
    const path = url.pathname.replace(/\/$/, '').split('/').slice(1);
    const name = path[1]?.replace(/\.git$/, '');
    if (path[0]?.toLowerCase() !== repo[0]!.toLowerCase() || name?.toLowerCase() !== repo[1]!.toLowerCase() ||
        (path.length !== 2 && !(path.length >= 5 && path[2] === 'blob'))) return null;
    return url.origin + '/' + path[0] + '/' + name + '/blob/' + code.commit.toLowerCase() + '/' +
      file.split('/').map(encodeURIComponent).join('/') + '#L' + code.line;
  } catch {
    return null;
  }
}
