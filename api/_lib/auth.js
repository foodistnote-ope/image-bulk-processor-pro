/**
 * 共通セキュリティ・認証ユーティリティ
 * server.js / api/index.js / api/upload-wp.js の3か所で共通利用します。
 * ※ Vercel では「_」で始まるディレクトリ配下のファイルは公開エンドポイント化されません。
 */

'use strict';

const crypto = require('crypto');
const path = require('path');
const { URL } = require('url');

const MIN_AUTH_PASS_LENGTH = 12;

/**
 * タイミング攻撃を防ぐ定数時間文字列比較
 * 長さが異なる場合もダミー比較を行い、処理時間の差を抑えます。
 */
function safeCompare(a, b) {
  const bufA = Buffer.from(String(a), 'utf8');
  const bufB = Buffer.from(String(b), 'utf8');
  if (bufA.length !== bufB.length) {
    crypto.timingSafeEqual(bufA, bufA);
    return false;
  }
  return crypto.timingSafeEqual(bufA, bufB);
}

/**
 * Basic認証設定（AUTH_USER / AUTH_PASS）の検証（Fail-Closed）
 * AUTH_PASS は安全のため 12 文字以上を必須とします。
 */
function validateAuthConfig(authUser, authPass) {
  const errors = [];
  const user = (authUser || '').trim();
  const pass = (authPass || '').trim();

  if (!user) {
    errors.push('AUTH_USER が未設定です。Basic認証のユーザー名を指定してください。');
  }
  if (!pass) {
    errors.push('AUTH_PASS が未設定です。Basic認証のパスワードを指定してください。');
  } else if (pass.length < MIN_AUTH_PASS_LENGTH) {
    errors.push(`AUTH_PASS は安全のため ${MIN_AUTH_PASS_LENGTH} 文字以上で設定してください。（現在: ${pass.length}文字）`);
  }

  return {
    valid: errors.length === 0,
    errors,
    user,
    pass
  };
}

/**
 * Authorization ヘッダー（Basic認証）の検証
 * @returns {{ hasBasicHeader: boolean, authenticated: boolean }}
 */
function verifyBasicAuthHeader(authHeader, expectedUser, expectedPass) {
  const header = typeof authHeader === 'string' ? authHeader : '';
  if (!header.startsWith('Basic ')) {
    return { hasBasicHeader: false, authenticated: false };
  }

  try {
    const credentials = Buffer.from(header.slice(6), 'base64').toString('utf8');
    const colonIdx = credentials.indexOf(':');
    if (colonIdx !== -1) {
      const inputUser = credentials.slice(0, colonIdx);
      const inputPass = credentials.slice(colonIdx + 1);
      const userMatch = safeCompare(inputUser, expectedUser);
      const passMatch = safeCompare(inputPass, expectedPass);
      if (userMatch && passMatch) {
        return { hasBasicHeader: true, authenticated: true };
      }
    }
  } catch {
    // Base64デコードや形式不正時は認証失敗として扱う
  }

  return { hasBasicHeader: true, authenticated: false };
}

/**
 * WP_URL の検証（HTTPS必須・localhost / 127.0.0.1 のみ http:// を例外許可）
 * 例: http://localhost.evil.com は hostname が完全一致しないため拒否されます。
 */
function validateWpUrl(rawUrl) {
  const normalized = (rawUrl || '').trim().replace(/\/$/, '');
  if (!normalized) {
    return {
      valid: false,
      error: 'WP_URL が未設定です。WordPressのサイトURLを指定してください。',
      url: ''
    };
  }

  let parsed;
  try {
    parsed = new URL(normalized);
  } catch {
    return {
      valid: false,
      error: 'WP_URL のURL形式が正しくありません。https:// で始まる有効なURLを指定してください。',
      url: ''
    };
  }

  if (parsed.protocol === 'https:') {
    return { valid: true, error: null, url: normalized };
  }

  if (parsed.protocol === 'http:' && (parsed.hostname === 'localhost' || parsed.hostname === '127.0.0.1')) {
    return { valid: true, error: null, url: normalized };
  }

  return {
    valid: false,
    error: 'WP_URL は安全のため https:// で指定してください。（ローカル検証用の localhost / 127.0.0.1 のみ http:// を許可しています）',
    url: ''
  };
}

/**
 * アップロードファイル名の安全なサニタイズ
 * - Unicode制御文字および方向制御文字（BiDi / RLO等）を除去
 * - パストラバーサル・OS禁止文字・過去の日時付与パターンを除去
 * - 除去後に空になる場合はフォールバック名（wp_img_日付_ランダム.jpg）を返却
 */
function sanitizeUploadFilename(rawFilenameHeader) {
  const now = new Date();
  const pad = n => String(n).padStart(2, '0');
  const dateStr = `${now.getFullYear()}${pad(now.getMonth() + 1)}${pad(now.getDate())}_${pad(now.getHours())}${pad(now.getMinutes())}${pad(now.getSeconds())}`;
  const randomHex = crypto.randomBytes(4).toString('hex');
  const defaultFallbackName = `wp_img_${dateStr}_${randomHex}.jpg`;

  if (!rawFilenameHeader || typeof rawFilenameHeader !== 'string') {
    return { filename: defaultFallbackName, decodeError: null };
  }

  try {
    let decoded = decodeURIComponent(rawFilenameHeader);
    // Unicode制御文字（0x00-0x1F, 0x7F）および双方向テキスト制御文字（U+202A-202E, U+2066-2069）を除去
    decoded = decoded.replace(/[\u0000-\u001f\u007f\u202a-\u202e\u2066-\u2069]/g, '');
    // パス区切り文字を除去してベース名のみ抽出
    decoded = path.basename(decoded);
    // OS使用禁止文字を置換（Windows / Linux 両対応: \ / : * ? " < > |）
    decoded = decoded.replace(/[\\/:*?"<>|]/g, '_').trim();
    // 拡張子を除去してベース名を取得（最大80文字）
    let base = decoded.replace(/\.[^.]+$/, '').trim().slice(0, 80);

    // 過去に付与された日時パターン（例: -20261127232115 形式の繰り返し）を自動除去
    const cleanedBase = base.replace(/-(?:19|20)\d{6,12}(?:-\d{6,14})*/g, '').replace(/[-_]+$/, '').trim();
    if (cleanedBase && !/^[._\s]+$/.test(cleanedBase)) {
      base = cleanedBase;
    }

    if (base && !/^[._\s]+$/.test(base)) {
      return { filename: `${base}.jpg`, decodeError: null };
    }
  } catch (err) {
    return { filename: defaultFallbackName, decodeError: err };
  }

  return { filename: defaultFallbackName, decodeError: null };
}

module.exports = {
  MIN_AUTH_PASS_LENGTH,
  safeCompare,
  validateAuthConfig,
  verifyBasicAuthHeader,
  validateWpUrl,
  sanitizeUploadFilename
};
