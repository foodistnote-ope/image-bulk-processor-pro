/**
 * Vercel Serverless Function: 画面アクセスの Basic 認証ゲートウェイ
 * 認証成功時のみ template.html を返却します。
 */

'use strict';

const fs = require('fs');
const path = require('path');
const crypto = require('crypto');

function safeCompare(a, b) {
  const bufA = Buffer.from(a, 'utf8');
  const bufB = Buffer.from(b, 'utf8');
  if (bufA.length !== bufB.length) {
    crypto.timingSafeEqual(bufA, bufA);
    return false;
  }
  return crypto.timingSafeEqual(bufA, bufB);
}

module.exports = function handler(req, res) {
  const AUTH_USER = (process.env.AUTH_USER || '').trim();
  const AUTH_PASS = (process.env.AUTH_PASS || '').trim();

  // 認証設定が未完了の場合は安全側に倒してアクセスを遮断（Fail-Closed）
  if (!AUTH_USER || !AUTH_PASS) {
    res.writeHead(500, { 'Content-Type': 'text/plain; charset=utf-8' });
    return res.end('500 Internal Server Error: AUTH_USER または AUTH_PASS が Vercel の環境変数に設定されていません。');
  }

  const authHeader = req.headers['authorization'] || '';
  if (authHeader.startsWith('Basic ')) {
    try {
      const credentials = Buffer.from(authHeader.slice(6), 'base64').toString('utf8');
      const colonIdx = credentials.indexOf(':');
      if (colonIdx !== -1) {
        const inputUser = credentials.slice(0, colonIdx);
        const inputPass = credentials.slice(colonIdx + 1);

        if (safeCompare(inputUser, AUTH_USER) && safeCompare(inputPass, AUTH_PASS)) {
          // 認証成功: HTML 画面を返却
          const htmlPath = path.join(__dirname, '../template.html');
          const html = fs.readFileSync(htmlPath, 'utf8');
          res.writeHead(200, { 'Content-Type': 'text/html; charset=utf-8' });
          return res.end(html);
        }
      }
    } catch {
      // 形式不正時は失敗扱い
    }
  }

  // 認証失敗または未ログイン
  res.writeHead(401, {
    'WWW-Authenticate': 'Basic realm="Image Bulk Processor - Staff Only"',
    'Content-Type': 'text/plain; charset=utf-8'
  });
  res.end('401 Unauthorized: ログインが必要です。');
};
