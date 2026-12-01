/**
 * Vercel Serverless Function: 画面アクセスの Basic 認証ゲートウェイ
 * 認証成功時のみ非公開ディレクトリ（api/_private/template.html）のHTMLを返却します。
 */

'use strict';

const fs = require('fs');
const path = require('path');
const { validateAuthConfig, verifyBasicAuthHeader } = require('./_lib/auth');

module.exports = function handler(req, res) {
  const authConfig = validateAuthConfig(process.env.AUTH_USER, process.env.AUTH_PASS);

  // 認証設定が未完了またはパスワード12文字未満の場合は安全側に倒して遮断（Fail-Closed）
  if (!authConfig.valid) {
    console.error('[AUTH_CONFIG_ERR]', authConfig.errors.join(' / '));
    res.writeHead(500, { 'Content-Type': 'text/plain; charset=utf-8' });
    return res.end('500 Internal Server Error: サーバーの認証設定が不足または基準を満たしていません。VercelのEnvironment Variablesをご確認ください。');
  }

  const { authenticated } = verifyBasicAuthHeader(
    req.headers['authorization'],
    authConfig.user,
    authConfig.pass
  );

  if (authenticated) {
    try {
      // 認証成功: 非公開領域の HTML 画面を返却
      const htmlPath = path.join(__dirname, '_private', 'template.html');
      const html = fs.readFileSync(htmlPath, 'utf8');
      res.writeHead(200, { 'Content-Type': 'text/html; charset=utf-8' });
      return res.end(html);
    } catch (err) {
      console.error('[HTML_READ_ERR] template.html の読み込みに失敗しました:', err.message);
      res.writeHead(500, { 'Content-Type': 'text/plain; charset=utf-8' });
      return res.end('500 Internal Server Error');
    }
  }

  // 認証失敗または未ログイン
  res.writeHead(401, {
    'WWW-Authenticate': 'Basic realm="Image Bulk Processor - Staff Only"',
    'Content-Type': 'text/plain; charset=utf-8'
  });
  res.end('401 Unauthorized: ログインが必要です。');
};
