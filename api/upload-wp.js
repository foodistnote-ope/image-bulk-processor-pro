/**
 * Vercel Serverless Function: WordPress 画像直接中継 API
 * エンドポイント: POST /api/upload-wp
 */

'use strict';

const https = require('https');
const http = require('http');
const crypto = require('crypto');
const path = require('path');

// Vercel の自動ボディパーサーを無効化し、生のバイナリストリームとして受信（5MB上限チェックとメモリ保護のため）
module.exports.config = {
  api: {
    bodyParser: false,
  },
};

const MAX_IMAGE_BYTES = 5 * 1024 * 1024; // 実データ上限 5MB

module.exports = async function handler(req, res) {
  // POST メソッドのみ許可
  if (req.method !== 'POST') {
    res.setHeader('Allow', 'POST');
    res.writeHead(405, { 'Content-Type': 'application/json; charset=utf-8' });
    return res.end(JSON.stringify({ error: 'Method Not Allowed' }));
  }

  // 1. 環境変数の検証（Fail-Closed）
  const WP_URL = (process.env.WP_URL || '').trim().replace(/\/$/, '');
  const WP_USER = (process.env.WP_USER || '').trim();
  const WP_APP_PASSWORD = (process.env.WP_APP_PASSWORD || '').trim();
  const AUTH_USER = (process.env.AUTH_USER || '').trim();
  const AUTH_PASS = (process.env.AUTH_PASS || '').trim();

  if (!WP_URL || !WP_USER || !WP_APP_PASSWORD || !AUTH_USER || !AUTH_PASS) {
    console.error('[WP_CONFIG_ERR] Vercelの環境変数（WP_URL / WP_USER / WP_APP_PASSWORD / AUTH_USER / AUTH_PASS）が設定されていません');
    res.writeHead(500, { 'Content-Type': 'application/json; charset=utf-8' });
    return res.end(JSON.stringify({ error: 'サーバーの設定が完了していません。VercelのEnvironment Variablesをご確認ください。' }));
  }

  // 2. Basic 認証チェック（API直接呼び出しの不正通信を防止）
  const authHeader = req.headers['authorization'] || '';
  let authValid = false;
  if (authHeader.startsWith('Basic ')) {
    try {
      const creds = Buffer.from(authHeader.slice(6), 'base64').toString('utf8');
      const colonIdx = creds.indexOf(':');
      if (colonIdx !== -1) {
        const u = creds.slice(0, colonIdx);
        const p = creds.slice(colonIdx + 1);
        const bufA = Buffer.from(u, 'utf8');
        const bufB = Buffer.from(AUTH_USER, 'utf8');
        const bufC = Buffer.from(p, 'utf8');
        const bufD = Buffer.from(AUTH_PASS, 'utf8');
        if (bufA.length === bufB.length && bufC.length === bufD.length) {
          if (crypto.timingSafeEqual(bufA, bufB) && crypto.timingSafeEqual(bufC, bufD)) {
            authValid = true;
          }
        }
      }
    } catch {}
  }
  if (!authValid) {
    res.writeHead(401, {
      'WWW-Authenticate': 'Basic realm="Image Bulk Processor - Staff Only"',
      'Content-Type': 'application/json; charset=utf-8'
    });
    return res.end(JSON.stringify({ error: '401 Unauthorized: 認証が必要です。' }));
  }

  // 3. 独自ヘッダー検証（CSRF防止）
  if (req.headers['x-requested-with'] !== 'XMLHttpRequest') {
    res.writeHead(400, { 'Content-Type': 'application/json; charset=utf-8' });
    return res.end(JSON.stringify({ error: '不正なリクエストヘッダーです。' }));
  }

  // 3. Content-Type 検証（JPEG固定）
  const contentType = req.headers['content-type'] || '';
  if (!contentType.toLowerCase().startsWith('image/jpeg')) {
    res.writeHead(415, { 'Content-Type': 'application/json; charset=utf-8' });
    return res.end(JSON.stringify({ error: '送信できる画像形式は JPEG (image/jpeg) のみです。' }));
  }

  // 4. サイズ上限の事前チェック（Content-Length ヘッダー）
  const contentLength = parseInt(req.headers['content-length'] || '0', 10);
  if (contentLength > MAX_IMAGE_BYTES) {
    res.writeHead(413, { 'Content-Type': 'application/json; charset=utf-8' });
    return res.end(JSON.stringify({ error: '画像サイズが上限（5MB）を超えています。' }));
  }

  // 5. ストリーム受信と累積バイト数の制限チェック
  const chunks = [];
  let totalBytes = 0;
  let isTooLarge = false;

  req.on('data', chunk => {
    if (isTooLarge) return;
    totalBytes += chunk.length;
    if (totalBytes > MAX_IMAGE_BYTES) {
      isTooLarge = true;
      req.destroy();
      res.writeHead(413, { 'Content-Type': 'application/json; charset=utf-8' });
      return res.end(JSON.stringify({ error: '画像サイズが上限（5MB）を超えています。' }));
    }
    chunks.push(chunk);
  });

  req.on('error', err => {
    if (!res.writableEnded) {
      res.writeHead(400, { 'Content-Type': 'application/json; charset=utf-8' });
      res.end(JSON.stringify({ error: '画像データの受信中にエラーが発生しました。' }));
    }
  });

  req.on('end', async () => {
    if (isTooLarge || res.writableEnded) return;

    const buffer = Buffer.concat(chunks);
    if (buffer.length === 0) {
      res.writeHead(400, { 'Content-Type': 'application/json; charset=utf-8' });
      return res.end(JSON.stringify({ error: '画像データが空です。' }));
    }

    // 6. マジックバイト検証（先頭3バイトが 0xFF 0xD8 0xFF であること）
    if (buffer.length < 3 || buffer[0] !== 0xFF || buffer[1] !== 0xD8 || buffer[2] !== 0xFF) {
      res.writeHead(400, { 'Content-Type': 'application/json; charset=utf-8' });
      return res.end(JSON.stringify({ error: '指定されたデータは有効なJPEG画像ではありません。' }));
    }

    // 7. ファイル名の安全なサニタイズ（元ファイル名の保持 ＋ 過去日時の自動クリーニング）
    const now = new Date();
    const pad = n => String(n).padStart(2, '0');
    const dateStr = `${now.getFullYear()}${pad(now.getMonth() + 1)}${pad(now.getDate())}_${pad(now.getHours())}${pad(now.getMinutes())}${pad(now.getSeconds())}`;
    const randomHex = crypto.randomBytes(4).toString('hex');
    const defaultFallbackName = `wp_img_${dateStr}_${randomHex}.jpg`;

    let safeFilename = defaultFallbackName;
    const rawFilenameHeader = req.headers['x-image-filename'];
    if (rawFilenameHeader) {
      try {
        let decoded = decodeURIComponent(rawFilenameHeader);
        decoded = decoded.replace(/[\r\n\0]/g, '');
        decoded = path.basename(decoded);
        decoded = decoded.replace(/[\\/:*?"<>|]/g, '_').trim();
        let base = decoded.replace(/\.[^.]+$/, '').trim().slice(0, 80);

        // 過去の日時パターン（-YYYYMMDDHHMMSS 形式）を自動除去してクリーン化
        const cleanedBase = base.replace(/-(?:19|20)\d{6,12}(?:-\d{6,14})*/g, '').replace(/[-_]+$/, '').trim();
        if (cleanedBase && !/^[._\s]+$/.test(cleanedBase)) {
          base = cleanedBase;
        }

        if (base && !/^[._\s]+$/.test(base)) {
          safeFilename = `${base}.jpg`;
        }
      } catch (err) {
        console.warn(`[FILENAME_DECODE_ERR] ファイル名の復号失敗: ${err.message}`);
      }
    }

    // 8. WordPress REST API への送信
    try {
      const basicAuth = Buffer.from(`${WP_USER}:${WP_APP_PASSWORD}`).toString('base64');
      const wpEndpoint = `${WP_URL}/wp-json/wp/v2/media/`;
      const cleanName = safeFilename.replace(/["\\]/g, '');
      const contentDisposition = `attachment; filename="${encodeURIComponent(cleanName)}"`;

      const wpReq = (wpEndpoint.startsWith('https:') ? https : http).request(wpEndpoint, {
        method: 'POST',
        headers: {
          'Authorization': `Basic ${basicAuth}`,
          'Content-Type': 'image/jpeg',
          'Content-Disposition': contentDisposition,
          'Content-Length': buffer.length
        },
        timeout: 30000
      }, wpRes => {
        let wpBody = '';
        wpRes.setEncoding('utf8');
        wpRes.on('data', chunk => { wpBody += chunk; });
        wpRes.on('end', () => {
          if (wpRes.statusCode >= 200 && wpRes.statusCode < 300) {
            try {
              const data = JSON.parse(wpBody);
              console.log(`[WP_UPLOAD_SUCCESS] ファイル: ${safeFilename} (ID: ${data.id})`);
              res.writeHead(200, { 'Content-Type': 'application/json; charset=utf-8' });
              return res.end(JSON.stringify({
                success: true,
                id: data.id,
                url: data.source_url,
                filename: safeFilename
              }));
            } catch {
              // レスポンス解析失敗
            }
          }

          console.error(`[WP_UPLOAD_ERROR] WordPress APIエラー HTTP ${wpRes.statusCode}: ${wpBody}`);
          res.writeHead(502, { 'Content-Type': 'application/json; charset=utf-8' });
          res.end(JSON.stringify({ error: 'WordPressへの画像保存に失敗しました。' }));
        });
      });

      wpReq.on('timeout', () => {
        wpReq.destroy();
        if (!res.writableEnded) {
          res.writeHead(504, { 'Content-Type': 'application/json; charset=utf-8' });
          res.end(JSON.stringify({ error: 'WordPressへの送信がタイムアウトしました。' }));
        }
      });

      wpReq.on('error', err => {
        console.error(`[WP_UPLOAD_NET_ERROR] 送信エラー: ${err.message}`);
        if (!res.writableEnded) {
          res.writeHead(502, { 'Content-Type': 'application/json; charset=utf-8' });
          res.end(JSON.stringify({ error: 'WordPressへの接続に失敗しました。' }));
        }
      });

      wpReq.write(buffer);
      wpReq.end();

    } catch (e) {
      console.error(`[WP_UPLOAD_EXCEPTION] 例外: ${e.message}`);
      res.writeHead(500, { 'Content-Type': 'application/json; charset=utf-8' });
      res.end(JSON.stringify({ error: '内部サーバーエラーが発生しました。' }));
    }
  });
};
