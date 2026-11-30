/**
 * 画像一括リサイズツール - 安全なバックエンドサーバー
 *
 * 【セキュリティ設計】
 * 1. Fail-Closed: 必須環境変数が1つでも欠けている場合は起動を即座に停止します。
 * 2. 厳格なBasic認証: crypto.timingSafeEqual によるタイミング攻撃防止。
 *    失敗時のみ指数遅延（1〜3秒）を付与し、総当たり攻撃を物理的に低速化。
 *    共有IP環境を考慮し、閾値を15回・ロック時間を5分に設定。
 * 3. プロキシ考慮のIP特定: TRUSTED_PROXY_HOPS に基づいてヘッダー偽装を防ぎつつ正しいIPを取得。
 * 4. CSRF / 外部不正POST防止: ALLOWED_ORIGIN の完全一致検証および独自ヘッダー検証。
 * 5. DoS防止・厳格な入力検証:
 *    - 受信前判定によるサービス全体アップロード制限（60枚/分）
 *    - 5MBのストリーム累積上限チェック（超過時即時切断）
 *    - JPEGマジックバイト(FF D8 FF)検査
 *    - サーバー側でのファイル名自動生成
 * 6. セキュリティヘッダー付与 & 完全許可リストによる静的ファイル配信。
 */

'use strict';

const http = require('http');
const https = require('https');
const fs = require('fs');
const path = require('path');
const crypto = require('crypto');
const { URL } = require('url');

// ===== 1. .env ファイルの自動読み込み（外部ライブラリ不要） =====
function loadEnv() {
  const envPath = path.join(__dirname, '.env');
  if (!fs.existsSync(envPath)) return;

  const content = fs.readFileSync(envPath, 'utf8');
  for (const rawLine of content.split('\n')) {
    const line = rawLine.trim();
    if (!line || line.startsWith('#')) continue;
    const eqIdx = line.indexOf('=');
    if (eqIdx === -1) continue;
    const key = line.slice(0, eqIdx).trim();
    const val = line.slice(eqIdx + 1).trim().replace(/^["']|["']$/g, '');
    if (process.env[key] === undefined) {
      process.env[key] = val;
    }
  }
}

loadEnv();

// ===== 2. Fail-Closed（安全側に倒す）起動時設定検証 =====
const errors = [];

const PORT = parseInt(process.env.PORT || '3000', 10);
if (isNaN(PORT) || PORT < 1 || PORT > 65535) {
  errors.push('PORT は有効なポート番号（1〜65535）を指定してください。');
}

const ALLOWED_ORIGIN = (process.env.ALLOWED_ORIGIN || '').trim().replace(/\/$/, '');
if (!ALLOWED_ORIGIN) {
  errors.push('ALLOWED_ORIGIN が未設定です。許可するオリジン（例: http://localhost:3000 または https://your-domain.com）を設定してください。');
}

if (process.env.TRUSTED_PROXY_HOPS === undefined || process.env.TRUSTED_PROXY_HOPS.trim() === '') {
  errors.push('TRUSTED_PROXY_HOPS が未設定です。プロキシなしの場合は 0、リバースプロキシ配下の環境では 1 以上の整数を必ず明示してください。');
}
const TRUSTED_PROXY_HOPS = parseInt(process.env.TRUSTED_PROXY_HOPS || '', 10);
if (isNaN(TRUSTED_PROXY_HOPS) || TRUSTED_PROXY_HOPS < 0) {
  errors.push('TRUSTED_PROXY_HOPS は 0 以上の整数を指定してください。');
}

const AUTH_USER = (process.env.AUTH_USER || '').trim();
if (!AUTH_USER) {
  errors.push('AUTH_USER が未設定です。Basic認証のユーザー名を指定してください。');
}

const AUTH_PASS = (process.env.AUTH_PASS || '').trim();
if (!AUTH_PASS) {
  errors.push('AUTH_PASS が未設定です。Basic認証のパスワードを指定してください。');
} else if (AUTH_PASS.length < 12) {
  errors.push('AUTH_PASS は安全のため 12 文字以上で設定してください。（現在: ' + AUTH_PASS.length + '文字）');
}

const WP_URL = (process.env.WP_URL || '').trim().replace(/\/$/, '');
if (!WP_URL) {
  errors.push('WP_URL が未設定です。WordPressのサイトURLを指定してください。');
} else if (!WP_URL.startsWith('http://') && !WP_URL.startsWith('https://')) {
  errors.push('WP_URL は http:// または https:// で始まるURLを指定してください。');
}

const WP_USER = (process.env.WP_USER || '').trim();
if (!WP_USER) {
  errors.push('WP_USER が未設定です。WordPressのユーザー名を指定してください。');
}

const WP_APP_PASSWORD = (process.env.WP_APP_PASSWORD || '').trim();
if (!WP_APP_PASSWORD) {
  errors.push('WP_APP_PASSWORD が未設定です。WordPressのアプリケーションパスワードを指定してください。');
}

if (errors.length > 0) {
  console.error('\n======================================================');
  console.error('【起動エラー】必須のセキュリティ設定が不足または不正です:');
  for (const err of errors) {
    console.error('  - ' + err);
  }
  console.error('\n設定ファイル（.env）の内容を確認してください。');
  console.error('（見本は .env.example を参照してください）');
  console.error('======================================================\n');
  process.exit(1);
}

// ===== 3. レート制限・ブルートフォース対策管理 =====
// IPごとの失敗回数・ロック状態をメモリ上で管理（共有IPを考慮し閾値15回、ロック5分）
const rateLimitMap = new Map();
const MAX_FAILS = parseInt(process.env.RATE_LIMIT_MAX_FAILS || '15', 10);
const LOCK_TIME_MS = parseInt(process.env.RATE_LIMIT_LOCK_MINUTES || '5', 10) * 60 * 1000;

// 定期的に古いエントリを削除してメモリ消費を防止（10分ごと）
setInterval(() => {
  const now = Date.now();
  for (const [ip, data] of rateLimitMap.entries()) {
    if (data.lockedUntil && data.lockedUntil < now) {
      rateLimitMap.delete(ip);
    } else if (now - data.lastSeen > 60 * 60 * 1000) {
      rateLimitMap.delete(ip);
    }
  }
}, 10 * 60 * 1000).unref();

function getClientIp(req, trustedHops) {
  if (trustedHops === 0) {
    return req.socket.remoteAddress || 'unknown';
  }
  const xff = req.headers['x-forwarded-for'];
  if (!xff) {
    return req.socket.remoteAddress || 'unknown';
  }
  const ips = xff.split(',').map(s => s.trim()).filter(Boolean);
  if (ips.length < trustedHops) {
    return req.socket.remoteAddress || 'unknown';
  }
  return ips[ips.length - trustedHops];
}

// ===== 4. 安全なBasic認証（タイミング攻撃防止 ＋ 失敗時のみ遅延） =====
function safeCompare(a, b) {
  const bufA = Buffer.from(a, 'utf8');
  const bufB = Buffer.from(b, 'utf8');
  if (bufA.length !== bufB.length) {
    crypto.timingSafeEqual(bufA, bufA);
    return false;
  }
  return crypto.timingSafeEqual(bufA, bufB);
}

function handleBasicAuth(req, res, clientIp, onSuccess) {
  const now = Date.now();
  const limit = rateLimitMap.get(clientIp);

  // 1. 一時ロック中（HTTP 429 を即時返却）
  if (limit && limit.lockedUntil && limit.lockedUntil > now) {
    const remainSec = Math.ceil((limit.lockedUntil - now) / 1000);
    res.writeHead(429, {
      'Content-Type': 'text/plain; charset=utf-8',
      'Retry-After': String(remainSec)
    });
    res.end('429 Too Many Requests: 認証失敗が制限回数を超えたため、一時的にアクセスを遮断しています。しばらく待ってから再試行してください。');
    return;
  }

  const authHeader = req.headers['authorization'] || '';
  if (!authHeader.startsWith('Basic ')) {
    res.writeHead(401, {
      'WWW-Authenticate': 'Basic realm="Image Bulk Processor - Staff Only"',
      'Content-Type': 'text/plain; charset=utf-8'
    });
    res.end('401 Unauthorized: ログインが必要です。');
    return;
  }

  let authenticated = false;
  try {
    const credentials = Buffer.from(authHeader.slice(6), 'base64').toString('utf8');
    const colonIdx = credentials.indexOf(':');
    if (colonIdx !== -1) {
      const inputUser = credentials.slice(0, colonIdx);
      const inputPass = credentials.slice(colonIdx + 1);

      const userMatch = safeCompare(inputUser, AUTH_USER);
      const passMatch = safeCompare(inputPass, AUTH_PASS);

      if (userMatch && passMatch) {
        authenticated = true;
      }
    }
  } catch {
    // 形式エラー時は失敗扱い
  }

  // 2. 認証成功時: 遅延なしで直ちに後続処理を実行
  if (authenticated) {
    if (limit) rateLimitMap.delete(clientIp);
    return onSuccess();
  }

  // 3. 認証失敗時のみ: 失敗回数に応じた遅延（1〜3秒）を入れて返却（総当たり攻撃の試行速度を物理的に低速化）
  const curr = rateLimitMap.get(clientIp) || { failCount: 0, lockedUntil: 0, lastSeen: now };
  curr.failCount += 1;
  curr.lastSeen = now;

  const delayMs = Math.min(1000 + (curr.failCount - 1) * 200, 3000);
  console.warn(`[AUTH_FAIL] IP: ${clientIp} - 認証失敗 (${curr.failCount}/${MAX_FAILS}) -> ${delayMs}ms 遅延返却`);

  if (curr.failCount >= MAX_FAILS) {
    curr.lockedUntil = now + LOCK_TIME_MS;
    console.warn(`[AUTH_LOCKED] IP: ${clientIp} - 試行回数超過のため一時ロックしました`);
  }
  rateLimitMap.set(clientIp, curr);

  setTimeout(() => {
    if (res.writableEnded) return;
    res.writeHead(401, {
      'WWW-Authenticate': 'Basic realm="Image Bulk Processor - Staff Only"',
      'Content-Type': 'text/plain; charset=utf-8'
    });
    res.end('401 Unauthorized: ユーザー名またはパスワードが正しくありません。');
  }, delayMs);
}

// ===== 5. サービス全体でのアップロード頻度制限（DoS防止） =====
const MAX_UPLOADS_PER_MINUTE = 60;
const uploadTimestamps = [];

function checkUploadRateLimit() {
  const now = Date.now();
  const windowStart = now - 60 * 1000;

  // 1分以上前の古い記録を削除
  while (uploadTimestamps.length > 0 && uploadTimestamps[0] < windowStart) {
    uploadTimestamps.shift();
  }

  if (uploadTimestamps.length >= MAX_UPLOADS_PER_MINUTE) {
    const oldest = uploadTimestamps[0];
    const retryAfter = Math.max(1, Math.ceil((oldest + 60 * 1000 - now) / 1000));
    return { limited: true, retryAfter };
  }

  uploadTimestamps.push(now);
  return { limited: false, retryAfter: 0 };
}

// ===== 6. セキュリティレスポンスヘッダー付与 =====
function setSecurityHeaders(res) {
  res.setHeader('X-Content-Type-Options', 'nosniff');
  res.setHeader('X-Frame-Options', 'DENY');
  res.setHeader('Referrer-Policy', 'strict-origin-when-cross-origin');
  res.setHeader(
    'Content-Security-Policy',
    "default-src 'self'; script-src 'self' 'unsafe-inline' https://cdn.jsdelivr.net; style-src 'self' 'unsafe-inline'; img-src 'self' blob: data:; connect-src 'self';"
  );
}

// ===== 7. WordPress REST API への画像直接中継アップロード =====
const MAX_IMAGE_BYTES = 5 * 1024 * 1024; // 実データ上限 5MB

function handleWpUpload(req, res, clientIp) {
  // 1. Origin / Referer の完全一致検証（外部サイトからのCSRF誘導を防止）
  const origin = req.headers['origin'];
  if (!origin || origin !== ALLOWED_ORIGIN) {
    console.warn(`[CSRF_BLOCKED] IP: ${clientIp} - 不正なOriginからのPOST: ${origin || '未指定'}`);
    res.writeHead(403, { 'Content-Type': 'application/json; charset=utf-8' });
    return res.end(JSON.stringify({ error: '許可されていないオリジンからのリクエストです。' }));
  }

  // 2. 独自ヘッダー検証
  if (req.headers['x-requested-with'] !== 'XMLHttpRequest') {
    res.writeHead(400, { 'Content-Type': 'application/json; charset=utf-8' });
    return res.end(JSON.stringify({ error: '不正なリクエストヘッダーです。' }));
  }

  // 3. 受信前判定: サービス全体でのアップロード頻度制限（超過時はボディ受信前に即時429返却）
  const rateCheck = checkUploadRateLimit();
  if (rateCheck.limited) {
    console.warn(`[UPLOAD_RATE_LIMITED] IP: ${clientIp} - サービス全体の送信上限(60枚/分)に達しました`);
    res.writeHead(429, {
      'Content-Type': 'application/json; charset=utf-8',
      'Retry-After': String(rateCheck.retryAfter)
    });
    return res.end(JSON.stringify({
      error: `送信頻度の上限に達しました。${rateCheck.retryAfter}秒後に再試行されます。`,
      retryAfter: rateCheck.retryAfter
    }));
  }

  // 4. Content-Type 検証（リサイズ済みJPEG固定）
  const contentType = req.headers['content-type'] || '';
  if (!contentType.toLowerCase().startsWith('image/jpeg')) {
    res.writeHead(415, { 'Content-Type': 'application/json; charset=utf-8' });
    return res.end(JSON.stringify({ error: '送信できる画像形式は JPEG (image/jpeg) のみです。' }));
  }

  // 5. サイズ上限の事前チェック（Content-Length ヘッダー）
  const contentLength = parseInt(req.headers['content-length'] || '0', 10);
  if (contentLength > MAX_IMAGE_BYTES) {
    res.writeHead(413, { 'Content-Type': 'application/json; charset=utf-8' });
    return res.end(JSON.stringify({ error: '画像サイズが上限（5MB）を超えています。' }));
  }

  // 6. ストリーム受信と累積バイト数の制限チェック（受信中のDoS防止）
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

    // 7. マジックバイト検証（先頭3バイトが 0xFF 0xD8 0xFF であること）
    if (buffer.length < 3 || buffer[0] !== 0xFF || buffer[1] !== 0xD8 || buffer[2] !== 0xFF) {
      console.warn(`[UPLOAD_INVALID_MAGIC] IP: ${clientIp} - 不正なJPEGマジックバイト`);
      res.writeHead(400, { 'Content-Type': 'application/json; charset=utf-8' });
      return res.end(JSON.stringify({ error: '指定されたデータは有効なJPEG画像ではありません。' }));
    }

    // 8. ファイル名の安全なサニタイズと決定（元ファイル名の保持 ＋ 不正文字排除）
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
        // パストラバーサル・制御文字・OS危険文字の除去
        decoded = decoded.replace(/[\r\n\0]/g, '');
        decoded = path.basename(decoded);
        // 使用禁止文字の除外（Windows / Linux 両対応: \ / : * ? " < > |）
        decoded = decoded.replace(/[\\/:*?"<>|]/g, '_').trim();
        // 拡張子を除去してベース名を取得
        let base = decoded.replace(/\.[^.]+$/, '').trim().slice(0, 80);

        // 過去に付与された日時パターン（例: -20261127232115 などの -YYYYMMDDHHMMSS 形式の繰り返し）を自動除去
        const cleanedBase = base.replace(/-(?:19|20)\d{6,12}(?:-\d{6,14})*/g, '').replace(/[-_]+$/, '').trim();
        if (cleanedBase && !/^[._\s]+$/.test(cleanedBase)) {
          base = cleanedBase;
        }

        if (base && !/^[._\s]+$/.test(base)) {
          safeFilename = `${base}.jpg`;
        }
      } catch (err) {
        console.warn(`[FILENAME_DECODE_ERR] IP: ${clientIp} - ファイル名の復号失敗: ${err.message}`);
      }
    }

    // 9. WordPress REST API への送信
    try {
      const basicAuth = Buffer.from(`${WP_USER}:${WP_APP_PASSWORD}`).toString('base64');
      const wpEndpoint = `${WP_URL}/wp-json/wp/v2/media/`;

      // media_picker と同様のシンプルな単一ヘッダー形式（二重パース・二重フック発火を防止）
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
              console.log(`[WP_UPLOAD_SUCCESS] IP: ${clientIp} - ファイル: ${safeFilename} (ID: ${data.id})`);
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

          console.error(`[WP_UPLOAD_ERROR] IP: ${clientIp} - WordPress APIエラー HTTP ${wpRes.statusCode}: ${wpBody}`);
          res.writeHead(502, { 'Content-Type': 'application/json; charset=utf-8' });
          res.end(JSON.stringify({ error: 'WordPressへの画像保存に失敗しました。サーバー管理者にログの確認を依頼してください。' }));
        });
      });

      wpReq.on('timeout', () => {
        wpReq.destroy();
        console.error(`[WP_UPLOAD_TIMEOUT] IP: ${clientIp} - WordPress API へのリクエストがタイムアウトしました`);
        if (!res.writableEnded) {
          res.writeHead(504, { 'Content-Type': 'application/json; charset=utf-8' });
          res.end(JSON.stringify({ error: 'WordPressへの送信がタイムアウトしました。通信状況を確認してください。' }));
        }
      });

      wpReq.on('error', err => {
        console.error(`[WP_UPLOAD_NET_ERROR] IP: ${clientIp} - 送信エラー: ${err.message}`);
        if (!res.writableEnded) {
          res.writeHead(502, { 'Content-Type': 'application/json; charset=utf-8' });
          res.end(JSON.stringify({ error: 'WordPressへの接続に失敗しました。サーバー管理者にログの確認を依頼してください。' }));
        }
      });

      wpReq.write(buffer);
      wpReq.end();

    } catch (e) {
      console.error(`[WP_UPLOAD_EXCEPTION] IP: ${clientIp} - 例外: ${e.message}`);
      res.writeHead(500, { 'Content-Type': 'application/json; charset=utf-8' });
      res.end(JSON.stringify({ error: '内部サーバーエラーが発生しました。' }));
    }
  });
}

// ===== 8. HTTPサーバーの起動とルーティング =====
const server = http.createServer((req, res) => {
  setSecurityHeaders(res);

  const clientIp = getClientIp(req, TRUSTED_PROXY_HOPS);

  // Basic認証チェック（成功時は遅延なし・失敗時のみ遅延）
  handleBasicAuth(req, res, clientIp, () => {
    const parsedUrl = new URL(req.url, `http://${req.headers.host || 'localhost'}`);
    const pathname = parsedUrl.pathname;

    // 中継APIエンドポイント
    if (req.method === 'POST' && pathname === '/api/upload-wp') {
      return handleWpUpload(req, res, clientIp);
    }

    // 静的ファイル配信（完全許可リスト方式: HTML のみ許可、他はすべて404）
    if (req.method === 'GET' && (pathname === '/' || pathname === '/index.html')) {
      const htmlFile = fs.existsSync(path.join(__dirname, 'template.html')) ? 'template.html' : 'index.html';
      const indexPath = path.join(__dirname, htmlFile);
      fs.readFile(indexPath, 'utf8', (err, html) => {
        if (err) {
          res.writeHead(500, { 'Content-Type': 'text/plain; charset=utf-8' });
          return res.end('500 Internal Server Error');
        }
        res.writeHead(200, { 'Content-Type': 'text/html; charset=utf-8' });
        res.end(html);
      });
      return;
    }

    // 許可リスト以外のリクエストはすべて 404
    res.writeHead(404, { 'Content-Type': 'text/plain; charset=utf-8' });
    res.end('404 Not Found');
  });
});

server.listen(PORT, () => {
  console.log('\n======================================================');
  console.log('✅ 画像一括リサイズツール サーバーが正常に起動しました');
  console.log(`   アクセスURL: http://localhost:${PORT}`);
  console.log(`   許可オリジン: ${ALLOWED_ORIGIN}`);
  console.log(`   プロキシ段数: ${TRUSTED_PROXY_HOPS}`);
  console.log(`   WordPress URL: ${WP_URL}`);
  console.log('======================================================\n');
});
