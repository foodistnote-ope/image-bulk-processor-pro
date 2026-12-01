/**
 * Vercel Serverless Function: WordPress 画像直接中継 API
 * エンドポイント: POST /api/upload-wp
 */

'use strict';

const https = require('https');
const http = require('http');
const {
  validateAuthConfig,
  verifyBasicAuthHeader,
  validateWpUrl,
  sanitizeUploadFilename
} = require('./_lib/auth');

// Vercel のリクエストボディ上限（約4.5MB）に合わせて 4MB に設定
const MAX_IMAGE_BYTES = 4 * 1024 * 1024;
const SIZE_LIMIT_ERROR_MSG = '画像サイズが上限（4MB）を超えています。リサイズ設定の横幅を小さくするか、容量上限設定を下げてから再度送信してください。';

module.exports = function handler(req, res) {
  return new Promise(resolve => {
    const finish = (statusCode, headers, body) => {
      if (!res.writableEnded) {
        res.writeHead(statusCode, headers);
        res.end(body);
      }
      resolve();
    };

    const finishJson = (statusCode, payload, extraHeaders = {}) => {
      finish(
        statusCode,
        Object.assign({ 'Content-Type': 'application/json; charset=utf-8' }, extraHeaders),
        JSON.stringify(payload)
      );
    };

    // POST メソッドのみ許可
    if (req.method !== 'POST') {
      res.setHeader('Allow', 'POST');
      return finishJson(405, { error: 'Method Not Allowed' });
    }

    // 1. 環境変数の検証（Fail-Closed）
    const authConfig = validateAuthConfig(process.env.AUTH_USER, process.env.AUTH_PASS);
    const wpUrlCheck = validateWpUrl(process.env.WP_URL);
    const WP_USER = (process.env.WP_USER || '').trim();
    const WP_APP_PASSWORD = (process.env.WP_APP_PASSWORD || '').trim();
    const ALLOWED_ORIGIN = (process.env.ALLOWED_ORIGIN || '').trim().replace(/\/$/, '');

    const configErrors = [...authConfig.errors];
    if (!wpUrlCheck.valid) configErrors.push(wpUrlCheck.error);
    if (!WP_USER) configErrors.push('WP_USER が未設定です。');
    if (!WP_APP_PASSWORD) configErrors.push('WP_APP_PASSWORD が未設定です。');
    if (!ALLOWED_ORIGIN) configErrors.push('ALLOWED_ORIGIN が未設定です。');

    if (configErrors.length > 0) {
      console.error('[WP_CONFIG_ERR]', configErrors.join(' / '));
      return finishJson(500, {
        error: 'サーバーの設定が完了していないか、セキュリティ基準を満たしていません。VercelのEnvironment Variablesをご確認ください。'
      });
    }

    const WP_URL = wpUrlCheck.url;

    // 2. Basic 認証チェック（API直接呼び出しの不正通信を防止）
    const { authenticated } = verifyBasicAuthHeader(
      req.headers['authorization'],
      authConfig.user,
      authConfig.pass
    );

    if (!authenticated) {
      return finishJson(
        401,
        { error: '401 Unauthorized: 認証が必要です。' },
        { 'WWW-Authenticate': 'Basic realm="Image Bulk Processor - Staff Only"' }
      );
    }

    // 3. Origin の完全一致検証（Origin 必須・外部サイトからのCSRF誘導を防止）
    const origin = req.headers['origin'];
    if (!origin || origin !== ALLOWED_ORIGIN) {
      console.warn(`[CSRF_BLOCKED] 不正なOriginからのPOST: ${origin || '未指定'}`);
      return finishJson(403, { error: '許可されていないオリジンからのリクエストです。' });
    }

    // 4. 独自ヘッダー検証（CSRF防止）
    if (req.headers['x-requested-with'] !== 'XMLHttpRequest') {
      return finishJson(400, { error: '不正なリクエストヘッダーです。' });
    }

    // 5. Content-Type 検証（JPEG固定）
    const contentType = req.headers['content-type'] || '';
    if (!contentType.toLowerCase().startsWith('image/jpeg')) {
      return finishJson(415, { error: '送信できる画像形式は JPEG (image/jpeg) のみです。' });
    }

    // 6. サイズ上限の事前チェック（Content-Length ヘッダー）
    const contentLength = parseInt(req.headers['content-length'] || '0', 10);
    if (contentLength > MAX_IMAGE_BYTES) {
      if (typeof req.pause === 'function') req.pause();
      res.on('finish', () => {
        if (typeof req.destroy === 'function') req.destroy();
      });
      return finishJson(413, { error: SIZE_LIMIT_ERROR_MSG }, { Connection: 'close' });
    }

    // 7. ストリーム受信と累積バイト数の制限チェック
    const chunks = [];
    let totalBytes = 0;
    let isTooLarge = false;

    req.on('data', chunk => {
      if (isTooLarge) return;
      totalBytes += chunk.length;
      if (totalBytes > MAX_IMAGE_BYTES) {
        isTooLarge = true;
        chunks.length = 0;
        if (typeof req.pause === 'function') req.pause();
        res.on('finish', () => {
          if (typeof req.destroy === 'function') req.destroy();
        });
        return finishJson(413, { error: SIZE_LIMIT_ERROR_MSG }, { Connection: 'close' });
      }
      chunks.push(chunk);
    });

    req.on('error', () => {
      if (!isTooLarge) {
        finishJson(400, { error: '画像データの受信中にエラーが発生しました。' });
      }
    });

    req.on('end', () => {
      if (isTooLarge || res.writableEnded) return resolve();

      const buffer = Buffer.concat(chunks);
      if (buffer.length === 0) {
        return finishJson(400, { error: '画像データが空です。' });
      }

      // 8. マジックバイト検証（先頭3バイトが 0xFF 0xD8 0xFF であること）
      if (buffer.length < 3 || buffer[0] !== 0xFF || buffer[1] !== 0xD8 || buffer[2] !== 0xFF) {
        return finishJson(400, { error: '指定されたデータは有効なJPEG画像ではありません。' });
      }

      // 9. ファイル名の安全なサニタイズ（制御文字・方向制御文字・過去日時の除去）
      const { filename: safeFilename, decodeError } = sanitizeUploadFilename(req.headers['x-image-filename']);
      if (decodeError) {
        console.warn(`[FILENAME_DECODE_ERR] ファイル名の復号失敗: ${decodeError.message}`);
      }

      // 10. WordPress REST API への送信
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
                return finishJson(200, {
                  success: true,
                  id: data.id,
                  url: data.source_url,
                  filename: safeFilename
                });
              } catch {
                // レスポンス解析失敗
              }
            }

            console.error(`[WP_UPLOAD_ERROR] WordPress APIエラー HTTP ${wpRes.statusCode}: ${wpBody}`);
            return finishJson(502, { error: 'WordPressへの画像保存に失敗しました。' });
          });
        });

        wpReq.on('timeout', () => {
          wpReq.destroy();
          return finishJson(504, { error: 'WordPressへの送信がタイムアウトしました。' });
        });

        wpReq.on('error', err => {
          console.error(`[WP_UPLOAD_NET_ERROR] 送信エラー: ${err.message}`);
          return finishJson(502, { error: 'WordPressへの接続に失敗しました。' });
        });

        wpReq.write(buffer);
        wpReq.end();

      } catch (e) {
        console.error(`[WP_UPLOAD_EXCEPTION] 例外: ${e.message}`);
        return finishJson(500, { error: '内部サーバーエラーが発生しました。' });
      }
    });
  });
};

// Vercel の自動ボディパーサーを無効化し、生のバイナリストリームとして受信（4MB上限チェックとメモリ保護のため）
// ※ module.exports = function handler... の後ろで定義して上書きされないようにする
module.exports.config = {
  api: {
    bodyParser: false,
  },
};
