/**
 * Vercel Edge Middleware: サイト全体の Basic 認証保護
 */

export function middleware(req) {
  const basicAuth = req.headers.get('authorization');

  // Vercel の環境変数から認証情報を取得
  const authUser = process.env.AUTH_USER;
  const authPass = process.env.AUTH_PASS;

  // 認証設定が未完了の場合は安全側に倒してアクセスを遮断（Fail-Closed）
  if (!authUser || !authPass) {
    return new Response('500 Internal Server Error: AUTH_USER or AUTH_PASS is not configured in Vercel.', {
      status: 500,
      headers: { 'Content-Type': 'text/plain; charset=utf-8' },
    });
  }

  if (basicAuth && basicAuth.startsWith('Basic ')) {
    try {
      const authValue = basicAuth.split(' ')[1];
      if (authValue) {
        // Base64 デコード
        const decoded = atob(authValue);
        const colonIdx = decoded.indexOf(':');
        if (colonIdx !== -1) {
          const user = decoded.slice(0, colonIdx);
          const pass = decoded.slice(colonIdx + 1);

          if (user === authUser && pass === authPass) {
            return; // 認証成功: 後続の画面または API へ通す
          }
        }
      }
    } catch {
      // デコード失敗時はスルーして401へ
    }
  }

  // 認証失敗または未ログイン
  return new Response('401 Unauthorized: ログインが必要です。', {
    status: 401,
    headers: {
      'WWW-Authenticate': 'Basic realm="Image Bulk Processor - Staff Only"',
      'Content-Type': 'text/plain; charset=utf-8',
    },
  });
}

// 静的アセット（画像やfavicon）も含めて全体を保護
export const config = {
  matcher: ['/:path*'],
};
