# 軽量で安全な公式Node.jsイメージを使用
FROM node:20-alpine

# 作業ディレクトリの設定
WORKDIR /app

# ファイルのコピー（.dockerignore により .env 等の秘密情報は除外されます）
COPY package.json ./
COPY server.js ./
COPY api/_lib/ ./api/_lib/
COPY api/_private/template.html ./api/_private/template.html

# セキュリティのため、管理者(root)ではなく一般ユーザー(node)で実行
USER node

# アプリケーションが待ち受けるポート番号
EXPOSE 3000

# サーバー起動コマンド
CMD ["node", "server.js"]
