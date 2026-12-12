# MCP Auth Gateway

ローカルで動く複数の MCP サーバーから、許可したツールだけを HTTPS 経由で公開するための単一管理者向けゲートウェイです。公開するツール名、JSON Schema、固定引数、認証方式、利用制限は JSON で設定できます。ツールやサービスの追加後はゲートウェイを再起動します。

```text
MCP client → HTTPS reverse proxy → 127.0.0.1:18873 → local MCP servers
                                   /mcp/library  → /mcp
                                   /mcp/speech   → /mcp
```

| 入口 | 認証 | 有効になる条件 |
| --- | --- | --- |
| `/mcp/<id>` | 認可コード + PKCE（S256） | `auth` に `oauth` を指定、または省略 |
| `/mcp/<id>-key` | 固定 Bearer キー | `auth` に `apiKey` を指定し、そのサービスにキーハッシュを登録 |

クライアント側はステートレスな Streamable HTTP の POST、上流側は `http://127.0.0.1:<port>/<path>` の Streamable HTTP に対応します。公開範囲は `tools/list` と `tools/call` が中心です。stdio、外部ホスト、上流専用の認証ヘッダー、リソース・プロンプトの中継、上流ツールの自動公開には対応していません。

MCP TypeScript SDK v2 を使用します。2026-07-28 では `initialize` やセッション ID は不要です。従来の `initialize` を使うクライアントも同じ URL で利用できます。上流はクライアント側とは独立に新旧の仕様を判定します。[通信方式と互換性](docs/design.md#通信方式と互換性)を参照してください。

## 動作確認

Node.js 24 以降と npm を使用します。常駐実行にはファイル権限を検査できる macOS または Linux を想定しています。

```sh
npm ci --ignore-scripts
npm test
```

テストはループバック上のモックと一時的な認証情報を使用します。実サーバーや公開 URL は不要です。新旧の MCP 通信、認証と入力制限、旧仕様の上流セッション終了、リダイレクト・再送の抑止を確認します。

## 設定だけで MCP を追加する

[書籍検索の設定例](examples/gateway.json) は、上流の `catalog_search` を `find_books` として公開します。利用者が指定できるのは `title` と `limit` です。ゲートウェイが `collection` を固定し、余分な引数や範囲外の値を拒否します。

1. 設定の `services` に任意のサービス ID を追加し、`upstream` にローカルの接続先を指定します。
2. `tools` に公開するツールと入力条件を列挙します。外部から変更させない値は `fixedArguments` に置きます。
3. OAuth を使う場合は、許可する `oauthClients[].services` にその ID を追加します。各クライアントに必要なサービスだけを割り当てます。
4. 再起動後、権限を与えたクライアントからツール一覧と実際の応答を確認します。

読み上げには、用途の異なる二つの設定例があります。

- [標準の例](examples/speech.json)：`fixedArguments.connectionName` で接続名を固定します。呼び出しは毎分3回、間隔は10秒以上、同時に1件までです。`setup:local` はこの例を使います。
- [オーナー専用の例](examples/speech-owner.json)：認証済みの呼び出しには回数・間隔・同時実行数の制限を設けません。`connectionName` は呼び出しごとに指定でき、省略すれば引数に追加しません。このサービスに権限のある全クライアントが同じ条件になるため、本人専用の設定で使ってください。

どちらの例も `text` は空白だけの値を認めず、文字数の上限は設けません。JSON リクエスト全体には 16 KiB の上限があります。既存の設定ファイルは自動では変更されません。[利用制限](docs/design.md#利用制限)と[従来の設定](docs/design.md#従来の設定)も参照してください。

## ローカルで起動する

```sh
npm run setup:local
MCP_GATEWAY_CONFIG="$HOME/.config/mcp-auth-gateway/config.json" npm start
```

初期設定は読み上げのサンプルと開発用固定キーを含みます。上流の URL と接続名は例です。実サービスに向けると実際にツールが動きます。固定キーは同じディレクトリの `bootstrap.json` にあります。ローカルの初期設定には OAuth クライアントを登録しません。

## 公開用の設定を作る

[設定例](examples/gateway.json)を作業ツリーの外にコピーし、上流 URL、ツール定義、OAuth クライアント ID と正確なリダイレクト URI を実際の値に差し替えます。次の例では作成したテンプレートを `$HOME/.config/gateway-template.json` に置きます。公開 origin には実際の HTTPS ホストと必要なポートを指定します。

```sh
npm run setup:production -- https://gateway.example.org:10000 "$HOME/.config/gateway-template.json"
```

- 初期化先は `~/.config/mcp-auth-gateway-production/` です。任意の保存先を最後の引数に指定できます。初期化は既存ディレクトリを上書きしません。
- 本番用テンプレートは OAuth 専用です。クライアントごとに新しいシークレットを生成し、管理者パスワードとともに `bootstrap.json` に保存します。開発用キーは生成しません。
- `bootstrap.json` の内容を安全に保管し、利用するクライアントに必要な ID とシークレットだけを登録します。管理者パスワードをクライアントへ渡さないでください。初期ファイルは保管後に削除してください。
- `config.json` には署名用秘密鍵やクライアントシークレットが含まれます。ディレクトリは 0700、ファイルは 0600 に保ちます。運用中の設定変更はこのファイルに対して行います。

```sh
MCP_GATEWAY_CONFIG="$HOME/.config/mcp-auth-gateway-production/config.json" npm start
```

初期化と起動はリバースプロキシや Tailscale の設定を変更しません。公開前に [OAuth と Funnel の確認手順](docs/design.md#公開前の確認) と [セキュリティ上の注意](SECURITY.md) を確認してください。

## Gemini での事前登録

[Gemini のカスタムアプリ設定](https://support.google.com/gemini/answer/17209137?hl=en)で対象の MCP URL を入力し、詳細設定から事前登録した ID とシークレットを指定します。リダイレクト URI はクライアントが実際に使用する完全な URL を登録します。動的クライアント登録は無効です。利用できる機能や接続条件は [Google の OAuth ガイド](https://developers.google.com/connected-apps/mcp/oauth) と対象アカウントの画面で確認してください。

設定項目、互換性、認証フロー、運用上の制約は [設計・運用ガイド](docs/design.md) にまとめています。
