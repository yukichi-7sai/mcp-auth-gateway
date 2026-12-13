# MCP Auth Gateway

ローカルで動く複数の MCP サーバーを、1つのプロセスからサービス別の URL と認証で公開する単一管理者向けゲートウェイです。既定では JSON に列挙したツールだけを中継します。サービスごとに、上流の全ツールや Skills の読み取りを選ぶこともできます。

```text
MCP client → HTTPS reverse proxy → 127.0.0.1:18873 → local MCP servers
                                   /mcp/library  → /mcp
                                   /mcp/speech   → /mcp
```

| 入口 | 認証 | 有効になる条件 |
| --- | --- | --- |
| `/mcp/<id>` | 認可コード + PKCE（S256） | `auth` に `oauth` を指定、または省略 |
| `/mcp/<id>-key` | 固定 Bearer キー | `auth` に `apiKey` を指定し、そのサービスにキーハッシュを登録 |

クライアント側はステートレスな Streamable HTTP の POST、上流側は `http://127.0.0.1:<port>/<path>` の Streamable HTTP に対応します。上流ごとに[専用の Bearer トークン](#bearer-認証が必要な上流に接続する)を設定できます。公開範囲は `tools/list` と `tools/call`、明示的に有効にした場合のスキル一覧・詳細・ファイル読み取りです。stdio、外部ホスト、一般リソース・プロンプト・購読の中継には対応しません。

MCP TypeScript SDK v2 を使用します。2026-07-28 では `initialize` やセッション ID は不要です。従来の `initialize` を使うクライアントも同じ URL で利用できます。上流はクライアント側とは独立に新旧の仕様を判定します。[通信方式と互換性](docs/design.md#通信方式と互換性)を参照してください。

外部に公開する前に、[セキュリティ上の注意](SECURITY.md)と[設計・運用ガイド](docs/design.md)を確認してください。実際の設定ファイルや認証情報はリポジトリの外で管理します。

## 動作確認

Node.js 24 以降と npm を使用します。常駐実行にはファイル権限を検査できる macOS または Linux を想定しています。

```sh
npm ci --ignore-scripts
npm test
```

テストはループバック上のモックと一時的な認証情報を使用します。実サーバーや公開 URL は不要です。新旧の MCP 通信、認証と入力制限、旧仕様の上流セッション終了、リダイレクト・再送の抑止、同名のツールやスキルを持つ2つのサービスの分離、ファイルのバイト一致と検証失敗時の拒否を確認します。

## 設定だけで MCP を追加する

[書籍検索の設定例](examples/gateway.json) は、上流の `catalog_search` を `find_books` として公開します。利用者が指定できるのは `title` と `limit` です。ゲートウェイが `collection` を固定し、余分な引数や範囲外の値を拒否します。

1. 設定の `services` に任意のサービス ID を追加し、`upstream` にローカルの接続先を指定します。
2. `tools` に公開するツールと入力条件を列挙します。外部から変更させない値は `fixedArguments` に置きます。全ツールを許可する場合は `tools` の代わりに `toolMode: "all"` を指定します。
3. OAuth の手動登録では `oauthClients[].services` にサービス ID を追加します。動的登録では、通常はクライアント側で接続する MCP URL を選び、入口ごとに許可します。
4. 再起動後、権限を与えたクライアントからツール一覧と実際の応答を確認します。

### Bearer 認証が必要な上流に接続する

対象の `services.<id>` に `upstreamBearerTokenFile` を追加します。次は[書籍検索の設定例](examples/gateway.json)の `services.library` に指定する2項目です。既存の `tools` や入口の認証設定はそのまま使えます。

```json
{
  "upstream": "http://127.0.0.1:18875/mcp",
  "upstreamBearerTokenFile": "/home/example/.config/catalog/token"
}
```

ファイルには `Bearer ` を付けずにトークンだけを1行で保存し、実際の絶対パスを指定します。プロジェクト外に置き、実行ユーザーが所有する親ディレクトリを 0700、ファイルを 0600 にします。値を JSON に書く必要はありません。

ゲートウェイは起動時にファイルを読み、そのサービスの上流への通信にだけ `Authorization: Bearer …` を付けます。指定がなければ認証ヘッダーを付けません。指定したファイルを読み取れない場合や形式・権限が不正な場合は起動を中止します。トークン更新後は再起動してください。[ファイルの条件と動的登録への影響](docs/design.md#上流の-bearer-認証)も確認してください。

### 上流の全ツールとスキルを使う

[2サービスの設定例](examples/all-tools.json)では、`/mcp/library` は全ツールとスキル、`/mcp/archive` は全ツールだけを公開します。別々のクライアントを割り当てているため、片方のアクセス権で他方は利用できません。

- `toolMode: "all"` は上流で**今後追加されるツールも対象**です。一覧と呼び出しのたびに取得し直すため、上流の追加だけならゲートウェイの再起動は不要です。ツール名や入力を制限する場合は既定の許可リストを使います。
- `skills: true` はツールの公開方式と独立しています。[Skills over MCP](https://modelcontextprotocol.io/extensions/skills/overview) 対応のクライアントと上流で、一覧にある静的スキルの `SKILL.md` や参照ファイルを取得できます。個別の URL は追加しません。省略時は無効です。

どちらも認証済みの対象サービスに限ります。設定変更後は再起動し、既存の認可が広がらないか確認してください。[公開範囲と検証](docs/design.md#全ツールとスキルの中継)も参照してください。

### 読み上げの設定例

読み上げには、用途の異なる二つの設定例があります。

- [標準の例](examples/speech.json)：`fixedArguments.connectionName` で接続名を固定します。呼び出しは毎分3回、間隔は10秒以上、同時に1件までです。`setup:local` はこの例を使います。
- [オーナー専用の例](examples/speech-owner.json)：認証済みの呼び出しには回数・間隔・同時実行数の制限を設けません。`connectionName` は呼び出しごとに指定でき、省略すれば引数に追加しません。このサービスに権限のある全クライアントが同じ条件になるため、本人専用の設定で使ってください。

どちらの例も `text` は空白だけの値を認めず、文字数の上限は設けません。JSON リクエスト全体には 16 KiB の上限があります。既存の設定ファイルは自動では変更されません。[利用制限](docs/design.md#利用制限)も参照してください。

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
- 本番用テンプレートは OAuth 専用です。手動登録するクライアントごとに新しいシークレットを生成し、管理者パスワードとともに `bootstrap.json` に保存します。開発用キーは生成しません。
- `bootstrap.json` の内容を安全に保管し、利用するクライアントに必要な ID とシークレットだけを登録します。管理者パスワードをクライアントへ渡さないでください。初期ファイルは保管後に削除してください。
- `config.json` には署名用秘密鍵やクライアントシークレットが含まれます。ディレクトリは 0700、ファイルは 0600 に保ちます。運用中の設定変更はこのファイルに対して行います。

```sh
MCP_GATEWAY_CONFIG="$HOME/.config/mcp-auth-gateway-production/config.json" npm start
```

初期化と起動はリバースプロキシや Tailscale の設定を変更しません。公開前に [OAuth と Funnel の確認手順](docs/design.md#公開前の確認) と [セキュリティ上の注意](SECURITY.md) を確認してください。

## 動的登録と接続先の選択

使うクライアントの設定だけをトップレベルに追加します。各プロファイルは省略すると無効です。次は3種類を併用する例です。Gemini の戻り先は実際の URL に置き換えてください。

```json
{
  "geminiRegistration": { "redirectUris": ["https://oauth-redirect.googleusercontent.com/r/example-client"] },
  "chatgptRegistration": {},
  "claudeRegistration": {}
}
```

プロファイル内の `services` を省略すると、OAuth が有効なすべてのサービスが**接続候補**になります。固定キー専用の入口は含みません。候補を絞る場合だけ、たとえば `"chatgptRegistration": { "services": ["speech"] }` と指定します。

クライアントには `https://gateway.example.org/mcp/speech` など、使う入口の URL を登録します。登録だけではツールは使えません。管理者がこの入口を許可しても、そのトークンで `/mcp/library` は使えません。別の入口を使うには、その URL で改めて認可します。サービスの追加などで候補が変わった場合は、再起動後に該当クライアントの再登録と再認可が必要です。

## ChatGPT のクライアント登録

OAuth の動的登録（DCR）を選びます。[OpenAI の固定の戻り先](https://developers.openai.com/plugins/build/auth#redirect-url) `https://chatgpt.com/connector_platform_oauth_redirect` だけを受け付けます。接続ごとの ID を含む別形式の戻り先や CIMD は対象外です。[認証の条件](docs/design.md#chatgpt-用の動的登録)

## Claude のクライアント登録

Claude 側で OAuth の **Automatic registration (DCR)** を選びます。

[Anthropic の案内](https://support.claude.com/en/articles/11175166-get-started-with-custom-connectors-using-remote-mcp)で手動登録用に示されている `https://claude.ai/api/mcp/auth_callback` の完全一致1件だけを許可します。実際の DCR が同じ戻り先や登録項目を使うかは未確認です。CIMD や他の URL への自動切り替えはありません。

## Gemini のクライアント登録

[Gemini Apps Developer Mode](https://developers.google.com/connected-apps/mcp/dev-mode/usage) には手動登録と動的登録があります。

- **手動登録（既定）**：[カスタムアプリ設定](https://support.google.com/gemini/answer/17209137?hl=en)の詳細設定に事前発行した ID とシークレットを入力します。
- **動的登録（任意）**：[設定例](examples/gemini-registration.json)の `geminiRegistration` を使うと、登録用の `POST /register` を公開し、認可サーバーのメタデータで案内します。手動登録と併用できます。どの動的登録プロファイルも指定しない場合は登録用 URL はありません。

動的登録では、戻り先の設定を次のどちらかにします。

- **完全一致（推奨）**：管理者が実際の戻り先 URL 全体を確認できるときは、`redirectUris` に列挙します。設定例の `example-client` は架空の値です。
- **本番用の初回登録**：個別の URL が事前に分からない場合に限り、`redirectUris` を削除し、代わりに `"googleProductionCallbacks": true` を指定できます。1登録につき、[Google 公式の戻り先](https://developers.google.com/connected-apps/mcp/oauth)の本番ホスト `https://oauth-redirect.googleusercontent.com` の `/r/<ID>` または `/a/<ID>` を1件だけ受け付けます。sandbox・test は対象外です。

初回登録の設定は自動では解除されません。どちらも登録後の戻り先はクライアントごとに完全一致で検証します。登録だけでは権限は得られず、Google からの依頼であることも保証されません。自分が開始した接続の戻り先と権限を確認し、管理者としてログイン・許可してください。完全一致の設定に切り替えて再起動すると、以前の動的登録は失効し、再登録と再認可が必要です。

動的登録はローカルの模擬クライアントで確認しています。Gemini の画面で戻り先を事前に取得できるか、実際の登録要求に含まれる項目、URL の入力だけで接続できるかは未確認です。詳細は[動的登録の条件と制限](docs/design.md#gemini-用の動的登録)を参照してください。

設定項目、互換性、認証フロー、運用上の制約は [設計・運用ガイド](docs/design.md) にまとめています。

## ライセンス

このプロジェクトは [MIT License](LICENSE) で配布します。コピーや再配布の際は、著作権表示と許諾文を含めてください。依存パッケージには、それぞれのライセンスが適用されます。
