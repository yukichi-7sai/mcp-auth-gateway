# 設計・運用ガイド

## 接続と信頼範囲

公開する HTTPS origin は一つです。ゲートウェイは IPv4 ループバックにだけ待ち受けます。リバースプロキシは公開側の Host とポートを保持し、ホストのルートからゲートウェイへ転送してください。ゲートウェイは Host を設定と照合し、転送ヘッダーを設定値から作り直します。外部のクライアントが任意の上流 URL を指定したり、複数サービスを横断して一覧を取得したりする機能はありません。

既定の許可リスト方式では、ツールごとに公開名、説明、入力の JSON Schema を設定します。この方式なら上流のツール一覧が変わっても公開範囲は増えません。実行時は入力を検証し、固定引数を追加し、指定された上流 MCP だけに接続します。クライアントの Bearer トークンやブラウザの Cookie は上流へ転送しません。

## 通信方式と互換性

[公式 TypeScript SDK v2](https://ts.sdk.modelcontextprotocol.io/v2/protocol-versions.html) の `@modelcontextprotocol/server`、`@modelcontextprotocol/client`、`@modelcontextprotocol/core`、`@modelcontextprotocol/node` を使用します。ゲートウェイは MCP 通信をいったん終端し、上流との通信が必要な要求ごとに新しい接続とリクエストを作ります。入口と上流は別々の仕様でも動作します。

| 接続先 | 2026-07-28 | 従来の仕様 |
| --- | --- | --- |
| クライアントからの入口 | `server/discover` に対応。直接 `tools/list`、`tools/call` も可能 | `initialize` に対応し、従来どおり単発の JSON 応答を返す |
| ローカルの上流 | `server/discover` → 必要な一覧・実行・読み取り。セッション操作なし | SDK の自動判定で旧仕様に切り替え、`initialize` と初期化通知を経て呼び出す。発行されたセッション ID はその呼び出しに限定 |

- 入口はどちらも POST 専用で、セッション ID を発行しません。公開 URL・認証・サービスごとの設定は共通です。OAuth のログイン状態やトークンの有効期限は MCP のセッションとは独立です。
- [2026-07-28 の Streamable HTTP](https://modelcontextprotocol.io/specification/2026-07-28/basic/transports/streamable-http) では、リクエストごとに `params._meta` の情報と `MCP-Protocol-Version`、`Mcp-Method`、ツール実行時は `Mcp-Name` を SDK が照合します。上流へは上流用のツール名でこれらを生成し直します。応答のサーバー識別情報にも上流の名前を使いません。
- 上流のリダイレクトを追わず、実行要求は一度だけ送ります。全ツール方式では、上流で取得した定義を SDK の `callTool` に明示し、`x-mcp-header` の指定にはその定義を使います。許可リスト方式は上流の `x-mcp-header` を自動取得しません。ヘッダーの不一致や `input_required` では、上流の一覧の再取得やツールの自動再実行をせずエラーを返します。

## テンプレートと秘密設定

[初期化手順](../README.md#公開用の設定を作る)では、秘密情報を含まないテンプレートから運用用の `config.json` を生成します。テンプレートの主な項目は以下のとおりです。

| 項目 | 内容 |
| --- | --- |
| `port` | ローカルの待受ポート。1024〜65535。既定は 18873。公開ポートとは独立 |
| `services` | サービス ID をキーとするオブジェクト。小文字の英字で始まり、英小文字、数字、ハイフンを使用可能。48文字以内。末尾の `-key` は予約済み |
| `oauthClients` | 手動登録するクライアントごとの `id`、任意の表示名 `name`、完全な許可 URL の配列 `redirectUris`、許可するサービス ID の配列 `services` |
| `claudeRegistration` | `{}` で有効。Claude の固定コールバックのみ。省略時は無効 |
| `chatgptRegistration` | `{}` で有効。ChatGPT の固定コールバックのみ。省略時は無効 |
| `geminiRegistration` | `redirectUris` または明示的な `googleProductionCallbacks: true` で有効。省略時は無効 |

動的登録の各プロファイルでは、`services` の省略時に OAuth 有効なサービスを起動時にすべて選びます。明示する場合は `{"services":["speech"]}` のように既存の OAuth サービス ID を列挙します。対象がない場合、`null`、ID やスコープの重複、固定キー専用サービスの指定は起動時に拒否します。初期化で省略した一覧は設定ファイルに書き戻しません。

生成後の設定には `environment`、`origin`、`passwordHash`、`cookieKey`、`jwks`、手動登録した各クライアントの `secret` も含まれます。ローカル用は `http://127.0.0.1:<port>`、本番用は正規化された HTTPS origin を使用します。末尾スラッシュやサブパスは付けません。手動でクライアントを追加する場合、`secret` には安全な乱数を base64url 形式で32〜128文字にした値を用います。

### サービス

| 項目 | 内容 |
| --- | --- |
| `upstream` | 既定ポート以外のポートを明示した HTTP ループバック URL。例 `http://127.0.0.1:18875/api/mcp`。ユーザー情報、クエリ、フラグメント、自己参照、リダイレクトは禁止 |
| `upstreamBearerTokenFile` | 上流専用の Bearer トークンファイルの絶対パス。省略時は上流に認証ヘッダーを送らない |
| `label` | 管理者に表示するサービス名。既定はサービス ID |
| `scope` | サービスごとの単一スコープ。既定は `mcp:<id>`。同じ動的登録プロファイル内では別々の値が必須 |
| `auth` | `["oauth"]` が既定。固定キーのみなら `["apiKey"]`、併用なら `["oauth", "apiKey"]` |
| `apiKeyHashes` | 固定キー有効時に限り必須。キー名から SHA-256 の小文字16進64桁への対応表。開発用の `local-test` は公開設定で拒否 |
| `toolMode` | `"allowlist"`（既定）または `"all"`。省略で全公開にはならない |
| `tools` | 許可リスト方式では公開名をキーとする1件以上のオブジェクトが必須。全ツール方式では空のオブジェクトでも指定不可 |
| `skills` | 真偽値。既定は `false`。どちらのツール方式でも個別に有効化できる |
| `limits` | 下記の利用制限。設定を省略した値には既定値が適用される |

本番初期化は OAuth 専用です。固定キーが必要なときは運用用の設定に `auth` と `apiKeyHashes` を明示し、再起動します。固定キーだけに変更するときは OAuth クライアントの許可リストからも対象サービスを外してください。各キーの権限はサービス単位です。異なる権限に分けたい場合は、同じ上流に複数のサービス ID を割り当てます。

### 上流の Bearer 認証

`upstreamBearerTokenFile` は、ゲートウェイが上流に接続するための設定です。クライアント側の `auth` とは独立しており、指定しても `-key` の入口は増えません。本番初期化でもファイルを検証し、生成する設定にはパスだけを保存します。

- ファイルとその直上のディレクトリはプロジェクト外で実行ユーザーが所有し、グループや他のユーザーに権限を与えません。ファイルは通常ファイルに限り、シンボリックリンクは使えません。`~` や環境変数は展開しません。
- ファイル全体で 8192 バイトまでです。[RFC 6750 §2.1](https://www.rfc-editor.org/rfc/rfc6750.html#section-2.1) のトークン部分だけを記載します。英数字と `-._~+/` が使え、末尾に `=` を付けられます。末尾の改行は LF または CRLF を1つだけ許容します。空白、空行、ヘッダー名、`Bearer ` の接頭辞は受け付けません。
- 初期化、能力照会、一覧の各ページ、ツール実行、スキルとファイルの取得、セッション終了に同じサービスのトークンを使います。送信先は設定した URL に固定します。上流が認証を拒否した場合、クライアントには中継失敗を返します。上流の認証要求やエラー本文は転送しません。
- 同じパスでトークンを更新した場合、再起動すると新しい値を使い、既存の動的登録を維持します。ファイルの指定を追加・削除したりパスを変えたりすると、そのサービスを対象に含む動的登録は再起動時に失効します。対象クライアントを再登録し、使用する入口ごとに許可してください。

### 全ツールとスキルの中継

[設定例](../examples/all-tools.json)のように、複数サービスを同じプロセスに置けます。サービスの URL、OAuth の対象リソース・スコープ、固定キー、上流の接続先、利用枠を分けます。名前や URI が同じでも別サービスの一覧やファイルは参照しません。設定を読むだけでは上流に接続しません。

- 既定の許可リストだけなら、能力照会や一覧にはローカルの情報で応答します。`toolMode: "all"` または `skills: true` の場合は、認証後の `server/discover` または `initialize` で上流の能力を確認します。ツールだけを使うクライアントにスキル取得は要求しません。
- **全ツール**：`tools/list` は SDK で検証した上流の全ページをまとめて返します。公開名の重複はエラーです。`tools/call` は同じ接続で改めて一覧を確認し、その名前と入力スキーマに合う呼び出しだけを送ります。上流に出力スキーマがあれば SDK で検証します。名前変更・固定引数・固定応答は許可リスト専用です。
- **スキル**：上流が `io.modelcontextprotocol/skills` と `resources` を宣言した場合に限り、スキルの読み取りを案内します。`skills/list` はメタデータを検証し、ファイルが列挙された静的スキル（1スキル最大512ファイル、合計16 MiB）だけを返します。`dynamic` は含めません。`skills/get` は一覧にある `SKILL.md` の URI だけを上流に問い合わせ、一覧と異なる結果を拒否します。
- **ファイル**：`resources/read` は、その時点の一覧で1つのマニフェストにだけ含まれる正確な URI に限ります。SDK がバイト数と SHA-256、`SKILL.md` の場合は先頭のメタデータも確認してから、テキストまたはバイナリを改変せずに返します。URI を外部 URL として取得する処理はありません。一般のリソースとテンプレートの一覧は常に空で、ディレクトリ読み取りや購読には対応しません。
- ツールとスキルの一覧は、上流のページを SDK の上限（各64ページ）までたどり1つの結果にまとめます。上限で打ち切った不完全な一覧は出さず、失敗として扱います。入口側でのカーソル指定は不要です。一覧とスキルの応答には `cacheScope: "private"`、`ttlMs: 0` を指定し、リクエスト間でキャッシュを共有しません。

仕様：[Skills over MCP（SEP-2640）](https://modelcontextprotocol.io/extensions/skills/overview)・[SDK の読み取りと検証](https://ts.sdk.modelcontextprotocol.io/v2/clients/skills.html)・[SDK のスキル公開](https://ts.sdk.modelcontextprotocol.io/v2/servers/skills.html)。

### 許可リストのツール

[書籍検索](../examples/gateway.json) と [読み上げ](../examples/speech.json) に実例があります。

| 項目 | 内容 |
| --- | --- |
| `description` | クライアントに公開する説明 |
| `inputSchema` | JSON Schema 2020-12。トップレベルは `type: "object"`、`properties` と `additionalProperties: false` が必須。引数なしなら `properties: {}` |
| `upstreamTool` | 呼び出す上流ツール名。省略時は公開名と同じ |
| `fixedArguments` | 上流にだけ渡す固定値。公開引数と同じキーは使用不可。利用者による上書きも拒否 |
| `annotations` | 任意の MCP ツール注釈。実際の権限は認証とサービスの許可リストで決まる |
| `successResult` | 任意の固定成功応答。省略時は上流の成功結果を返す。上流エラーは共通のエラーに置き換える |

`fixedArguments` はトップレベルのキー単位で結合します。入力値の暗黙の型変換や既定値の挿入は行いません。入れ子のオブジェクトでも不要な属性を禁止したい場合は、その階層にも `additionalProperties: false` を指定します。読み上げの受領応答は再生完了を保証しません。

### 利用制限

| `limits` の項目 | 既定値 | 対象 |
| --- | ---: | --- |
| `requestsPerMinute` | 240 | 認証済み MCP リクエスト |
| `callsPerMinute` | 30 | ツール実行の受付（全ツール方式では上流の一覧照合前に計上） |
| `minIntervalMs` | 0 | ツール呼び出し間隔の下限 |
| `maxConcurrent` | 2 | 同時に上流へ接続できる件数。能力照会・一覧・読み取りも含む |

項目を省略すると表の既定値を使います。`requestsPerMinute`、`callsPerMinute`、`maxConcurrent` は正の整数で上限を設定し、個別に `null` を指定したときだけその上限を外します。`minIntervalMs` は 0 以上の整数で、0 は間隔なしです。`limits: null` や `minIntervalMs: null` は設定エラーです。

[オーナー専用例](../examples/speech-owner.json)では、サービス定義に次を明示しています。これは認証後の利用枠の設定で、公開範囲・認証方式・本文サイズ・タイムアウトを変更しません。

```json
{
  "limits": {
    "requestsPerMinute": null,
    "callsPerMinute": null,
    "minIntervalMs": 0,
    "maxConcurrent": null
  }
}
```

認証エラー応答の枠は独立しています。`requestsPerMinute` が数値なら同数、省略または `null` なら毎分240件です。サービスごとに集計し、同一サービスの OAuth と固定キーは通常利用枠を共有します。認可開始、トークン発行、管理者操作、メタデータ、未知のパスには各240件／分の独立枠があります。管理者パスワードの照合はさらに8件／分に制限します。送信元 IP に依存せず、再起動でカウンターを初期化します。認証エラーの制限はトークン照合処理そのものを制限しません。

MCP 本文は16 KiB、承認フォームは4 KiB、上流通信は要求ごとに仕様の判定から一覧の取得・実行・読み取りまで合計5秒です。旧仕様の上流がセッション ID を返したときだけ、成功・失敗・タイムアウトを問わず終了用の DELETE を別枠で最大1秒試みます。終了が未対応または時間切れでも、得られたツール結果は変更しません。上限超過時の待ち行列や自動再送はありません。HTTP リクエストの上限超過は 429、ツール呼び出しの混雑は MCP の `isError` で返します。

## ChatGPT 用の動的登録

`"chatgptRegistration": {}` で有効にします。許可する戻り先は [OpenAI の固定コールバック](https://developers.openai.com/plugins/build/auth#redirect-url) `https://chatgpt.com/connector_platform_oauth_redirect` の1件だけで、末尾のスラッシュやクエリを含む別の URI は登録できません。CIMD を案内せず、クライアント申告の URL からメタデータを取得しません。

有効な動的登録プロファイルは同じ `/register`、登録数とリクエスト数の上限を共有します。申告名ではなく戻り先の完全一致で適用先を決め、利用するサービスは MCP URL ごとの認可で選びます。対象サービスが増減すると、再起動後に該当プロファイルの再登録と入口ごとの再認可が必要です。1つのプロファイルだけを追加・変更・削除しても、他の登録・認可は変わりません。

- `scope` を省略した登録では、対象サービスのスコープと `openid`、更新トークンを要求する場合は `offline_access` を含めます。認可時は対象サービス1件の `resource` と対応するスコープ、PKCE S256 が必要です。トークンの対象はそのサービスに限定されます。
- 認可サーバーのメタデータに `authorization_response_iss_parameter_supported: true` を掲載し、登録先への認可応答には成功・拒否・エラーいずれも公開 `issuer` と完全一致する `iss` を返します。トークンの発行、認可の有効期限、申告名の扱いは Gemini と共通です。

## Claude 用の動的登録

`claudeRegistration` のサービス指定・スコープ処理・期限・承認手順は ChatGPT と共通です。[公式の手動登録用 URL](https://support.claude.com/en/articles/11175166-get-started-with-custom-connectors-using-remote-mcp) `https://claude.ai/api/mcp/auth_callback` のみを動的登録でも受け付けます。Claude の実際の DCR が同じ URI、メタデータ、クライアント認証方式（`client_secret_post` または `client_secret_basic`）を使うかは未確認です。

## Gemini 用の動的登録

[Google の OAuth 2.1 ガイド](https://developers.google.com/connected-apps/mcp/oauth)と[開発者モード](https://developers.google.com/connected-apps/mcp/dev-mode/usage)に合わせ、[RFC 7591](https://www.rfc-editor.org/rfc/rfc7591.html) の登録機能を限定して提供します。汎用のクライアント登録や登録内容の取得・変更・削除 API は公開しません。

### 有効にする条件

[テンプレート](../examples/gemini-registration.json)のように、設定のトップレベルに次の項目を置きます。手動登録と併用でき、動的登録だけなら `oauthClients` は省略できます。本番初期化では全サービスを少なくとも一つの登録方式に割り当てます。

```json
{
  "geminiRegistration": {
    "redirectUris": ["https://oauth-redirect.googleusercontent.com/r/example-client"]
  }
}
```

1. 管理者が対象アプリの戻り先を**完全な URL**で確認してから設定します。ホストは `oauth-redirect.googleusercontent.com`、`oauth-redirect-sandbox.googleusercontent.com`、`oauth-redirect-test.googleusercontent.com` のいずれか、パスは `/r/<ID>` または `/a/<ID>` に限ります。HTTPS、ポート指定なし、ID は英数字・ハイフン・下線から始まる1〜256文字の単一要素（以降はピリオドとチルダも可）です。設定は重複のない1〜12件で、ワイルドカード、ユーザー情報、クエリ、フラグメントは使えません。
2. OAuth の接続候補を限定したい場合だけ、`geminiRegistration` 内に `"services": ["library"]` などと指定します。
3. いずれかの動的登録プロファイルを有効にしたときだけ、認可サーバーの検出結果に `registration_endpoint` が加わります。公開 origin とポートを維持した `/register` です。動的登録にもサービス別の MCP URL と保護対象メタデータを使います。

### 戻り先を事前に確定できない場合

次のように `redirectUris` の**代わりに** `googleProductionCallbacks` を真偽値 `true` にすると、登録時に限り、本番ホスト `oauth-redirect.googleusercontent.com` で上記の HTTPS・パス・ID 条件を満たす URL を1件だけ受け付けます。sandbox と test は許可しません。両方式の併用や、戻り先の選択を省いたプロファイルでは起動できません。

```json
{
  "geminiRegistration": {
    "googleProductionCallbacks": true
  }
}
```

この設定は特定のアプリに限らず、条件を満たす別の ID でも新規登録を受け付けます。初回成功後も自動停止しません。許可画面の URL は申告された値であり、接続元を証明しません。自分で始めた接続だけを承認してください。戻り先を確認できたら完全一致に変更できます。再起動で既存の動的登録が無効になるため、再登録と再認可が必要です。

### 登録から利用まで

1. クライアントが `POST /register` に 4 KiB 以内の JSON オブジェクトを送ります。必須の `redirect_uris` は完全一致方式なら設定済み URL だけからなる重複のない配列、本番用の初回登録なら上記の URL 1件の配列です。登録した URL はクライアントごとに完全一致で照合します。ほかに受け付けるのは任意の `client_name`、`application_type`（`web`）、`response_types`（`["code"]`）、`grant_types`（`authorization_code` 必須、`refresh_token` 任意）、`token_endpoint_auth_method`（既定 `client_secret_basic` または `client_secret_post`）、`scope` だけです。任意のサービス指定や自己発行の資格情報は受け付けません。
2. `scope` を指定するときは、許可されたサービススコープを1つ以上含めます。`openid` と、更新を要求する場合の `offline_access` も指定できます。省略時は設定済みの対象スコープと、更新を要求した場合の `offline_access` が登録されます。登録内容からサービスの権限を増やすことはできません。
3. 成功時は HTTP 201 で新しい ID、シークレット、発行・失効時刻と登録情報を返します。同じ申告名や URL を再び送っても、別の ID になり、既存のシークレットの再発行や登録の上書きは行いません。**登録だけでは MCP を使えません。**
4. 認可要求には対象サービス1つのスコープと `resource`、登録した戻り先、PKCE S256 を使います。承認画面では手動登録と自動登録を区別し、申告名、ID、戻り先、対象と権限を表示します。管理者がログインして許可したサービスのみ、コード交換後の専用トークンで利用できます。拒否した場合、認可コードは発行されません。

実際の Gemini が送る JSON、認証方式、初回の戻り先確認手順は未検証です。Google が案内する URL パターンだけで個別の戻り先を確定することはできません。また、Google の Persistent Linking は同一更新トークンの継続利用を求めますが、ゲートウェイは既存の更新時ローテーションを維持します。長期接続の互換性は確認していません。

## OAuth の確認

例として `https://gateway.example.org:10000/mcp/library` を使います。

1. 認証情報のない MCP リクエストには 401 と次のヘッダーが返ります。

   ```http
   WWW-Authenticate: Bearer resource_metadata="https://gateway.example.org:10000/.well-known/oauth-protected-resource/mcp/library", scope="library:read"
   ```

2. 指定された URL の `resource` が MCP の完全な URL と一致し、`authorization_servers` にポートを含む公開 origin が入ります。複数の保護対象を識別するため、パスなしの共通メタデータは提供しません。[RFC 9728 §3.1](https://www.rfc-editor.org/rfc/rfc9728.html#section-3.1)
3. `/.well-known/oauth-authorization-server` と `/.well-known/openid-configuration` は、同じ issuer、`/auth`、`/token`、`/jwks` の完全な URL と `S256` を案内します。認可エンドポイントのパスはメタデータで取得します。[RFC 8414](https://www.rfc-editor.org/rfc/rfc8414.html)
4. クライアントは認可要求とトークン交換で同じ `resource` を指定し、401 が示すスコープを要求します。管理者はブラウザでログインし、要求元と対象ツールを確認して許可または拒否します。戻り先は手動または動的に登録した URI と完全一致するものに限ります。[MCP の認可仕様](https://modelcontextprotocol.io/specification/latest/basic/authorization)
5. アクセストークンは10分、更新トークンは発行ごとに24時間、承認操作は5分、ログインセッションは1時間、認可は30日です。更新時は新しい更新トークンを保存します。単一管理者のパスワードは scrypt で照合します。状態は設定と同じディレクトリの `oauth.sqlite` に保存します。

## 公開前の確認

- 公開するホストとポートの既存ルートを確認します。[Tailscale Funnel](https://tailscale.com/docs/features/tailscale-funnel) の候補は 443、8443、10000 です。Serve と Funnel を同一ポートで併用できません。既存の非公開ルートがあるポートを流用しないでください。
- プロキシはゲートウェイだけに向け、公開側の Host に非標準ポートを保持してください。ホストが一致しない場合は 421 が返ります。接続先クライアントが選択したポートを利用できるかも確認します。
- 実ブラウザでログイン、許可、拒否、再認可を確認します。承認画面では `strict-origin` と `form-action 'self'` を使用します。ログイン・許可・拒否の POST は 200 の中継画面で完了し、同一オリジンの `/auth/<ID>` への新しい GET で手続きを再開します。自動遷移しない場合は画面のリンクを使います。登録済みの戻り先へのリダイレクトは認可サーバーだけが行います。プロキシ側で CSP や Referrer-Policy を上書きしないでください。
- 対象クライアントでトークン更新後も利用できること、意図したツールだけが表示されること、未許可サービスにアクセスできないことを確認します。初回は実データを含まないモックを推奨します。
- 運用開始後の失効・再設定は [セキュリティ上の注意](../SECURITY.md) を参照してください。
