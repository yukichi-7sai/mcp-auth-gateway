# 設計・運用ガイド

## 接続と信頼範囲

公開する HTTPS origin は一つです。ゲートウェイは IPv4 ループバックにだけ待ち受けます。リバースプロキシは公開側の Host とポートを保持し、ホストのルートからゲートウェイへ転送してください。ゲートウェイは Host を設定と照合し、転送ヘッダーを設定値から作り直します。外部から任意の上流 URL や未登録のツールを選べる機能はありません。

ツールごとに公開名、説明、入力の JSON Schema を設定します。上流のツール一覧が変わっても公開範囲は増えません。実行時は入力を検証し、固定引数を追加し、指定された上流 MCP だけに接続します。クライアントの Bearer トークンやブラウザの Cookie は上流へ転送しません。

## 通信方式と互換性

[公式 TypeScript SDK v2](https://ts.sdk.modelcontextprotocol.io/v2/protocol-versions.html) の `@modelcontextprotocol/server`、`@modelcontextprotocol/client`、`@modelcontextprotocol/node` を使用します。ゲートウェイは MCP 通信をいったん終端し、ツール実行時にだけ、上流用に新しいリクエストを作ります。入口と上流は別々の仕様でも動作します。

| 接続先 | 2026-07-28 | 従来の仕様 |
| --- | --- | --- |
| クライアントからの入口 | `server/discover` に対応。直接 `tools/list`、`tools/call` も可能 | `initialize` に対応し、従来どおり単発の JSON 応答を返す |
| ローカルの上流 | `server/discover` → `tools/call`。セッション操作なし | SDK の自動判定で旧仕様に切り替え、`initialize` と初期化通知を経て呼び出す。発行されたセッション ID はその呼び出しに限定 |

- 入口はどちらも POST 専用で、セッション ID を発行しません。公開 URL・認証・許可リスト・固定引数は共通です。OAuth のログイン状態やトークンの有効期限は MCP のセッションとは独立です。
- [2026-07-28 の Streamable HTTP](https://modelcontextprotocol.io/specification/2026-07-28/basic/transports/streamable-http) では、リクエストごとに `params._meta` の情報と `MCP-Protocol-Version`、`Mcp-Method`、ツール実行時は `Mcp-Name` を SDK が照合します。上流へは上流用のツール名でこれらを生成し直します。応答のサーバー識別情報にも上流の名前を使いません。
- 上流のリダイレクトを追わず、実行要求は一度だけ送ります。引数をヘッダーへ複製する `x-mcp-header` が必須の上流や、追加入力を求める `input_required` の継続、購読は対象外です。ヘッダーの不一致や追加入力の要求では、上流の一覧取得・ツールの自動再実行をせずエラーを返します。

## テンプレートと秘密設定

[初期化手順](../README.md#公開用の設定を作る)では、秘密情報を含まないテンプレートから運用用の `config.json` を生成します。テンプレートの主な項目は以下のとおりです。

| 項目 | 内容 |
| --- | --- |
| `port` | ローカルの待受ポート。1024〜65535。既定は 18873。公開ポートとは独立 |
| `services` | サービス ID をキーとするオブジェクト。小文字の英字で始まり、英小文字、数字、ハイフンを使用可能。48文字以内。末尾の `-key` は予約済み |
| `oauthClients` | クライアントごとの `id`、任意の表示名 `name`、完全な許可 URL の配列 `redirectUris`、許可するサービス ID の配列 `services` |

生成後の設定には `environment`、`origin`、`passwordHash`、`cookieKey`、`jwks`、各クライアントの `secret` も含まれます。ローカル用は `http://127.0.0.1:<port>`、本番用は正規化された HTTPS origin を使用します。末尾スラッシュやサブパスは付けません。手動でクライアントを追加する場合、`secret` には安全な乱数を base64url 形式で32〜128文字にした値を用います。

### サービス

| 項目 | 内容 |
| --- | --- |
| `upstream` | 既定ポート以外のポートを明示した HTTP ループバック URL。例 `http://127.0.0.1:18875/api/mcp`。ユーザー情報、クエリ、フラグメント、自己参照、リダイレクトは禁止 |
| `label` | 管理者に表示するサービス名。既定はサービス ID |
| `scope` | サービスごとの単一スコープ。既定は `mcp:<id>`。同じクライアントに複数サービスを許可する場合は別々の値を推奨 |
| `auth` | `["oauth"]` が既定。固定キーのみなら `["apiKey"]`、併用なら `["oauth", "apiKey"]` |
| `apiKeyHashes` | 固定キー有効時に限り必須。キー名から SHA-256 の小文字16進64桁への対応表。開発用の `local-test` は公開設定で拒否 |
| `tools` | 公開ツール名をキーとするオブジェクト。1件以上必要 |
| `limits` | 下記の利用制限。設定を省略した値には既定値が適用される |

本番初期化は OAuth 専用です。固定キーが必要なときは運用用の設定に `auth` と `apiKeyHashes` を明示し、再起動します。固定キーだけに変更するときは OAuth クライアントの許可リストからも対象サービスを外してください。各キーの権限はサービス単位です。異なる権限に分けたい場合は、同じ上流に複数のサービス ID を割り当てます。

### ツール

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
| `callsPerMinute` | 30 | 検証済みツール呼び出し |
| `minIntervalMs` | 0 | ツール呼び出し間隔の下限 |
| `maxConcurrent` | 2 | 同時に上流へ転送できる件数 |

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

MCP 本文は16 KiB、承認フォームは4 KiB、上流通信は仕様の判定からツール呼び出しまで合計5秒です。旧仕様の上流がセッション ID を返したときだけ、成功・失敗・タイムアウトを問わず終了用の DELETE を別枠で最大1秒試みます。終了が未対応または時間切れでも、得られたツール結果は変更しません。上限超過時の待ち行列や自動再送はありません。HTTP リクエストの上限超過は 429、ツール呼び出しの混雑は MCP の `isError` で返します。

## OAuth の確認

例として `https://gateway.example.org:10000/mcp/library` を使います。

1. 認証情報のない MCP リクエストには 401 と次のヘッダーが返ります。

   ```http
   WWW-Authenticate: Bearer resource_metadata="https://gateway.example.org:10000/.well-known/oauth-protected-resource/mcp/library", scope="library:read"
   ```

2. 指定された URL の `resource` が MCP の完全な URL と一致し、`authorization_servers` にポートを含む公開 origin が入ります。複数の保護対象を識別するため、パスなしの共通メタデータは提供しません。[RFC 9728 §3.1](https://www.rfc-editor.org/rfc/rfc9728.html#section-3.1)
3. `/.well-known/oauth-authorization-server` と `/.well-known/openid-configuration` は、同じ issuer、`/auth`、`/token`、`/jwks` の完全な URL と `S256` を案内します。認可エンドポイントのパスはメタデータで取得します。[RFC 8414](https://www.rfc-editor.org/rfc/rfc8414.html)
4. クライアントは認可要求とトークン交換で同じ `resource` を指定し、401 が示すスコープを要求します。管理者はブラウザでログインし、要求元と対象ツールを確認して許可または拒否します。戻り先は事前登録した完全一致の URI に限ります。[MCP の認可仕様](https://modelcontextprotocol.io/specification/latest/basic/authorization)
5. アクセストークンは10分、更新トークンは発行ごとに24時間、承認操作は5分、ログインセッションは1時間、認可は30日です。更新時は新しい更新トークンを保存します。単一管理者のパスワードは scrypt で照合します。状態は設定と同じディレクトリの `oauth.sqlite` に保存します。

## 公開前の確認

- 公開するホストとポートの既存ルートを確認します。[Tailscale Funnel](https://tailscale.com/docs/features/tailscale-funnel) の候補は 443、8443、10000 です。Serve と Funnel を同一ポートで併用できません。既存の非公開ルートがあるポートを流用しないでください。
- プロキシはゲートウェイだけに向け、公開側の Host に非標準ポートを保持してください。ホストが一致しない場合は 421 が返ります。接続先クライアントが選択したポートを利用できるかも確認します。
- 実ブラウザでログイン、許可、拒否、再認可を確認します。承認画面には `strict-origin` と、登録済みの戻り先を考慮した CSP を使用します。プロキシ側で上書きしないでください。
- 対象クライアントでトークン更新後も利用できること、意図したツールだけが表示されること、未許可サービスにアクセスできないことを確認します。初回は実データを含まないモックを推奨します。
- 運用開始後の失効・再設定は [セキュリティ上の注意](../SECURITY.md) を参照してください。

## 従来の設定

ここでの「旧形式」は、`tools` が `["appdock_speech_speak"]` のような文字列配列になっている設定を指します。MCP の通信仕様の新旧とは独立です。[互換用定義](../config/legacy.json) に登録された組み合わせのみを受け付けます。

- 読み上げのサービス直下に `connectionName` があれば従来どおり固定し、呼び出し側には公開せず上書きも拒否します。省略した場合は呼び出し側から任意に指定できます。空文字や `null` は省略扱いになりません。
- 旧形式の読み上げは毎分3回、最短10秒間隔、同時1件までです。上限を変える場合は `tools` をオブジェクトにした形式へ移し、サービス直下に `limits` を指定します。旧形式に `limits` を追記すると設定エラーになります。
- ゲーム実績の旧形式は OAuth 専用です。新規サービスはオブジェクト形式で定義してください。移行時は接続先、認証方式、スコープ、固定引数と制限を個別に確認してください。
