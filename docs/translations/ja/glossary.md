# 日本語の用語集

日本語のドキュメントで何をどう書くかを決めた表です。同じ英語の語は、どのページでも
同じ日本語にします。すべての言語に共通の規則は [Translating](../../translating.md)
にあります。ここにない語が必要になったら、同じ変更の中でこの表に追加します。

## 書き方

- 本文は「です・ます」で書きます。見出し、表の見出し、サイドバーは名詞または動詞の
  終止形で終え、句点を付けません。
- 表のセルと箇条書きは英語に合わせます。英語がピリオドで終わるなら「。」で終え、
  ピリオドがなければ「。」を付けません。名詞だけのセルは体言止めにします。
- 1 文は短くします。英語の 1 文が長くなるときは 2 文に分けます。英語の語順は守りません。
- 読者に呼びかける you は訳さないか、「自分の」にします。「あなた」は使いません。
- 句読点は「、」と「。」、括弧は全角の（）、引用は「」です。コロンは半角の `:` で、後ろに
  空白を 1 つ置きます。コードの前の英語のコロンは、普通は「。」で終わる文にします。
- 日本語と、半角の英数字、コード、`*斜体*`、`**太字**` の間には半角の空白を 1 つ
  置きます。句読点と括弧の隣には置きません。空白がないと、`**…。**` の後ろに文字が
  続くところで太字が効かなくなります。
- 数字は半角です（3 つ、1 回、30 秒）。バージョン、ポート、単位は英語のままです。
- 語末の長音は付けます: サーバー、ユーザー、ヘッダー、パラメーター、バッファー。
  *-y* で終わる語には付けません: メモリ、ライブラリ、ディレクトリ、リポジトリ、クエリ。
- *From 1.5.0 on* は「1.5.0 以降」です。

言い切りの強さは変えません。警告では、この差が鍵を守ります。

| 英語 | 日本語 |
|---|---|
| must | 〜しなければなりません、〜する必要があります |
| must not | 〜してはなりません |
| should | 〜してください、〜するべきです |
| may, can（起こりうること） | 〜することがあります |
| may, can（許されること） | 〜してもかまいません、〜できます |
| cannot | 〜できません |
| never | 決して〜しません |
| only | 〜だけ、〜に限ります |

間違えやすいもの:

- *private key* は「秘密鍵」です。*secret* を「秘密」とすると区別できなくなるので、
  「シークレット」とします。
- *destroy* は「破棄」、*delete* は「削除」、*erase* は「消去」です。KMIP の *Destroy* は
  鍵を失う操作なので、ほかの 2 つと混ぜません。
- *revoke* は「失効」です。「取り消し」は *Cancel* に使います。
- *key* は暗号の鍵なら「鍵」、JSON や YAML の項目なら「キー」です。
- *answer* と *response* は、名詞ではどちらも「レスポンス」、動詞は「応答する」です。
- *open* は、シールしたデータや接続、ファイルを「開く」です。シールしたデータの場合、名詞は
  「開封」です。「復号」は *decrypt* だけに使います。

## 英語のまま残すもの

| 語 | 理由 |
|---|---|
| 大文字で始まる斜体の語: *Create*、*Unique Identifier*、*Active* | KMIP 標準の名前です。仕様にもトレースにもエラーにも英語で出ます。 |
| KMIP の型の名前: Text String、Byte String、Date Time、Big Integer | 同じく標準の名前です。 |
| 状態の名前: Active、Pre-Active、Deactivated、Compromised、Destroyed | 斜体でなくても標準の名前です。 |
| `コード` の中、コマンド、設定の名前、エラーの文面 | プログラムが表示するとおりに探せるようにします。 |
| KMS、HSM、TTLV、TLS、mTLS、PKCS#11、JWT、JWK Set、KEM、MAC、IV、AAD、nonce | 日本の開発者も英語で書きます。 |
| wheel、jar、crates.io、pkg-config、span（コードの中）、future（Java、C++） | ツールや言語の用語です。 |
| Rust、Spring Boot、Terraform などの名前 | 固有名詞です。 |
| 決定記録の題名（0001. …） | リンク先のページが英語だけで、題名で探せるようにします。 |

英語だけのページへのリンクには、サイドバーで「（英語）」を付けます。

## 用語

| 英語 | 日本語 |
|---|---|
| activate | アクティブ化する |
| additional authenticated data | 追加認証データ |
| agree on (a version, a group) | 合意する、ネゴシエートする |
| answer, response | レスポンス。動詞は「応答する」 |
| application | アプリケーション |
| argument | 引数 |
| asynchronous | 非同期 |
| attacker | 攻撃者 |
| attestation（KMIP の） | アテステーション |
| attribute | 属性 |
| audit | 監査 |
| authentication tag | 認証タグ |
| authority, certificate authority | 認証局 |
| backport | バックポート |
| backup | バックアップ |
| balancer | ロードバランサー |
| batch, batch item | バッチ、バッチの項目 |
| binding | バインディング |
| blind index | ブラインドインデックス |
| blocking | ブロッキング。動詞は「ブロックする」 |
| breaking change | 破壊的変更 |
| buffer | バッファー |
| build | ビルド |
| cache | キャッシュ |
| call | 呼び出し |
| callback | コールバック |
| caller | 呼び出し元 |
| cancel | 取り消す |
| central server | 中央サーバー |
| certificate, client certificate | 証明書、クライアント証明書 |
| changelog | 変更履歴 |
| check, validate（リクエスト、ファイル、ポリシー） | 検査する |
| cipher suite | 暗号スイート |
| ciphertext, plaintext | 暗号文、平文 |
| claim（サーバーの） | 表明。動詞は「対応していると述べる」 |
| client | クライアント |
| clone | クローン |
| command line | コマンドライン |
| commitment, key commitment（エンベロープの） | コミットメント、鍵コミットメント |
| compromise, compromised（*Revoke* の理由） | 危殆化。状態の名前は Compromised |
| connection | 接続 |
| context（シールしたデータの） | コンテキスト |
| crate | クレート |
| credential | 認証情報 |
| critical（*Message Extension* の） | クリティカル |
| crypto-agility | クリプトアジリティ |
| data key | データ鍵 |
| database, row, column | データベース、行、列 |
| decision record | 決定記録 |
| default, by default | デフォルト、デフォルトでは |
| dependency | 依存関係 |
| deprecated | 非推奨 |
| derive | 導出する |
| destroy | 破棄する |
| diagnostics | 診断 |
| directory, folder | ディレクトリ、フォルダー |
| draft | ドラフト |
| drift（Terraform、Kubernetes） | ドリフト |
| drop（Rust の値） | ドロップする |
| capsule, encapsulate, encapsulation（KEM の） | カプセル、カプセル化する、カプセル化 |
| encoding | エンコーディング |
| encrypt, decrypt | 暗号化する、復号する（「復号化」とは書かない） |
| encrypted column | 暗号化列 |
| envelope, envelope encryption | エンベロープ、エンベロープ暗号化 |
| environment variable | 環境変数 |
| erase, overwrite | 消去する、上書きする |
| error, error kind | エラー、エラーの種類 |
| event | イベント |
| evidence | 根拠 |
| exception | 例外 |
| exchange（リクエストとレスポンス） | やり取り |
| exit code, exit status | 終了コード |
| expire, end（証明書） | 期限が切れる |
| exporter | エクスポーター |
| external key store | 外部キーストア（AWS の正式な訳） |
| extractable | 抽出可能 |
| failure | 失敗、障害（接続やサーバーの） |
| fake server（テストの） | 偽のサーバー |
| feature（ライブラリの、Cargo の） | 機能、feature |
| field | フィールド |
| file | ファイル |
| finding（ガードの） | 検出結果 |
| fingerprint（値の） | フィンガープリント |
| floor（ポリシーの） | 下限のポリシー |
| form（標準が許す） | 形式 |
| formerly（製品の以前の名前） | （旧 …）。ページで最初に出るところで「Eviden KMS（旧 Cosmian KMS）」、以後は「Eviden KMS」 |
| free（メモリ） | 解放する |
| guard（クリプトアジリティの） | ガード |
| guide | ガイド |
| handler | ハンドラー |
| handshake | ハンドシェイク |
| hash | ハッシュ |
| header | ヘッダー |
| hint | ヒント |
| identifier | 識別子 |
| in flight | 処理中 |
| in force（ポリシーが） | 有効な |
| in the clear, plain | 平文で |
| install | インストール |
| instant server（性能の測定の） | 即時応答サーバー |
| integer, enumeration, structure | 整数、列挙型、構造体 |
| inventory | インベントリ |
| item（メッセージの、一覧の） | アイテム、項目 |
| journal | ジャーナル |
| KAD, barcode, cartridge, drive（テープの） | KAD、バーコード、カートリッジ、ドライブ |
| key block | 鍵ブロック |
| key exchange group | 鍵交換グループ |
| key manager | 鍵管理システム |
| key identifier（テープの） | 鍵識別子 |
| key material | 鍵マテリアル |
| key, key pair | 鍵、鍵ペア |
| KMS key（AWS のもの） | KMS キー（AWS の正式な訳）。自分の KMS の鍵は「KMS の鍵」 |
| known gap | 未対応の事項 |
| lease | リース |
| ledger（プローブの） | 台帳 |
| level（ネストの） | 階層 |
| library, shared library, native library | ライブラリ、共有ライブラリ、ネイティブライブラリ |
| let in, get in（リスナー、サーバーが相手を） | 受け入れる。「入れる」とは書かない |
| life of a key | 鍵のライフサイクル |
| listener | リスナー |
| lock | ロック |
| log | ログ |
| long-term support | 長期サポート |
| managed object | 管理対象オブジェクト |
| mark（クリプトアジリティが鍵に付ける） | マーク |
| mask, usage mask | マスク、用途マスク |
| measure（プローブ、性能） | 測定する |
| memory, stack, heap | メモリ、スタック、ヒープ |
| message | メッセージ |
| migration（アルゴリズムの） | 移行 |
| mutual TLS | 相互 TLS |
| nesting | ネスト |
| not given, left out（設定、引数） | 未指定、指定しない |
| object | オブジェクト |
| opaque object | 不透明オブジェクト |
| on, off | 有効、無効 |
| on the wire | 通信 |
| operation | 操作 |
| option | オプション |
| outcome | 結果 |
| padding | パディング |
| passed over | 無視される |
| passphrase, password | パスフレーズ、パスワード |
| payload | ペイロード |
| peer | 相手 |
| perform（サーバーが） | 実行する |
| player（OASIS のテストケースの） | プレーヤー。動詞は「再生する」 |
| policy | ポリシー |
| pool, connection pool | プール、接続プール |
| post-quantum | 耐量子 |
| preview（リクエスト） | プレビュー |
| private key, public key | 秘密鍵、公開鍵 |
| probe | プローブ。動詞は「測定する」 |
| program | プログラム |
| program with more rights than who started it（setuid） | 起動したユーザーより高い権限を持つプログラム |
| protect | 保護する |
| provider | プロバイダー |
| published | 公開された |
| quantum computer | 量子コンピューター |
| raw（メッセージ、バイト列） | 生の |
| receipt | レシート |
| recipe（ポリシーの） | レシピ |
| record（トレースではない、サーバーの） | 記録 |
| refinement（ショートカットの） | 追加の指定 |
| refuse | 拒否する |
| registry | レジストリ |
| rehearsal | リハーサル |
| release | リリース |
| release candidate | リリース候補 |
| renew, renewal（証明書） | 更新する、更新 |
| report | レポート |
| request | リクエスト |
| request form（ショートカットに対して） | リクエスト形式 |
| request hook | リクエストフック |
| retire | 廃止する |
| retry | 再試行。動詞は「再試行する」 |
| revocation list | 失効リスト |
| revoke | 失効させる |
| rewrap | 再ラップする |
| rotate, rotation | ローテーションする、ローテーション |
| round trip | 往復 |
| run（プローブ、検証の） | 実行 |
| run time | 実行時 |
| salt | ソルト |
| sample | サンプル |
| scheme（署名の） | 方式 |
| seal, sealed data | シールする、シールしたデータ |
| secret | シークレット |
| segment | セグメント |
| sensitive（鍵の） | 機密 |
| serial（ポリシーの） | シリアル番号 |
| scope（プロジェクトの） | 対象範囲 |
| server | サーバー |
| server profile | サーバープロファイル |
| setting | 設定 |
| shared secret | 共有シークレット |
| shortcut | ショートカット |
| sign, signature, verify | 署名する、署名、検証する |
| signature algorithm | 署名アルゴリズム |
| source, target（鍵の移送の） | 移送元、移送先 |
| source, target（ファイルの） | 入力、出力先 |
| specification, standard | 仕様、標準 |
| split key, share | 分割鍵、シェア |
| standards（PCI DSS、ENS） | 規格 |
| state | 状態 |
| state（Terraform の） | ステート |
| statically linked, linked whole | 静的リンクされた |
| store（ポリシーの） | ストア |
| straight over TLS | TLS で直接 |
| stream | ストリーム |
| strict | 厳密 |
| suite（エンベロープの、テストの） | スイート、テストスイート |
| supply chain | サプライチェーン |
| symmetric key | 共通鍵 |
| synchronous | 同期 |
| tag | タグ |
| take a key to（クラウドへ） | 持ち込む |
| test | テスト |
| test server | テストサーバー |
| a server for tests（keytend-kmip-server） | テスト用のサーバー |
| test vector | テストベクトル |
| thread, thread-safe | スレッド、スレッドセーフ |
| threat model | 脅威モデル |
| throwaway（証明書） | 使い捨ての |
| throw, raise（例外） | スローする |
| thumbprint（JWK の） | 拇印 |
| ticket（KMIP、TLS） | チケット |
| timeout | タイムアウト |
| TLS session, reuse | TLS セッション、再利用する。「full/whole handshake」は「完全なハンドシェイク」 |
| to come（コマンドラインの表） | 今後 |
| token | トークン |
| trace | トレース |
| transcript（プローブの） | トランスクリプト |
| transfer（鍵の） | 移送。動詞の move は「移す」 |
| transport | トランスポート |
| troubleshooting | トラブルシューティング |
| trust | 信頼する |
| two signatures（同じデータへの） | 二重の署名 |
| transparent key | 透過的な鍵 |
| undo | 元に戻す |
| upgrade | アップグレード |
| usage limits | 使用制限 |
| vendor, vendor extension | ベンダー、ベンダー拡張 |
| vendor attribute, vendor table | ベンダー属性、ベンダーテーブル |
| verdict | 判定 |
| verification（サーバーの） | 検証 |
| verification battery | 検証スイート |
| version | バージョン |
| warning | 警告 |
| workflow | ワークフロー |
| wrong usage（コマンドラインの） | 使い方の誤り |
| wrap, unwrap, wrapped key | ラップする、アンラップする、ラップされた鍵 |
| wrapping key | ラッピング鍵 |
