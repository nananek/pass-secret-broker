# pass-secret-broker 設計

## 1. 目的

sandbox されたデスクトップアプリごとに Secret Service の item を分離する。
アプリ A が `SearchItems` / `GetSecrets` でアプリ B の item を読めない状態を
作りつつ、既存の `xdg-dbus-proxy` ベースの sandbox と、
Notifications / portal / fcitx の経路は維持する。

pass の保存と復号もこのリポジトリで実装する。外部の
`pass-secret-service` は使わない。理由は、外部 provider の
`CreateCollection` が label をそのままファイルパスに使い、app A の
provider から app B の store を作れることをレビューで確認したためである
(ADR-016)。

## 2. 非目的

- session bus 全体を置き換える汎用 D-Bus proxy にはしない。
- pass / GPG を置き換える新しい暗号 store は作らない。GPG は外部コマンドと
  gpg-agent を使う。
- 既存 secret の自動移行はしない。ユーザーが取り出して再入力する。
- 同一 UID の unsandboxed プロセスは対象外とする。pass store / registry /
  config を読める時点で、別の脅威として扱う。
- Secret Service の完全な仕様実装はしない。libsecret / keytar が使う範囲を
  実装し、未対応は明示的な D-Bus error にする。
- Prompt の対話 UI は初期実装では作らない。`Unlock` は pinentry を同期的に
  待つ。

## 3. 全体構成

```
app (bwrap)
  └─ DBUS_SESSION_BUS_ADDRESS=$XDG_RUNTIME_DIR/bus
        │  (既存の per-app xdg-dbus-proxy)
        ├─ org.freedesktop.Notifications / portal / fcitx
        │     └─ host session bus
        └─ org.freedesktop.secrets
              └─ pass-secret-broker serve (session bus の name owner)
                    ├─ caller PID + starttime → app ID (registry)
                    ├─ policy (fail-closed)
                    └─ pass-secret-broker provider (private bus)
                          └─ ~/.password-store/secret-service/<app>/
                                ├─ metadata.json
                                ├─ .gpg-id
                                └─ <collection>/<item>.gpg
```

- broker は session bus の `org.freedesktop.secrets` を所有し、呼び出し元を
  app に解決して、app 専用 provider の private bus に raw message を転送する。
- provider は app ごとに 1 プロセス。private `dbus-daemon` 上でだけ
  `org.freedesktop.secrets` を所有する。
- provider は private bus の client を broker と認証する。provider-run は
  session bus の `org.freedesktop.secrets` 所有者 PID を読み、provider は
  method call の sender PID と starttime を照合する。app の D-Bus 接続が
  直接 provider に届いても `AccessDenied` になる。
- store は app ごとに分ける。provider 間でファイルを共有しない。

## 4. 呼び出し元の特定

### 4.1 registry

wrapper (`~/.dotfiles/bin/{joplin,geary,aria,discord}`) は
`xdg-dbus-proxy` を起動した直後に、host 側だけで見える registry に
1 行書く。

```
$XDG_RUNTIME_DIR/pass-secret-broker/registry/<pid>
  形式: "<starttime> <app-id>\n"
  dir: 0700, file: 0600
```

- `<pid>` は `xdg-dbus-proxy` の PID。
- `<starttime>` は `/proc/<pid>/stat` の starttime。
- `$XDG_RUNTIME_DIR/pass-secret-broker/` 全体 (`registry/`、`<app>.bus`、
  `<app>.bus.conf`) は sandbox の `$XDG_RUNTIME_DIR` には bind しない。
  registry だけを隠して private bus socket を残すと、app は provider に
  直接接続できる。
- proxy 終了時の削除は best-effort。broker は starttime で stale entry を
  無視する。
- entry の読み込みは `O_NOFOLLOW`、regular file、owner、サイズ上限、
  2 field 完全一致を要求する。malformed / symlink は deny する。

### 4.2 broker の照合

broker は D-Bus の sender unique name から
`org.freedesktop.DBus.GetConnectionUnixProcessID(sender)` を呼び、
返った PID で registry を参照する。

- registry に無い PID → `org.freedesktop.DBus.Error.AccessDenied`
- starttime 不一致 → `AccessDenied`
- 同じ app の複数プロセスは同じ app ID / 同じ store に map してよい

### 4.3 制約

- unsandboxed の app は registry を持たない。config の `[[direct]]`
  exe allowlist にあるものだけ app ID に map する。
- registry がある場合は registry を優先する。registry が malformed な
  場合は `[[direct]]` に fallback しない。
- broker は `/proc/<pid>/status` の effective UID が自分の effective UID と
  一致することを確認してから app を解決する。`/proc/<pid>/cmdline` は別 UID
  のプロセスでも読めるため、cmdline fallback の前にこの確認を置く。
- broker は `[[direct]]` の照合に `/proc/<pid>/exe` を使う。broker の
  unit が user namespace を作る場合、namespace 外のプロセスでは readlink が
  EACCES になる (ADR-022)。このときだけ `/proc/<pid>/cmdline` の argv[0] を
  exe とみなす。exe が読めた場合と EACCES 以外の error では cmdline を
  使わない。
- cmdline fallback は argv[0] が絶対パスのときだけ受け付ける。空、相対
  パス、非 UTF-8、NUL 終端の無い entry、4096 bytes を超える entry は拒否
  する。読み取りの前後で starttime を照合し、PID 再利用を検出したら拒否
  する。
- exe allow は registry より弱い (同一 UID が同じ exe を exec できる)。
  cmdline fallback では、同じ UID が argv[0] を偽装できる。どちらも
  sandbox 内の app には影響しない。同一 UID の unsandboxed プロセスは
  threat model 外とする。

## 5. broker の D-Bus 動作

- session bus で `org.freedesktop.secrets` を request する。
  `ALLOW_REPLACEMENT` と `REPLACE_EXISTING` は無効、`DO_NOT_QUEUE` を使う。
- 既存 owner がいる場合は起動に失敗する。
- `org.freedesktop.secrets` 宛ての method call を `MessageStream` で受ける。
- path / interface / member / signature / body / FD を保ったまま、sender を
  app に解決して provider の private bus に転送する。
- provider の method return / error を、元の caller の serial への reply と
  して返す。
- provider の signal は、その app に解決された caller の unique name にだけ
  unicast する。broadcast しない。
- `org.freedesktop.DBus.Peer` / `Introspectable` / `Properties` も provider に
  転送する。
- 未知の caller / provider 起動失敗 / 転送失敗はすべて D-Bus error として
  caller に返す。共有 store への fallback はせず、fail-closed とする。
- pending reply は app ごとに上限を持ち、timeout で `NoReply` を返す。
- 転送は body を deserialize しない。serial は zbus の内部 serial と衝突
  しないよう高位から採番し、endianness は元 message に合わせる。

### 5.1 provider の起動

- config の `provider.start_command` (既定:
  `systemctl --user start pass-secret-provider@<app>.service`) を先に実行する。
  既に存在する socket を先に信用して接続しない。
- start command が成功した後、socket と `org.freedesktop.secrets` の name owner
  が現れるまで待つ。
- provider が途中で停止したら、次の call で再接続・再起動を 1 回試みる。
- 失敗時に旧共有 store や別 app の provider に fallback しない。

## 6. provider

### 6.1 プロセス

`pass-secret-broker provider --app <app-id> --store <path>` を
`provider-run` から起動する。

```
pass-secret-provider@.service
  ExecStart=/usr/bin/pass-secret-broker provider-run --app %i -- \
            /usr/bin/pass-secret-broker provider --app %i \
            --store %h/.password-store/secret-service/%i
```

- `provider-run` が private `dbus-daemon` を `%t/pass-secret-broker/%i.bus`
  に起動し、`PASS_SECRET_BROKER_BUS_ADDRESS` を設定して provider を
  supervise する。`DBUS_SESSION_BUS_ADDRESS` は変更しない。provider が起動する
  gpg の pinentry は desktop の session bus を使う必要があるため。
- `provider-run` は session bus の `org.freedesktop.secrets` 所有者 PID を読み、
  `PASS_SECRET_BROKER_BROKER_PID` として provider に渡す。テスト用に
  `--broker-pid` で上書きできる。provider は private bus の sender PID と
  starttime を照合し、broker 以外の method call を `AccessDenied` にする。
- private bus の policy は `BecomeMonitor` と eavesdrop を拒否する。
- provider は private bus の `org.freedesktop.secrets` を所有する。
- provider は store root を `--store` で受け取る。既定値は
  `~/.password-store/secret-service/<app-id>`。
- store root は起動時に存在し、0700、実 directory、現在の UID 所有であること
  を確認する。symlink は拒否する。
- provider は `apps.toml` を読まない。store と app の対応は systemd unit と
  broker の設定で決める。

### 6.2 store のレイアウト

```
~/.password-store/secret-service/<app>/
  .gpg-id                     # GPG recipient (1 行 1 件)
  metadata.json               # 0600。label / attributes / alias / timestamp
  Default/
    <item-id>.gpg             # 0600。GPG 暗号化された secret
  <collection-id>/
    <item-id>.gpg
```

- collection は store root の直下に置く。`secret-service` をさらに挟まない。
- 既存の共有 store `~/.password-store/secret-service/Default` とは別の
  ディレクトリである。自動移行しない。
- collection ID はファイル名になる。label とは別に生成する。
- item ID もファイル名になる。label から生成しない。
- item の attributes / label は metadata.json に平文で置く。secret 本体だけを
  GPG で暗号化する。metadata は 0600 で保護する。
- metadata は collection ごとの `attributes.redb` ではなく、store 全体の
  1 つの JSON にする。初期実装では atomic な全置換で十分であり、
  redb の依存とスキーマ移行を避けられる。

### 6.3 collection / item ID

- collection ID: `Default` または `c_<base32 24 文字>`。
- item ID: `i_<base32 24 文字>`。
- ID の文字集合は `[A-Za-z0-9_-]`、長さ 1〜64。
- `Default` は初期 collection の固定 ID。label は `Default`、alias は
  `default`。
- 新しい collection の label は表示名としてのみ保存し、ID には使わない。
- ID の生成に乱数を使い、既存 ID と衝突したら再生成する。
- 空文字、`.`、`..`、`/`、NUL、制御文字を含む ID は生成も受理もしない。

### 6.4 metadata.json

```json
{
  "version": 1,
  "aliases": { "default": "Default" },
  "collections": {
    "Default": {
      "label": "Default",
      "created": 1760000000,
      "modified": 1760000000,
      "items": {
        "i_ab12...": {
          "label": "Joplin Server",
          "attributes": { "application": "joplin", "account": "..." },
          "created": 1760000000,
          "modified": 1760000000
        }
      }
    }
  }
}
```

- `created` / `modified` は UNIX epoch 秒。
- alias は `[a-z0-9_]{1,32}`。`SetAlias` の入力はこの形に正規化し、
  空になった alias は削除として扱う。
- metadata の読み込みは regular file、owner、サイズ上限 (4 MiB) を確認し、
  `O_NOFOLLOW` で開く。
- 書き込みは store root 内の temp file (0600) に書いて fsync し、rename する。
  rename 後に directory を fsync する。
- metadata が無い空の store は、`Default` collection を作って初期化する。
- metadata が壊れている、または store に `.gpg` があるのに metadata が無い
  場合は、provider は起動を中止する。壊れた状態で空の store を上書きしない。
- 未知の collection ディレクトリや不正な item ファイルは起動時に log して
  skip する。panic しない。
- metadata に entry があるが `.gpg` が無い item は `GetSecret` で
  `NoSuchObject` を返す。起動時に勝手に metadata を削らない。

### 6.5 パスの解決

D-Bus から来た文字列を `Path::join` に渡さない。すべてのファイル操作は
store root の directory fd を起点にした `openat` 系で行う。

- root: `O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC`。
- collection: `openat(root, id, O_DIRECTORY | O_NOFOLLOW)`。作成は
  `mkdirat(root, id, 0700)`。
- item: `openat(collection_fd, "<id>.gpg", O_RDONLY | O_NOFOLLOW)`。
  書き込みは同じ directory に temp file を作り、`renameat` する。
- `.gpg-id`: `openat(root, ".gpg-id", O_RDONLY | O_NOFOLLOW)`。
- metadata: `openat(root, "metadata.json", O_RDONLY | O_NOFOLLOW)`。
- `..` / absolute / symlink はすべて拒否する。`canonicalize` の結果だけに
  頼らず、fd ベースで検証する。
- item の一時ファイルは `.tmp-<random>` とし、0600 で作成する。起動時に
  自分が作った prefix の古い temp file だけを削除する。

### 6.6 D-Bus API

実装する interface:

- `org.freedesktop.Secret.Service`
  - `OpenSession(algorithm, input) -> (output, session)`
  - `CreateCollection(properties, alias) -> (collection, prompt)`
  - `SearchItems(attributes) -> (unlocked, locked)`
  - `Unlock(objects) -> (unlocked, prompt)`
  - `Lock(objects) -> (locked, prompt)`
  - `GetSecrets(items, session) -> map<item, Secret>`
  - `ReadAlias(alias) -> collection`
  - `SetAlias(alias, collection)`
  - `ChangeLock(collection) -> prompt`
- `org.freedesktop.Secret.Collection`
  - `CreateItem(properties, secret, replace) -> (item, prompt)`
  - `SearchItems(attributes) -> items`
  - `Delete() -> prompt`
  - properties: `Label`, `Locked`, `Created`, `Modified`, `Items`
- `org.freedesktop.Secret.Item`
  - `GetSecret(session) -> Secret`
  - `SetSecret(secret)`
  - `Delete() -> prompt`
  - properties: `Label`, `Attributes`, `Locked`, `Created`, `Modified`
- `org.freedesktop.Secret.Session`
  - `Close()`
- `org.freedesktop.DBus.Properties` / `Introspectable` は zbus の object server
  に任せる。

方針:

- Prompt は作らない。prompt が不要な操作は `/` を返す。
- store は起動直後 locked。collection / item の `Locked` は store の状態を
  返す。
- `Unlock` は渡された object に対して gpg 復号を 1 回実行し、pinentry が
  PIN を要求するのを待つ。成功したら `Locked=false` にして object と `/` を
  返す。pinentry が使えない / PIN が拒否された / カードが無い場合は
  `org.freedesktop.Secret.Error.IsLocked`。
- `Lock` は store を locked と記録し、object と `/` を返す。gpg-agent の
  cached passphrase は消さないため、次の復号は PIN なしで成功しうる。
- `SearchItems` の attributes が空の場合は全 item を返す。
- `GetSecrets` は指定された item を map に含める。存在しない item は
  `NoSuchObject`。session が不正なら `NoSession`。
- `CreateItem` の `replace=true` は attributes が一致する最初の item を
  更新する。見つからなければ新規作成する。
- `CreateCollection` で alias が既存 collection を指す場合は、その
  collection を返す。label だけを更新する。
- `SetAlias` は alias を削除または既存 collection に向ける。存在しない
  collection は `NoSuchObject`。
- collection / item の Delete は同期的に実行し、`/` を返す。
- すべての入力で長さ・文字種・件数を検証し、失敗は D-Bus error にする。
  handler 内の `unwrap` は panic につながるため禁止する。

### 6.7 Session と secret transfer

- `plain` と `dh-ietf1024-sha256-aes128-cbc-pkcs7` を実装する。
- session は broker 接続の unique name に紐づける。すべての Get/Set で
  sender が session 作成者かを復号・暗号化より前に確認する。
- session path は 128 bit 乱数から生成する。
- DH:
  - client public key は 128 bytes の `ay` のみ受理する。
  - 値が 1 または p-1 の場合は拒否する。
  - server の private exponent は 1024 bit 乱数。
  - shared secret は固定長に pad し、HKDF-SHA256 で 16 bytes の AES key を
    導出する。
  - `Secret.parameters` は 16 bytes の IV のみ受理する。長さが違えば
    `InvalidArgs`。
  - CBC + PKCS7。認証 tag は Secret Service の仕様に合わせて持たない。
- session 作成者の D-Bus 接続が消えたら `NameOwnerChanged` で session object
  を削除する。
- session path は provider 内で一意。provider から見た sender は broker の
  unique name なので、同じ app の複数プロセスは区別しない。store は同じ app の
  ものなので分離対象外とする。異なる app は別 provider / 別 socket であり、
  session path を相互に使えない。

### 6.8 GPG

- secret の暗号化・復号は `gpg` を argv で起動する。shell は使わない。
- 暗号化:
  - `.gpg-id` の各行を recipient とする。空行は無視する。
  - `gpg --encrypt --recipient=<id> ...` の stdout を temp file に書く。
  - `.gpg-id` が無い、または recipient が 0 件なら `PassNotInitialized`。
  - recipient は 1 行 1 件、最大 64 KiB、制御文字を拒否する。
- 復号:
  - `gpg --decrypt` の stdin に `.gpg` の内容を渡す。
  - pinentry / gpg-agent はユーザーの既存設定を使う。
  - 復号失敗が pinentry 不在、`Inappropriate ioctl`、PIN / passphrase の
    拒否、secret key 不在に由来する場合は `IsLocked` として扱う。それ以外の
    GPG error は generic な failure にする。
- `gpg` の stderr は最大 8 KiB を error に含める。secret の平文は log に
  出さない。
- 平文 buffer は `zeroize` する。
- `gpg` には timeout (既定 180 秒) を設け、timeout 時は child を kill する。
- 暗号化の成功後にだけ rename する。失敗時に既存 item を壊さない。
- GPG の homedir は環境 (`GNUPGHOME` または `~/.gnupg`) に従う。
  `PASSWORD_STORE_GPG_OPTS` は読まない。

### 6.9 書き込みと削除

- 新規 item:
  1. item ID を生成する。
  2. 暗号化結果を collection directory の temp file に書く (0600)。
  3. fsync して `renameat` で `<item-id>.gpg` にする。
  4. metadata を atomic に更新する。
- 更新:
  1. temp file に書く。
  2. rename で既存 file を置き換える。
  3. metadata を更新する。
- 削除:
  1. metadata から item を消す。
  2. `.gpg` を `unlinkat` する。
  3. metadata を commit する。
  - 途中で crash した場合、metadata に無い `.gpg` は orphan として残る。
    起動時は orphan を削除せず log する (データ消失を避ける)。
- collection 削除は、metadata から消したあと directory を削除する。
  再帰削除は fd ベースで、symlink を辿らない。
- 既存 file の mode は変更しない。新規 file は 0600、directory は 0700。

### 6.10 起動・停止

- private bus の name を取得する前に store を検証する。store が不正なら
  name を取得せず終了する。
- metadata の load に失敗したら終了する (fail-closed)。
- invalid entry は skip して log する。panic しない。
- SIGTERM / SIGINT で gpg child を kill し、private bus と socket を片付ける。
- broker が停止したら `BindsTo` で provider も停止する。

## 7. policy / config

broker は app ID の allowlist を持つ。

```toml
# ~/.config/pass-secret-broker/apps.toml
[apps.joplin]

[apps.geary]

[apps.thunar]

[[direct]]
exe = "/usr/bin/thunar"
app = "thunar"

[provider]
start_command = ["systemctl", "--user", "start", "pass-secret-provider@{app}.service"]
ready_timeout_ms = 10000

[limits]
max_pending_replies = 1024
reply_timeout_ms = 120000
max_concurrent_calls = 128
```

- config に無い app ID は deny。
- `store` は broker からは参照しない。provider の unit が store を決める。
- app ID は `[A-Za-z0-9._-]`、先頭は英数字、64 bytes 以下、`..` 禁止。
- config は `deny_unknown_fields` で typo を拒否する。
- `[[direct]]` の `exe` は絶対 path。読み込み時に canonicalize する。
- provider の GPG timeout / サイズ上限は provider の定数と CLI で管理し、
  broker の config には置かない。

## 8. セキュリティモデル

### 守る

- sandbox 内の app は、自分に map された provider の store しか見られない。
- app A が app B の item path を推測して `GetSecret` しても、broker は
  A の provider にしか転送しない。B の store には到達しない。
- provider の `CreateCollection` / `CreateItem` の label はパスに使わない。
  絶対 path、`..`、symlink、NUL を含む入力は拒否する。
- registry は sandbox から見えない。app が別 app ID を偽装できない。
- provider は private bus の sender PID を session bus の
  `org.freedesktop.secrets` 所有者と照合する。直接接続した app は
  `AccessDenied` になり、store を読めない。private bus の eavesdrop と
  `BecomeMonitor` も拒否する。
- provider 起動失敗・停止時は deny。共有 store に fallback しない。
- broker は name を他 connection に譲らず、既存 owner から奪わない。
- session の sender 確認を復号より前に置く。他人の session path で
  pinentry や通知を誘発しない。
- metadata が壊れた場合は fail-closed。壊れた store を空で上書きしない。
- PIN 未入力で復号できない secret は `IsLocked` を返す。空の secret として
  client に渡さない。

### 守らない

- 同一 UID の unsandboxed プロセス。pass store / registry / config を
  読める時点で別の脅威として扱う。
- broker から見た provider の name owner 検証。provider socket を同じ UID が
  差し替えられる構成では、起動競合で偽 provider に新しい secret を渡し得る。
  runtime directory を sandbox から隠す運用を併用する。
- root / kernel / gpg-agent の侵害、GPG 鍵そのもの。
- provider のメモリ上の secret。
- app が自分の store 内で行うこと (同じ app の複数プロセスは同居)。
- Secret Service の Prompt の対話 UI。
- metadata (label / attributes) の秘匿。secret 本体だけを暗号化する。

### 監査

- broker の log に app ID / caller PID / sender / method / object path を出す
  (secret の値は出さない)。
- provider の log に collection ID / item ID / operation を出す
  (label / secret / attributes の値は出さない)。
- デスクトップ通知は出さない。読み出しごとの通知は日常操作では絶えず、
  監査の役に立たない。
- provider は `last-accessor` を実装しない。broker の接続が 1 つなので
  provider から元の app プロセスは特定できない。必要なら broker 側で
  method と app ID を記録する。

## 9. 失敗時の挙動

| 状況 | 挙動 |
|---|---|
| registry に caller が無い | `AccessDenied` |
| registry の starttime 不一致 | `AccessDenied` |
| app が config に無い | `AccessDenied` |
| `/proc/<pid>/exe` が EACCES で cmdline も読めない | `AccessDenied` |
| cmdline の argv[0] が空・相対パス・非 UTF-8・長大 | `AccessDenied` |
| exe 解決の前後で starttime が変わる | `AccessDenied` |
| provider が未起動 | 起動を試みる。失敗したら D-Bus error |
| provider が途中で停止する | 次の call で再起動。失敗したら error |
| store が無い / symlink / 所有者違い | provider 起動失敗。broker は `ServiceUnknown` |
| metadata が壊れている | provider 起動失敗。空 store で上書きしない |
| 不正な label / ID / IV / pubkey | `InvalidArgs`。ファイルを作らない |
| store が locked で復号に失敗 | `org.freedesktop.Secret.Error.IsLocked`。空の secret は返さない |
| GPG が失敗 / timeout | D-Bus error。既存 item を変更しない |
| broker が停止する | provider も `BindsTo` で停止。fallback しない |
| broker 再起動 | registry は残る。provider は再起動 |

## 10. 既存 secret の移行

既存の共有 store は `~/.password-store/secret-service/Default/` にある。
移行は自動化しない。

```sh
pass ls secret-service/Default
pass show secret-service/Default/<entry>
```

GPG 復号は YubiKey で承認する。各 app の新 store
`~/.password-store/secret-service/<app>/Default/` に再入力する。
再入力はアプリの UI から行う。pass のファイルを直接コピーしない。

旧 `pass-secret-service.service` の store
(`~/.password-store/secret-service/<app>/secret-service/Default/`) が
残っている場合は、必要な entry を `pass show` で取り出して再入力する。
移行確認後に旧 entry を手動で削除する。broker / provider は旧 store を
変更しない。

rollback は旧 `pass-secret-service.service` を session bus の owner に
戻し、`pass-secret-broker.service` と provider を停止する。旧 store は
移行確認が終わるまで残す。

## 11. テスト計画

### unit

- ID 生成 / validation / collision
- 絶対 path、`..`、symlink、NUL、長すぎる ID の拒否
- metadata の round-trip / atomic write / corrupt / missing / orphan
- `Default` collection の初期化
- session の plain / DH、IV 長、pubkey 長、sender 不一致
- GPG recipient validation / timeout / 平文 zeroize（unit と fake gpg）
- file mode 0600 / dir 0700
- startup で invalid entry を skip して panic しない
- cmdline fallback: 空、NUL 終端なし、非 UTF-8、相対パス、長大な entry を
  拒否する。サイズ上限ちょうどの argv[0] は受理する
- `/proc/<pid>/exe` が EACCES のとき cmdline を使い、読めたときは argv[0] を
  使わない
- starttime 不一致で拒否する

### integration

- テストは fake `gpg` を使う。実 GPG 鍵との結合は各環境で別途確認する。
- broker 経由の 2 app で、A の `SearchItems` が A の item だけを返す
- B の item path に対する `GetSecret` が A から拒否される
- `CreateCollection` の label に `../`、absolute、invalid 文字を入れて
  store 外にファイルができない
- store A から store B の path に書けない
- invalid collection dir / invalid metadata で再起動が panic しない
- session の sender が違う `GetSecret` で復号が走らない
- IV 長不正で panic せず `InvalidArgs`
- `PR_SET_DUMPABLE=0` の client を `[[direct]]` で解決する (exe は EACCES、
  cmdline は読める)
- exe が読める client では argv[0] の偽装で `[[direct]]` を通過しない
- provider / broker 再起動後の再試行
- private bus に直接接続した未登録 client の `SearchItems` / property 取得が
  `AccessDenied` になる。eavesdrop で secret を観測できない
- `--broker-pid` に broker 以外を指定した provider が method call を拒否する
- 起動前に存在する偽 provider socket を broker が信用しない
- locked store の `Locked=true`、`GetSecret` の `IsLocked`、`Unlock` による
  pinentry 起動
- `provider-run` の SIGTERM 後 socket cleanup
- systemd user manager の sandbox 内の broker から、sandbox 外の client を
  `[[direct]]` で解決する。CI で unprivileged user namespace を作れない
  場合は `tests/systemd/proc_exe_sandbox.sh` を手動で実行する。

### regression (external review から移植)

external provider のレビューで作った 7 件の再現ケースを、internal
provider の API に合わせて移植する。外部 provider の commit
`fcc40ad` で fail したケースを、internal provider では pass させる。

## 12. 未解決事項

- metadata を暗号化するか。初期実装では平文 + 0600。
- collection ごとの `.gpg-id` を許すか。初期実装は store root の 1 つ。
- GPG の追加オプションを config で許すか。初期実装はなし。
- Prompt の対話 UI を将来入れるか。
- item の最大サイズ / 最大件数。初期値は 1 MiB / collection 4096 件。
- 旧 store の自動 import は作らない。
- 通知は実装しない。`last-accessor` は provider が元アプリを特定できないため
  実装しない。
- Windows / macOS のサポート。初期実装は Linux のみ。
