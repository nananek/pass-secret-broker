# pass-secret-broker 設計

## 用語

- **broker**: session bus の `org.freedesktop.secrets` を所有し、呼び出し元の app を判定して provider に転送するプロセス。
- **provider**: app ごとに起動する `pass-secret-service`。private bus 上でだけ Secret Service を提供する。
- **store**: `pass` が管理する GPG 暗号化ファイルのディレクトリ。ここでは app ごとに分ける。
- **item**: Secret Service が管理する 1 件の secret。label と attribute を持つ。
- **Secret Service**: libsecret / keytar が使う D-Bus API。`org.freedesktop.secrets`。
- **xdg-dbus-proxy**: sandbox 内の app に、許可した service だけを見せる D-Bus proxy。

## 1. 目的

sandbox されたデスクトップアプリごとに Secret Service の item を分離する。
アプリ A が `SearchItems` / `GetSecrets` でアプリ B の item を読めない状態を
作りつつ、現在の `xdg-dbus-proxy` ベースの sandbox と、
Notifications / portal / fcitx の経路は維持する。

## 2. 非目的

- session bus 全体を置き換える汎用 D-Bus proxy にはしない。
- pass / GPG を置き換える新しい暗号 store は作らない。
- 既存 secret の自動移行はしない。ユーザーが取り出して再入力する。
- 同一 UID の unsandboxed プロセスは対象外とする。pass store / registry /
  config を読める時点で、別の脅威として扱う。
- Secret Service の完全な仕様実装はしない。必要な範囲を透過転送する。

## 3. 全体構成

```
app (bwrap)
  └─ DBUS_SESSION_BUS_ADDRESS=$XDG_RUNTIME_DIR/bus
        │  (xdg-dbus-proxy。既存の per-app proxy)
        ├─ org.freedesktop.Notifications / portal / fcitx
        │     └─ host session bus
        └─ org.freedesktop.secrets
              └─ pass-secret-broker (session bus の name owner)
                    ├─ caller PID → app ID (registry)
                    ├─ policy (fail-closed)
                    └─ app 専用 pass-secret-service (private bus)
                          └─ ~/.password-store/secret-service/<app>
```

- `pass-secret-broker` は session bus の `org.freedesktop.secrets` を所有する。
- 既存の `pass-secret-service.service` は session bus の name owner から外し、
  app ごとの private bus で provider としてだけ動かす。
- app の session bus は既存の `xdg-dbus-proxy` のまま。broker は secrets だけを
  差し替える。
- provider は app ごとに分離し、store も分ける。broker が item を
  attribute で filter する方式は初期実装では取らない。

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
  PID 再利用で別プロセスに app ID が紐づくのを防ぐ。
- registry dir は sandbox の `$XDG_RUNTIME_DIR` には bind しない。
  sandbox からは見えない。
- proxy 終了時の削除は best-effort。broker は `kill -0` と starttime で
  stale entry を無視する。

### 4.2 broker の照合

broker は D-Bus の sender unique name から
`org.freedesktop.DBus.GetConnectionUnixProcessID(sender)` を呼び、
返った PID で registry を参照する。sender は app の `xdg-dbus-proxy` 接続を指す。

- registry に無い PID → `org.freedesktop.DBus.Error.AccessDenied`
- starttime 不一致 → `AccessDenied`
- 同じ app の複数プロセスは同じ app ID / 同じ store に map してよい

### 4.3 制約

- unsandboxed の app は registry を持たない。config の `[[direct]]`
  exe allowlist にあるものだけ app ID に map する。Thunar / GVfs は
  これを使う。allowlist に無いもの (Chromium 等) は拒否する。
- broker は `[[direct]]` の照合に `/proc/<pid>/exe` を使う。broker の
  unit が user namespace を作る場合、namespace 外のプロセスでは
  readlink が EACCES になる (ADR-011)。このときだけ
  `/proc/<pid>/cmdline` の argv[0] を exe とみなす。exe が読めた場合は
  cmdline を使わない。
- cmdline fallback は argv[0] が絶対パスのときだけ受け付ける。読み取りの
  前後で starttime を照合し、PID 再利用を検出したら拒否する。
- exe allow は registry より弱い (同一 UID が同じ exe を exec できる)。
  cmdline fallback では、同じ UID が argv[0] を偽装できる。どちらも
  sandbox 内の app には影響しない。同一 UID の unsandboxed プロセスは
  threat model 外とする。

## 5. broker の D-Bus 動作

- session bus で `org.freedesktop.secrets` を request する。
- `org.freedesktop.secrets` 宛ての method call を `MessageStream` で受ける。
- header の sender / object path / interface / member / signature / body を
  保ったまま、対象 provider の private bus に転送する。
- provider の method return / error を、元の caller の serial に対する
  reply として返す。
- provider が返す signal (PropertiesChanged 等) は、その provider に
  map された app の接続に転送する。初期実装では必要な signal だけを
  通し、それ以外は破棄する。
- `org.freedesktop.DBus.Peer` / `Introspectable` も provider に転送する。
  broker 自身の introspection は最小限にする。
- Prompt / Session の object path は provider のものをそのまま使う。
  broker は path を書き換えない。
- 未知の caller / provider 起動失敗 / 転送失敗はすべて D-Bus error として
  caller に返す。共有 store への fallback はせず、fail-closed とする。

### 5.1 zbus で確認する点

Rust の `zbus` 6.5 は `MessageStream` で raw `Message` を読める。
実装前に以下の spike で API を確定する。

1. test bus name を所有する。
2. 受けた method call の body を、signature を保ったまま別 bus の
   `org.freedesktop.secrets` に送る。
3. reply の serial を元の caller に返す。
4. `SearchItems` / `GetSecrets` を実際の pass-secret-service 相手に往復する。

zbus の `Message` / `MessageBuilder` で任意 body の再構築が難しい場合は、
C/GDBus の `g_dbus_connection_add_filter` に切り替える。Go には戻さない。理由は ADR-003 にある。

## 6. provider

### 6.1 構成

app ごとに `pass-secret-service` を 1 つ起動する。

- private bus: `$XDG_RUNTIME_DIR/pass-secret-broker/<app>.bus`
- store: `~/.password-store/secret-service/<app>`
- provider の `org.freedesktop.secrets` は private bus 上だけ。
  session bus には出さない。

systemd-user template を想定する。

```
pass-secret-provider@.service
  ExecStartPre: private dbus-daemon を fixed socket で起動
  ExecStart:     pass-secret-service -d %h/.password-store/secret-service/%i
  Environment:   DBUS_SESSION_BUS_ADDRESS=unix:path=%t/pass-secret-broker/%i.bus
  BindPaths:     app store と ~/.gnupg だけ
```

private bus の起動・停止方法、`%i` の escaping、`dbus-daemon` の
lifecycle は実装時に確定する。broker は socket が無ければ
`systemctl --user start pass-secret-provider@<app>.service` を呼ぶ。

provider の vendor unit は `ProtectHome` / `ProtectSystem` / `PrivateTmp` /
`ReadWritePaths` を維持する。provider は secret と GPG を扱うため、
broker より強い sandbox を保つ。broker 側の cmdline fallback は
provider の unit には影響しない。

### 6.2 store

- `~/.password-store/secret-service/<app>/` を pass store として使う。
- 各 app store に `.gpg-id` を置く (root の `.gpg-id` をコピー)。
- 既存の `~/.password-store/secret-service/Default` は移行が終わるまで
  残す。broker からは見えない。
- provider は `-d` で app store を指定する。
- pass-secret-service が store 内に `Default/` と `attributes.redb` を
  作る。app 間でファイルは共有されない。

## 7. policy / config

broker は app ID の allowlist を持つ。

```
~/.config/pass-secret-broker/apps.toml
  [apps.joplin]
  store = "~/.password-store/secret-service/joplin"
  [apps.geary]
  ...

  # sandbox 外の desktop app は exe で明示 map する
  [[direct]]
  exe = "/usr/bin/thunar"
  app = "thunar"
  [[direct]]
  exe = "/usr/lib/gvfsd"   # 実際の path は環境で確認
  app = "thunar"
```

- config に無い app ID は deny。
- registry 付きの sender は registry を優先し、registry が無い場合だけ
  `[[direct]]` の exe で判定する。
- config は dotfiles 側で管理する想定 (`~/.config` 配下)。
- root 所有にするかは運用で決める。同一 UID の unsandboxed からは
  config を守れない。threat model 外とする。

## 8. 既存 secret の取り出しと移行

既存の共有 store は `~/.password-store/secret-service/Default/` に
アプリ別の pass entry として入っている。ファイル名で app を判別できる
(値は含めない)。

| app | filename prefix |
|---|---|
| Joplin | `net_cozic_joplin_desktop_*` |
| Geary | `geary_imap_password_*` |
| aria | `com_poppingmoon_aria_fluttersecurestorage_*` |
| Chromium | `chromium_safe_storage_*` |
| Thunar / GVfs | `<smb-user>_<host>_*` (ローカル名は省略) |
| agy / Antigravity | `password_for_antigravity_on_gemini_*` |

取り出す方法は次のとおりである。

```sh
pass ls secret-service/Default
pass show secret-service/Default/<entry>
```

GPG 復号は YubiKey で承認する。移行は各 app の新 store に再入力する。
自動移行ツールは初期実装では作らない。移行確認後に旧 entry を削除する。削除は手動で行い、broker は旧 store を変更しない。

## 9. 対象アプリと初期ロールアウト

### 9.1 初期

- `joplin`: wrapper が `xdg-dbus-proxy` PID を registry に書く。
  provider/store は `joplin`。Joplin の keytar が Secret Service を使う。
- `geary`: 同様。IMAP password を `geary` store へ。

### 9.2 次

- `thunar` / `gvfsd`: unsandboxed の SMB credential。`[[direct]]` exe rule で
  `thunar` store に map する。SMB mount は移行後に再入力が必要である。
- `aria` (`com.poppingmoon.aria`)
- `discord`
- `agy` / Antigravity (実際の起動経路を確認してから)
- その他 `--talk=org.freedesktop.secrets` を持つ wrapper

### 9.3 deny

- Chromium など unsandboxed の app は初期状態で deny。
  wrapper を作るか、明示的な exe allow rule を追加するまで secrets は使えない。
- CLI の Copilot CLI などは Secret Service 経由か確認して別途扱う。

## 10. セキュリティモデル

### 守る

- sandbox 内の app は、自分に map された provider の store しか見られない。
- 他の app の item path を推測して `GetSecret` しても、broker が
  sender→app を照合して別 provider にしか転送しない。
- registry は sandbox から見えないので、app が別 app ID を偽装できない。
- provider 起動失敗時は deny。共有 store に fallback しない。

### 守らない

- 同一 UID の unsandboxed プロセス。
- root / kernel / gpg-agent の侵害。
- pass store の GPG 鍵そのもの。
- provider のメモリ上の secret。
- app が自分の store 内で行うこと (同じ app の複数プロセスは同居)。

### 監査

- `pass-secret-service --notify-on-access` を provider でも有効にする。
- `pass-secret-service last-accessor` で item の最終 accessor を確認できる。
- broker の log に app ID / caller PID / method を出す (secret は出さない)。

## 11. 失敗時の挙動

| 状況 | 挙動 |
|---|---|
| registry に caller が無い | `AccessDenied` |
| registry の starttime 不一致 | `AccessDenied` |
| app が config に無い | `AccessDenied` |
| `/proc/<pid>/exe` も cmdline も読めない | `AccessDenied` |
| cmdline の argv[0] が空・相対パス・長大 | `AccessDenied` |
| exe 読み取り前後で starttime が変わる | `AccessDenied` |
| provider が未起動 | 起動を試みる。失敗したら D-Bus error |
| provider が途中で停止する | 次の call で再起動。失敗したら error |
| broker が停止する | 全 app の secrets が error。共有 store へ fallback しない |
| broker 再起動 | registry は残る。provider は再起動 |

## 12. 配布

- 新 repo: `pass-secret-broker` (this repo)。
- `[nekono]` package: `pass-secret-broker`。binary は `/usr/bin/pass-secret-broker`。
- systemd-user unit は package の `contrib/systemd/` を正とし、
  `ansible-nekonodesk` は unit を enable するだけにする (ADR-011)。
  `/etc/systemd/user/` に full unit を置かない。
  - `pass-secret-broker.service`
  - `pass-secret-provider@.service`
  - broker の vendor unit は `PrivateTmp` / `ProtectSystem` /
    `ProtectHome` / `PrivateDevices` / `ReadWritePaths` を維持する。
    sandbox 内では `/proc/<pid>/exe` が読めないため、cmdline fallback を
    使う。argv[0] の偽装が threat model 外であることを unit のコメントに
    書く。
- dotfiles 側:
  - `bin/{joplin,geary,aria,discord}` に registry 登録を追加
  - `~/.config/pass-secret-broker/apps.toml`
- 既存 `pass-secret-service.service` は session bus の owner から外す。
  provider として private bus で起動する形に置き換える。
- 移行期間中は旧 `pass-secret-service` に戻せるよう、unit と store を
  残す。rollback 手順を README に書く。

## 13. テスト計画

### unit

- registry の parse / stale / PID 再利用
- app ID → provider / store の解決
- unknown caller の deny
- D-Bus error の mapping
- cmdline fallback: 空、NUL 終端なし、非 UTF-8、相対パス、長大な
  entry、複数 NUL を拒否する
- `/proc/<pid>/exe` が EACCES のとき cmdline を使い、読めたときは使わない
- starttime 不一致で拒否する

### integration

- xdg-dbus-proxy 経由の 2 app で、A の `SearchItems` が A の item だけを返す
- B の item path に対する `GetSecrets` が A から拒否される
- keytar の set/get (`mytest`) が Joplin で通る
- Geary の IMAP password が Geary store に入る
- Joplin のリンククリック (portal OpenURI) と通知が動く
- broker / provider 再起動後の再試行
- `secret-tool` で store を直接覗けないこと
- systemd user manager の sandbox 内の broker から、sandbox 外の client を
  `[[direct]]` で解決する。CI で unprivileged user namespace を作れない
  場合は `tests/systemd/proc_exe_sandbox.sh` を手動で実行する。

### negative

- registry 無しの client が deny される
- 古い registry entry が無視される
- provider が停止している時に共有 store へ fallback しない

## 14. 未解決事項

- zbus 6.5 で任意 body の `Message` を再構築する正確な API (spike で確定)
- Prompt / Session / signal forwarding の最小集合
- private dbus-daemon の起動・停止と systemd unit の形
- `pass-secret-service -d` が要求する store の初期化 (`.gpg-id` の置き方)
- app ごとの store を `~/.password-store/secret-service/<app>` にするか、
  `~/.local/share/pass-secret-broker/<app>` にするか
- Thunar / GVfs の実際の caller (`thunar` / `gvfsd`) と exe path
- Chromium / agy など unsandboxed app の扱い
- `[[direct]]` exe allow の threat model (同一 UID の exec / argv[0] 偽装)
- cmdline fallback の実装と 0.1.1 のリリース
- 旧共有 store の entry 削除のタイミングと手順
- `[nekono]` package の source pin と Cargo.lock の扱い
