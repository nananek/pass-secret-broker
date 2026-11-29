# pass-secret-broker

sandbox 内のデスクトップアプリごとに Secret Service の item を分離する broker です。

`pass-secret-service` は `org.freedesktop.secrets` を 1 つだけ提供し、
全アプリの item を同じ store に置いていました。Secret Service API には
アプリごとの ACL が無いため、session bus に到達できるアプリは他のアプリの
item も読めます。

`pass-secret-broker` が session bus の `org.freedesktop.secrets` を所有し、
呼び出し元の `xdg-dbus-proxy` PID からアプリを特定して、アプリ専用の
内蔵 provider (internal provider) に転送します。内蔵 provider は private bus と
専用 store を持ちます。アプリの session bus は既存の `xdg-dbus-proxy` のまま
なので、Notifications / portal / fcitx は壊しません。

**状態: 初期実装 (MVP) です。** broker の転送、呼び出し元の照合、
provider の起動と再起動、内蔵 provider の store / GPG / Secret Service
まで実装済みです。外部の `pass-secret-service` は使いません。
GPG の実鍵を使う結合確認は各環境で行う必要があります。

## 構成

```
app (bwrap)
  └─ DBUS_SESSION_BUS_ADDRESS=$XDG_RUNTIME_DIR/bus
        │  (既存のアプリごとの xdg-dbus-proxy)
        ├─ org.freedesktop.Notifications / portal / fcitx
        │     └─ ホストの session bus
        └─ org.freedesktop.secrets
              └─ pass-secret-broker (session bus の name 所有者)
                    ├─ 呼び出し元 PID + starttime → app ID (registry)
                    ├─ ポリシー (fail-closed)
                    └─ app 専用の内蔵 provider (private bus)
                          └─ ~/.password-store/secret-service/<app>/
```

- broker は session bus の `org.freedesktop.secrets` を **置き換えずに所有** します。
  既存の name 所有者がいる場合は起動に失敗します (name の replace / queue はしません)。
- 呼び出し元は `org.freedesktop.DBus.GetConnectionUnixProcessID` で PID を引き、
  `$XDG_RUNTIME_DIR/pass-secret-broker/registry/<pid>` の
  `<starttime> <app-id>` と照合します。
- registry に無い呼び出し元は `[[direct]]` の exe allowlist だけを参照し、
  それも無ければ `AccessDenied` を返します。共有 store へのフォールバックは
  ありません。
- provider はアプリごとに private `dbus-daemon` と
  `pass-secret-broker provider` を起動し、store もアプリごとに分けます。
  broker は item を attribute で絞り込みません。分離の境界は store です。
- provider の store は `<store>/<collection>/<item>.gpg` と
  `metadata.json` です。label は表示名で、collection / item の ID には
  使いません。

設計の詳細は [docs/design.md](docs/design.md)、決定事項は
[docs/decisions.md](docs/decisions.md)、移行対象は
[docs/inventory.md](docs/inventory.md) を参照してください。

## ビルドとテスト

Rust 1.90 と D-Bus が必要です。実運用では `gpg` と `gpg-agent` も必要です。
テストは一時 store とテスト用の偽 `gpg` を使うため、CI に GPG 鍵は不要です。
再現性のため、ビルドとテストは rootless Docker で実行する Makefile を
同梱しています。

```sh
make build       # リリース用バイナリ (Docker)
make test        # unit テストと結合テスト (Docker、dbus-daemon 入りのテスト用イメージ)
make lint        # rustfmt + clippy
```

結合テストは `dbus-daemon` を使うため、`docker/test.Dockerfile` が
Debian の `dbus` パッケージをインストールします。イメージの初回ビルドには
Debian ミラーへのネットワークアクセスが必要です。手元に Rust と
`dbus-daemon` がある場合は、通常どおり次のコマンドでも実行できます。

```sh
cargo test --features test-support
```

テストの範囲は次のとおりです。

- registry のパース、古い starttime、symlink、大きすぎる entry、0600
- `/proc/<pid>/cmdline` の argv[0] parse (空、NUL 終端なし、非 UTF-8、
  相対パス、長大な entry) と exe → cmdline fallback
- アプリ ID のパストラバーサル拒否、設定の typo 拒否
- raw message の転送 (dict、object path、byte array、variant、
  file descriptor なし)
- アプリ A がアプリ B の item path を `GetSecret` しても B の store には
  届かない
- 未登録の呼び出し元、未設定のアプリ、古い registry、symlink の registry
  を拒否
- provider の停止時に共有 store へフォールバックしない
- provider の自動再起動
- signal が同じアプリの呼び出し元にだけ unicast される
- broker の name 二重所有が失敗する
- provider-run の SIGTERM 後の socket 後片付け
- broker の監査ログに secret / label / attribute の値が出ない
- systemd unit の権限分離と `RuntimeDirectoryPreserve`
- store の ID、metadata、絶対 path、`..`、symlink、0600
- 内蔵 provider の 2 アプリ分離、collection label のパストラバーサル拒否
- 内蔵 provider の item 作成と取得 (テスト用 gpg を使用)
- PIN 未入力の store が `Locked=true` を返し、`GetSecret` が
  `org.freedesktop.Secret.Error.IsLocked` になり、`Unlock` が gpg を起動して
  PIN を要求すること

## 使い方

### 1. 設定

`~/.config/pass-secret-broker/apps.toml`:

```toml
[apps.joplin]

[apps.geary]

# sandbox 外のデスクトップアプリは exe で明示的に対応付ける
[apps.thunar]

[[direct]]
exe = "/usr/bin/thunar"
app = "thunar"

[[direct]]
exe = "/usr/lib/gvfsd"
app = "thunar"
```

`[apps.<id>]` に無いアプリは拒否されます。アプリ ID は
`[A-Za-z0-9._-]` のみ、先頭は英数字で、`..` を含められません。

broker は通常 `/proc/<pid>/exe` で exe を照合します。systemd unit の
mount namespace 内から、その外側のプロセスの exe が EACCES になる場合は、
`/proc/<pid>/cmdline` の argv[0] を使います (ADR-022)。argv[0] は絶対パス
だけを受け付け、前後で starttime を確認して PID 再利用を拒否します。
argv[0] は同一 UID が偽装できるため、`[[direct]]` の脅威モデルは変わりません。

provider の起動方法を変える場合は次のとおりです。

```toml
[provider]
start_command = ["systemctl", "--user", "start", "pass-secret-provider@{app}.service"]
ready_timeout_ms = 10000
```

`{app}` は argv の要素内で文字列置換されます。シェルは介しません。

### 2. wrapper から proxy を登録する

`xdg-dbus-proxy` を起動した直後に、ホスト側で registry に登録します。

```sh
proxy_pid=$!
pass-secret-broker register --app joplin --pid "$proxy_pid"
trap 'pass-secret-broker unregister --pid "$proxy_pid"' EXIT
```

registry は `$XDG_RUNTIME_DIR/pass-secret-broker/registry/` に 0700 で作られ、
**pass-secret-broker の runtime directory 全体** (`registry/`、`<app>.bus`、
`<app>.bus.conf`) は sandbox の `$XDG_RUNTIME_DIR` には bind しません。
registry だけを隠して private bus socket を残しても、provider は private bus
の呼び出し元が broker かを検証するため、app は別 app の store を読めません。
それでも runtime directory を隠すのは、provider の起動競合や将来の認証漏れに
対する防御です。proxy 終了時の削除は
可能な範囲で行い、broker は `kill -0` 相当と starttime で古い entry を
無視します。

### 3. systemd user unit

パッケージは `contrib/systemd/` の unit を systemd の user unit
ディレクトリに置きます。手動で入れる場合も同じファイルを使い、`/etc` に
別内容の full unit を作らないでください。

- `pass-secret-broker.service` — session bus の `org.freedesktop.secrets` を所有
- `pass-secret-provider@.service` — アプリごとの private bus + provider

既存の `pass-secret-service.service` は停止して無効化します。内蔵 provider は
broker が必要に応じて起動します。

```sh
systemctl --user daemon-reload
systemctl --user disable --now pass-secret-service.service
systemctl --user enable --now pass-secret-broker.service
```

provider は broker が必要になったときに
`systemctl --user start pass-secret-provider@<app>.service` で起動されます。
provider は broker に `BindsTo` しているため、broker が止まると一緒に止まります。

unit は capability をすべて無効にし、`AF_UNIX` 以外の socket を禁止し、
ホームディレクトリを原則読み取り専用にしています。broker の runtime
directory は `RuntimeDirectoryPreserve=yes` により、broker の再起動後も
registry を残します。

broker の unit は `PrivateTmp` / `ProtectSystem` / `ProtectHome` /
`PrivateDevices` による mount namespace を作るため、その外側のプロセスの
`/proc/<pid>/exe` は読めません。`[[direct]]` は cmdline fallback で解決する
ので、unit の hardening を緩めたり `/etc/systemd/user/` に full unit を
置いたりしないでください。`contrib/systemd/` の unit を正とし、ansible は
enable するだけにします。

systemd user unit では `ProtectKernelTunables=` / `ProtectKernelModules=` /
`ProtectKernelLogs=` / `ProtectControlGroups=` / `ProtectClock=` /
`ProtectHostname=` を使いません。これらは非特権の `systemd --user` で
user namespace を作り、PAM / setuid の子プロセスを壊すためです。
provider は GPG のため `~/.gnupg` と `%t/gnupg` だけ読み書き可能にし、
`gpg-agent.socket` を要求します。

PIN は provider が起動する `gpg` から gpg-agent / pinentry に要求されます。
GUI の pinentry が開かない場合は、systemd user manager にグラフィカル環境が
渡っているか確認してください。

```sh
systemctl --user import-environment DISPLAY WAYLAND_DISPLAY XDG_SESSION_TYPE XDG_CURRENT_DESKTOP
systemctl --user restart gpg-agent.socket
```

各アプリの store は `~/.password-store/secret-service/<app>/` で、中は次の形です。

```text
<app>/
  metadata.json
  .gpg-id
  Default/<item-id>.gpg
```

provider のホームディレクトリは原則読み取り専用 (GPG 用の `~/.gnupg` を
除く) なので、**provider を起動する前に store を作ってください**。
`.gpg-id` はパスワードストア直下の `.gpg-id` をコピーします。

```sh
install -d -m 0700 ~/.password-store/secret-service/joplin
cp ~/.password-store/.gpg-id ~/.password-store/secret-service/joplin/.gpg-id
```

## 移行

既存の secret は自動移行しません。ユーザーが取り出して再入力します。

```sh
pass ls secret-service/Default
pass show secret-service/Default/<entry>
```

GPG 復号は YubiKey で承認します。各アプリの新しい store に再入力し、確認後に
旧 `Default/` の entry を手動で削除します。broker は旧 store を変更しません。

外部の `pass-secret-service` を `-d ~/.password-store/secret-service/<app>` で
使っていた期間の store は `<app>/secret-service/<collection>` にあります。
内蔵 provider はこの二重の `secret-service` を引き継がないため、必要な
entry は `pass show` で取り出して再入力します。

## ロールバック

broker を停止し、旧 `pass-secret-service.service` を session bus の name
所有者に戻します。

```sh
systemctl --user disable --now pass-secret-broker.service
systemctl --user stop 'pass-secret-provider@*.service'
systemctl --user enable --now pass-secret-service.service
```

旧 `Default/` store は移行確認が終わるまで残してください。

## セキュリティモデル

守ること:

- sandbox 内のアプリは、自分に対応付けられた provider の store しか
  見られません。
- broker は呼び出し元プロセスの effective UID が自分と同じことを確認して
  から app を解決します。`[[direct]]` の cmdline fallback も、別 UID の
  プロセスは解決しません。
- アプリ A がアプリ B の item path を推測して `GetSecret` しても、broker は
  A の provider にしか転送しません。B の store には到達しません。
- registry は sandbox から見えません。アプリは別のアプリ ID を偽装できません。
- provider は private bus の method call ごとに、送信元 PID が session bus の
  `org.freedesktop.secrets` 所有者と一致することを確認します。直接接続した
  client は `AccessDenied` になり、store を読めません。private bus の
  eavesdrop と `BecomeMonitor` も拒否します。
- broker は provider の起動コマンドを先に実行し、起動前に存在した socket を
  信用しません。同じ UID が置いた偽 provider の socket には接続しません。
- provider の起動に失敗したときや停止したときは拒否します。共有 store への
  フォールバックはしません。
- broker は name を他の connection に譲らず、既存の name 所有者から
  奪いません。

docs/design.md の非目的に合わせ、守らないものは次のとおりです。

- 同一 UID の sandbox 外プロセス。pass store / registry / 設定を読める時点で
  別の脅威として扱います。
- root / kernel / gpg-agent の侵害と GPG 鍵そのもの。
- provider のメモリ上にある secret。
- アプリが自分の store 内で行うこと (同じアプリの複数プロセスは同居します)。
- metadata (label / attributes) の秘匿。secret 本体だけを GPG で暗号化します。

## 監査

broker は method call ごとに、アプリ ID、呼び出し元 PID、D-Bus の sender、
method、object path を journal に記録します。secret の値、label、attributes は
記録しません。

デスクトップ通知は出しません。secret の読み出しごとに通知を出すと、日常操作
では通知が絶えず、監査の役に立たないためです。監査が必要なときは
`journalctl --user -u pass-secret-broker.service` を参照します。

## 制限

- Secret Service の完全実装ではありません。Prompt の対話 UI は実装せず、
  prompt は常に `/` を返します。Session は実装しています。
- store は起動直後 `Locked=true` です。`Unlock` は prompt を返さず、その場で
  gpg を起動して pinentry の完了まで待ちます。復号に成功すると
  `Locked=false` になります。PIN が拒否された場合やカードが無い場合は
  `org.freedesktop.Secret.Error.IsLocked` を返します。
- `Lock` は store を locked と記録するだけで、gpg-agent にキャッシュされた
  PIN は消しません。
- method call / reply / error / signal は broker が raw body のまま透過的に
  転送します。
- provider の signal は、そのアプリの method call を一度でも出した呼び出し元
  にだけ unicast します。broker の再起動直後など、まだ method call を出して
  いないアプリには signal が届きません。
- file descriptor を伴うメッセージは転送時に複製します。
- `last-accessor` は内蔵 provider にはありません。broker の接続が 1 つで、
  provider から元のアプリプロセスを特定できないためです。
- `[[direct]]` は同一 UID の exe / argv[0] 偽装に弱いです (脅威モデル外)。
  cmdline fallback も argv[0] を信頼するため、同じ強度です。sandbox 内の
  アプリは registry 付きの proxy 経由なので影響を受けません。

## ライセンス

MIT とします。内蔵 provider は RustCrypto / serde / zeroize など寛容な
ライセンスの依存だけを使います。GPL の `pass-secret-service` は実行時依存
から外しました。
