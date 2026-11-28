# pass-secret-broker

sandboxed desktop app ごとに Secret Service の item を分離する broker です。

`pass-secret-service` は `org.freedesktop.secrets` を 1 つだけ提供し、
全アプリの item を同じ store に置いていました。Secret Service API には
per-app ACL が無いため、session bus に到達できるアプリは他のアプリの
item も読めます。

`pass-secret-broker` が session bus の `org.freedesktop.secrets` を所有し、
呼び出し元の `xdg-dbus-proxy` PID から app を特定して、app 専用の
internal provider (private bus + 専用 store) に転送します。
アプリの session bus は既存の `xdg-dbus-proxy` のままなので、
Notifications / portal / fcitx は壊しません。

**Status: 初期実装 (MVP) です。** broker の転送、caller の照合、
provider の起動・再起動、internal provider の store / GPG / Secret Service
まで実装済みです。外部 `pass-secret-service` は使いません。
GPG の実鍵を使う結合確認は各環境で行う必要があります。

## 構成

```
app (bwrap)
  └─ DBUS_SESSION_BUS_ADDRESS=$XDG_RUNTIME_DIR/bus
        │  (既存の per-app xdg-dbus-proxy)
        ├─ org.freedesktop.Notifications / portal / fcitx
        │     └─ host session bus
        └─ org.freedesktop.secrets
              └─ pass-secret-broker (session bus の name owner)
                    ├─ caller PID + starttime → app ID (registry)
                    ├─ policy (fail-closed)
                    └─ app 専用 internal provider (private bus)
                          └─ ~/.password-store/secret-service/<app>/
```

- broker は session bus の `org.freedesktop.secrets` を **置き換えずに所有** します。
  既存 owner がいる場合は起動に失敗します (name の replace / queue はしません)。
- caller は `org.freedesktop.DBus.GetConnectionUnixProcessID` で PID を引き、
  `$XDG_RUNTIME_DIR/pass-secret-broker/registry/<pid>` の
  `<starttime> <app-id>` と照合します。
- registry に無い caller は `[[direct]]` の exe allowlist だけを参照し、
  それも無ければ `AccessDenied` です。共有 store への fallback はありません。
- provider は app ごとに private `dbus-daemon` + `pass-secret-broker provider`
  を起動し、store も app ごとに分けます。broker は item を attribute で
  filter しません。分離の境界は store です。
- provider の store は `<store>/<collection>/<item>.gpg` と
  `metadata.json`。label は表示名で、collection/item の ID には使いません。

設計の詳細は [docs/design.md](docs/design.md)、決定事項は
[docs/decisions.md](docs/decisions.md)、移行対象は
[docs/inventory.md](docs/inventory.md) を参照してください。

## build / test

Rust 1.90 と D-Bus が必要です。実運用では `gpg` と `gpg-agent` も必要です。
テストは一時 store と test 用の fake `gpg` を使うため、CI に GPG 鍵は不要です。
再現性のため、build と test は rootless Docker で実行する Makefile を同梱しています。

```sh
make build       # release binary (Docker)
make test        # unit + integration (Docker, dbus-daemon 入り test image)
make lint        # rustfmt + clippy
```

integration test は `dbus-daemon` を使うため、`docker/test.Dockerfile` が
Debian の `dbus` package を install します。image の初回 build には
Debian mirror への network access が必要です。手元に Rust と `dbus-daemon`
がある場合は、通常どおり次でも実行できます。

```sh
cargo test --features test-support
```

テストの範囲は次のとおりである。

- registry の parse / stale starttime / symlink / 過大 entry / 0600
- app ID の path traversal 拒否、config の typo 拒否
- raw message 転送 (dict, object path, byte array, variant, FD 無し)
- app A が app B の item path を `GetSecret` しても B の store に届かない
- 未登録 caller / 未設定 app / stale registry / symlink registry の deny
- provider 停止時に共有 store へ fallback しない
- provider の自動再起動
- signal が同じ app の caller にだけ unicast される
- broker の name 二重所有が失敗する
- provider-run の SIGTERM 後 socket cleanup
- systemd unit の権限分離と `RuntimeDirectoryPreserve`
- store の ID / metadata / 絶対 path / `..` / symlink / 0600
- internal provider の 2 app 分離、collection label の path traversal 拒否
- internal provider の item 作成・取得（テスト用 gpg を使用）

## 使い方

### 1. config

`~/.config/pass-secret-broker/apps.toml`:

```toml
[apps.joplin]

[apps.geary]

# sandbox 外の desktop app は exe で明示 map する
[apps.thunar]

[[direct]]
exe = "/usr/bin/thunar"
app = "thunar"

[[direct]]
exe = "/usr/lib/gvfsd"
app = "thunar"
```

`[apps.<id>]` に無い app は deny です。app ID は
`[A-Za-z0-9._-]` のみ、先頭は英数字、`..` を含められません。

provider の起動方法を変える場合は次のとおりである。

```toml
[provider]
start_command = ["systemctl", "--user", "start", "pass-secret-provider@{app}.service"]
ready_timeout_ms = 10000
```

`{app}` は argv の要素内で文字列置換されます。shell は介しません。

### 2. wrapper から proxy を登録

`xdg-dbus-proxy` を起動した直後に、host 側で registry に書きます。

```sh
proxy_pid=$!
pass-secret-broker register --app joplin --pid "$proxy_pid"
trap 'pass-secret-broker unregister --pid "$proxy_pid"' EXIT
```

registry は `$XDG_RUNTIME_DIR/pass-secret-broker/registry/` に 0700 で作られ、
sandbox の `$XDG_RUNTIME_DIR` には bind しません。proxy 終了時の削除は
best-effort で、broker は `kill -0` 相当と starttime で stale entry を無視します。

### 3. systemd-user

`contrib/systemd/` の unit を `/etc/systemd/user/` に置きます。

- `pass-secret-broker.service` — session bus の `org.freedesktop.secrets` を所有
- `pass-secret-provider@.service` — app ごとの private bus + provider

既存の `pass-secret-service.service` は session bus の owner から外し、
provider としてだけ動かします。

```sh
systemctl --user daemon-reload
systemctl --user disable --now pass-secret-service.service
systemctl --user enable --now pass-secret-broker.service
```

provider は broker が必要になったときに
`systemctl --user start pass-secret-provider@<app>.service` で起動されます。
provider は broker に `BindsTo` しているため、broker が止まると一緒に止まります。

unit は capability をすべて落とし、`AF_UNIX` 以外の socket を禁止し、
home を原則 read-only にしています。broker の runtime dir は
`RuntimeDirectoryPreserve=yes` で broker 再起動後も registry を残します。

systemd-user unit では `ProtectKernelTunables=` / `ProtectKernelModules=` /
`ProtectKernelLogs=` / `ProtectControlGroups=` / `ProtectClock=` /
`ProtectHostname=` を使いません。これらは非特権の `systemd --user` で
user namespace を作り、PAM / setuid の子プロセスを壊すためです。
provider は gpg のため `~/.gnupg` と `%t/gnupg` だけ read-write にし、
`gpg-agent.socket` を要求します。

各 app の store は `~/.password-store/secret-service/<app>/` で、中は次の形です。

```text
<app>/
  metadata.json
  .gpg-id
  Default/<item-id>.gpg
```

provider の home は原則 read-only (gpg 用の `~/.gnupg` を除く) なので、**provider を起動する前に store を作ってください**。`.gpg-id` は root の `.gpg-id` をコピーします。

```sh
install -d -m 0700 ~/.password-store/secret-service/joplin
cp ~/.password-store/.gpg-id ~/.password-store/secret-service/joplin/.gpg-id
```

## 移行

既存 secret は自動移行しません。ユーザーが取り出して再入力します。

```sh
pass ls secret-service/Default
pass show secret-service/Default/<entry>
```

GPG 復号は YubiKey で承認します。各 app の新 store に再入力し、確認後に
旧 `Default/` の entry を手動で削除します。broker は旧 store を変更しません。

外部 `pass-secret-service` を `-d ~/.password-store/secret-service/<app>` で
使っていた期間の store は `<app>/secret-service/<collection>` にあります。
internal provider はこの二重の `secret-service` を引き継がないため、必要な
entry は `pass show` で取り出して再入力します。

## rollback

broker を止め、旧 `pass-secret-service.service` を session bus の owner に
戻します。

```sh
systemctl --user disable --now pass-secret-broker.service
systemctl --user stop 'pass-secret-provider@*.service'
systemctl --user enable --now pass-secret-service.service
```

旧 `Default/` store は移行確認が終わるまで残してください。

## セキュリティモデル

守る:

- sandbox 内の app は、自分に map された provider の store しか見られない。
- app A が app B の item path を推測して `GetSecret` しても、broker は
  A の provider にしか転送しない。B の store には到達しない。
- registry は sandbox から見えない。app が別 app ID を偽装できない。
- provider 起動失敗・停止時は deny。共有 store に fallback しない。
- broker は name を他 connection に譲らず、既存 owner から奪わない。

docs/design.md の非目的に合わせ、守らないものは次のとおりである。

- 同一 UID の unsandboxed プロセス。pass store / registry / config を
  読める時点で別の脅威として扱う。
- root / kernel / gpg-agent の侵害、GPG 鍵そのもの。
- provider のメモリ上の secret。
- app が自分の store 内で行うこと (同じ app の複数プロセスは同居)。
- metadata (label / attributes) の秘匿。secret 本体だけを GPG で暗号化する。

## 制限

- Secret Service の完全実装ではありません。Prompt / Lock の対話 UI は
  実装せず、prompt は常に `/` を返します。Session は実装しています。
- method call / reply / error / signal は broker が raw body のまま透過転送します。
- provider の signal は、その app の method call を一度でも出した caller に
  だけ unicast します。broker 再起動直後など、まだ call していない app への
  signal は届きません。
- file descriptor を伴う message は転送時に複製します。
- access notification (`--notify-on-access`) と `last-accessor` は
  internal provider にはありません。broker の接続が 1 つで、provider から
  元の app プロセスを特定できないためです。
- `[[direct]]` は同一 UID の exe 偽装に弱いです (threat model 外)。
  sandbox 内の app は registry 付き proxy 経由なので影響を受けません。

## License

MIT とする。internal provider は RustCrypto / serde / zeroize など
permissive license の依存だけを使う。GPL の `pass-secret-service` は
runtime dependency から外した。
