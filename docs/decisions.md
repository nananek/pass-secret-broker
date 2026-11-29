# 決定事項 (ADR)

このファイルは設計段階の決定を記録する。実装で覆す場合は更新する。

## ADR-001: 名前は `pass-secret-broker`

- Status: accepted
- Decision: repo / binary / systemd service / runtime dir を
  `pass-secret-broker` に統一する。
- Paths:
  - `$XDG_RUNTIME_DIR/pass-secret-broker/`
  - `~/.config/pass-secret-broker/apps.toml`
  - `~/.password-store/secret-service/<app>/`
- Reason: 既存の `pass-secret-service` と対になる名前で、役割が明確。

## ADR-002: front-end broker が `org.freedesktop.secrets` を所有する

- Status: accepted
- Decision: アプリの session bus は既存の `xdg-dbus-proxy` のままにし、
  `org.freedesktop.secrets` だけを `pass-secret-broker` が受ける。
  broker は呼び出し元を `xdg-dbus-proxy` の PID で特定し、app 専用の
  provider に転送する。
- Rejected:
  - session bus 全体を独自 proxy に置き換える: Notifications / portal /
    fcitx の転送まで実装することになり、範囲が大きすぎる。
  - `xdg-dbus-proxy` の `--talk` だけで分ける: サービス名単位でしか
    制御できず、Secret Service の item 分離ができない。
- Reason: 既存の sandbox 経路を壊さず、secrets だけを差し替えられる。

## ADR-003: 実装言語は Rust + zbus

- Status: accepted
- Decision: Rust + `zbus` 6.5 で broker を実装する。provider の起動・
  管理も同じ binary の subcommand で行う。
- Rejected: Go + `godbus`
  - `godbus` は受信 method call を exported object に型付き dispatch する。
    任意の Secret Service object path / method / body を透過転送するには、
    Service / Collection / Item / Session / Prompt をすべて型付きで実装する
    か、ライブラリ自体に手を入れる必要がある。
  - zbus は `MessageStream` で raw `Message` を読めるため、proxy に向く。
  - `pass-secret-service` と同じ Rust で、静的 binary にできる。
- Rejected: Python + dbus-python / GDBus
  - 実装は速いが、常駐 daemon を Python runtime に依存させたくない。
  - 既存の `pass_broker` は bash + socat で完結しており、Python の
    常駐 daemon を新たに増やす理由が弱い。
- Fallback: zbus で任意 body の再構築が難しい場合のみ C/GDBus
  (`g_dbus_connection_add_filter`) に切り替える。Go には戻さない。
- Verification: 実装前に `SearchItems` / `GetSecrets` の raw forwarding を
  spike で確認する。

## ADR-004: provider / store はアプリごとに分離する

- Status: accepted
- Decision: app ごとに provider プロセスを private bus で起動し、
  store も `~/.password-store/secret-service/<app>` に分ける。
  broker は item の attribute filter をしない。provider は初期実装では
  外部 `pass-secret-service` だったが、ADR-017 で internal provider に置き換える。
- Rejected: 1 provider + attribute filter
  - Secret Service の `SearchItems` / `GetSecrets` / `CreateItem` /
    `Delete` を item 単位で filter する必要があり、API の実装範囲が広い。
  - provider の store が共有のままだと、broker のバグ 1 つで全部が漏れる。
- Reason: store 境界で分けた方が検証しやすく、失敗時も blast radius が
  その app に閉じる。

## ADR-005: 未知の caller は fail-closed

- Status: accepted
- Decision: registry に無い caller、starttime 不一致、config に無い app は
  `AccessDenied`。共有 store への fallback はしない。
- Rejected: 未対応 app を旧共有 store に転送する
  - 移行は楽だが、分離が済んでいない app が残ることを見落とす。
- Reason: セキュリティ機能は「設定し忘れ」で穴が開かない方がよい。
  Chromium などは wrapper を追加するまで secrets を使えない。

## ADR-006: caller は xdg-dbus-proxy の PID + starttime で特定する

- Status: accepted
- Decision: wrapper が `xdg-dbus-proxy` 起動直後に
  `$XDG_RUNTIME_DIR/pass-secret-broker/registry/<pid>` へ
  `<starttime> <app-id>` を書く。broker は
  `GetConnectionUnixProcessID(sender)` の PID と starttime を照合する。
- Reason: Secret Service の呼び出し元は app 本体ではなく proxy 接続なので、
  app の PID では特定できない。PID 再利用対策に starttime を併用する。
- Limitation: 同一 UID の unsandboxed プロセスは registry を偽装できる。
  これは threat model 外とする。

## ADR-007: 既存 secret は再入力。取り出しは pass で行う

- Status: accepted
- Decision: 既存の共有 store は自動移行しない。ユーザーが
  `pass show secret-service/Default/<entry>` で取り出し、各 app の新 store に
  再入力する。
- Reason: item の attribute / label だけから app と用途を完全に自動判定するのは
  危険である。誤移行で secret を別 app に渡すより、再入力の方が安全である。
- Follow-up: 移行確認後に旧 `Default/` の entry を手動で削除する。

## ADR-008: 配布は新 repo + `[nekono]` package + ansible units

- Status: proposed
- Decision:
  - 新 repo `pass-secret-broker` (Rust/zbus)
  - `[nekono]` package `pass-secret-broker`
  - systemd-user units は `ansible-nekonodesk` の `/etc/systemd/user/`
  - dotfiles 側は wrapper の registry 登録と `apps.toml`
- Reason: 常駐 daemon を `/usr/local/bin` の手置きにせず、パッケージとして
  バージョン管理する。unit は ansible の既存規約に合わせる。
- Open: Cargo source pin。

## ADR-009: unsandboxed desktop app は exe allowlist で map

- Status: proposed
- Decision: Thunar / GVfs など sandbox 外の desktop app は、
  `~/.config/pass-secret-broker/apps.toml` の `[[direct]]` で
  `exe` → app ID を明示 map し、専用 store を使う。sender が registry 付きの
  `xdg-dbus-proxy` なら registry を優先し、registry が無い場合だけ exe で判定する。
- Reason: Thunar の SMB login credential を deny すると SMB mount が壊れる。
  既存 wrapper を持たない app にも移行経路が必要である。
- Limitation: 同一 UID の unsandboxed プロセスは allowlist の exe を exec
  できる。threat model 外とする。sandbox 内の app は必ず registry 付き proxy 経由なので、exe 偽装の影響を受けない。

## ADR-010: license は MIT

- Status: accepted
- Decision: この repo の license は MIT。
- Dependency check:
  - `zbus` 6.5: MIT
  - `async-io`: Apache-2.0 OR MIT
  - `serde` / `clap` / `toml`: MIT OR Apache-2.0
  - `tracing`: MIT
  - 内部 provider: RustCrypto (`aes`, `cbc`, `hkdf`, `sha2`), `serde_json`,
    `zeroize` は MIT / Apache-2.0。GPL の `pass-secret-service` は
    runtime dependency から外す (ADR-017)。
- Reason: broker 本体と provider を permissive license で揃える。

## ADR-011: provider の起動は start_command + provider-run で行う

- Status: accepted
- Decision: broker は config の `provider.start_command` を実行して provider を
  起動する。既定は
  `systemctl --user start pass-secret-provider@{app}.service`。
  unit の `ExecStart` は `pass-secret-broker provider-run --app %i -- ...` とし、
  この subcommand が private `dbus-daemon` と provider を supervise する。
  provider 本体は ADR-017 の internal provider。
- Reason: 本番は systemd に lifecycle を任せ、テストと開発では同じ binary で
  private bus を再現できる。`ExecStartPre` で `dbus-daemon` を fork すると
  socket の所有と終了処理が曖昧になる。
- Note: broker は起動コマンドが 2 秒以内に終了しない場合、supervise 型として
  扱い、socket と name owner の出現を待つ。

## ADR-012: raw body を `build_raw_body` で転送し、serial は高位から使う

- Status: accepted
- Decision: method call / reply / error / signal の body は deserialize せず、
  `Message::body().data()` の bytes と signature、FD を
  `MessageBuilder::build_raw_body` に渡して再構築する。
  provider bus へ送る method call の serial は `0x8000_0000` から採番する。
- Reason: Secret Service の signature を broker が解釈すると、未知の拡張や将来の signature で互換性が壊れる。zbus は同じ connection で Hello / AddMatch に serial を使うため、小さい serial を手動で使うと reply の serial が衝突しうる。
- Verification: unit test で `a{ss}`, `ao`, `ay`, variant、NO_REPLY_EXPECTED の
  往復を確認した。

## ADR-013: broker は name を譲らず、奪わない

- Status: accepted
- Decision: `org.freedesktop.secrets` の request では
  `ALLOW_REPLACEMENT` と `REPLACE_EXISTING` を明示的に無効にし、
  `DO_NOT_QUEUE` を使う。既に owner がいる場合は起動に失敗する。
- Reason: zbus の `RequestNameFlags::default()` は `ALLOW_REPLACEMENT | REPLACE_EXISTING | DO_NOT_QUEUE` であり、既定のまま使うと 2 つ目の broker が 1 つ目を置き換えてしまう。name を失った broker が動き続けると、どの provider にも転送されない状態を正常に見せてしまう。
- Test: `second_broker_on_the_same_bus_fails`。

## ADR-014: provider signal は app の caller にだけ unicast する

- Status: accepted
- Decision: provider bus の signal は、その app に解決された caller の
  unique name 宛てに unicast する。caller は method call を転送したときに
  記録し、`NameOwnerChanged` で消えたら削除する。
- Reason: broadcast すると、ある app の Prompt / PropertiesChanged が
  session bus 上の全 connection に届き、metadata の漏洩になる。
- Limitation: broker 再起動後、まだ call していない caller には signal が
  届かない。Secret Service の signal は call の前後関係で使われることが多く、
  初期実装では許容する。

## ADR-015: registry の読み書きを path traversal と symlink に対して固める

- Status: accepted
- Decision:
  - app ID は `[A-Za-z0-9._-]`、先頭英数字、64 bytes 以下、`..` 禁止。
  - registry dir は 0700、entry は 0600、書込みは同一 dir 内の temp + rename。
  - 読み込みは `O_NOFOLLOW`、regular file、owner、4096 bytes 上限、
    2 field 完全一致を要求する。
  - malformed / symlink / foreign owner は「entry なし」ではなく deny。
- Reason: app ID は socket 名と systemd instance 名になる。`../` を通すと
  runtime dir 外の socket に接続させられる。symlink を辿ると sandbox から
  見える場所を registry として読ませられる。
- Threat model: 同一 UID の unsandboxed プロセスは registry を書ける。
  これは ADR-006 の limitation と同じく対象外とする。

## ADR-016: systemd-user unit では namespace 生成系 directive を使わない

- Status: accepted
- Decision: `pass-secret-broker.service` / `pass-secret-provider@.service` は
  `ProtectKernelTunables=` / `ProtectKernelModules=` / `ProtectKernelLogs=` /
  `ProtectControlGroups=` / `ProtectClock=` / `ProtectHostname=` を使わない。
- Reason: 非特権の `systemd --user` unit では、これらが暗黙の user namespace を
  作り、PAM / setuid の子プロセスが動かなくなる。ansible-nekonodesk の
  既存規約に合わせる。`RestrictNamespaces=` など uid_map に影響しない
  directive は使ってよい。
- Consequence: provider は gpg のため `~/.gnupg` と `%t/gnupg` を
  `ReadWritePaths=` で明示し、`gpg-agent.socket` を `Wants=` / `After=` で
  要求する。

## ADR-017: pass 管理を internal provider に置き換える

- Status: accepted
- Decision: 外部 `pass-secret-service` を runtime dependency から外し、
  `pass-secret-broker provider` subcommand として同じリポジトリで実装する。
  broker の D-Bus 転送層はそのまま使い、provider の store / GPG / Secret
  Service 実装だけを置き換える。
- Reason: 外部 provider v0.7.1 の `CreateCollection` が label をそのまま
  ファイルパスに使い、絶対 path / `..` で store 外や別 app の store に
  directory と `attributes.redb` を作れることを確認した。broker は raw
  method を転送するため、この欠陥は broker の store 分離を直接破る。
  外部の修正を待たず、同じレビューで得た要件を実装に入れる。
- Rejected:
  - 外部 provider の patch を待つ: broker の分離が成立しない期間が残る。
  - broker 側で label を検査する: raw 転送の利点を失い、Secret Service の
    method / signature を broker が解釈する必要が出る。
- Consequences: GPL の runtime dependency が消える。store layout は
  ADR-018 で固定する。既存 secret は再入力 (ADR-007)。

## ADR-018: store は `<store>/<collection>/<item>.gpg` + metadata.json

- Status: accepted
- Decision:
  - app の store root は `~/.password-store/secret-service/<app>`。
  - collection は store root 直下。`secret-service` をさらに挟まない。
  - item は `<store>/<collection-id>/<item-id>.gpg`。
  - label / attributes / alias / timestamp は store root の
    `metadata.json` (0600) に置く。
  - secret 本体だけを GPG で暗号化する。metadata は平文。
- Reason: 外部 provider は常に `secret-service` を挟むため、`-d` で app store
  を指定すると `<app>/secret-service/<collection>` になり、設計と移行手順が
  ずれる。internal provider では store root を明示し、collection を直下に
  置く。redb ではなく JSON にすることで、初期実装の atomic 全置換と
  schema 移行を単純にする。
- Rejected:
  - collection ごとの `attributes.redb`: 依存とスキーマ移行が増える。
  - metadata も GPG 暗号化: label / attributes の検索に毎回復号が必要になり、
    初期実装の範囲を超える。
- Limitation: metadata は同一 UID から読める。secret 本体は GPG で保護する。

## ADR-019: label と ID を分離し、パスは fd 相対で解決する

- Status: accepted
- Decision:
  - collection ID は `Default` または `c_<24 base32>`、item ID は
    `i_<24 base32>`。文字集合は `[A-Za-z0-9_-]`、64 bytes 以下。
  - D-Bus の Label は表示名としてのみ保存し、path に使わない。
  - すべての store file 操作は root directory fd からの `openat` /
    `mkdirat` / `renameat` / `unlinkat` で行う。`O_NOFOLLOW` を付け、
    絶対 path / `..` / symlink を拒否する。
  - object path 変換は `Result` を返し、`unwrap` しない。
- Reason: 外部 provider の critical 脆弱性は label を ID と path に流用した
  ことだった。ID をサーバ生成にし、path を fd 相対にすれば、label の文字種に
  関わらず store 外へ出られない。`unwrap` を禁止すれば、不正な store entry で
  daemon が起動不能になる持続的 DoS も避けられる。
- Test: external review の 7 件を internal provider に移植する。

## ADR-020: Secret Service は必要な範囲を実装し、session を先に認証する

- Status: accepted
- Decision:
  - Service / Collection / Item / Session の必要な method と property を実装する。
  - Prompt は作らず `/` を返す。Lock は no-op。
  - `plain` と `dh-ietf1024-sha256-aes128-cbc-pkcs7` を実装する。
  - session の sender 確認を復号・暗号化より前に置く。
  - DH public key は 128 bytes、IV は 16 bytes に限定する。
  - provider から見た sender は broker の unique name である。同じ app の
    複数プロセスは同じ session 空間を共有する (store も同じ)。異なる app は
    別 provider / 別 socket で、session path を共有しない。
- Reason: libsecret / keytar の動作に必要な範囲を満たしつつ、外部 provider で
  見つかった「復号してから session を確認する」「IV 長で panic する」を
  繰り返さない。Prompt / Lock は初期実装の範囲外として明示する。
- Rejected:
  - session 認証を暗号化時だけ行う: pinentry / notification の誘発を許す。
  - 可変長 IV を受理する: panic と暗号の取り違えにつながる。
- Superseded: Prompt を作らない点は維持。Lock / Unlock / `Locked` の扱いは
  ADR-023 で置き換える。

## ADR-021: GPG は argv で起動し、secret は atomic に書く

- Status: accepted
- Decision:
  - `gpg` は shell を介さず argv で起動する。recipient は `.gpg-id` の行を
    `--recipient=<id>` として渡す。
  - 復号は `gpg --decrypt`、暗号化は `gpg --encrypt`。timeout を設け、
    timeout 時は child を kill する。
  - secret は collection directory 内の temp file (0600) に書き、fsync 後
    rename する。失敗時に既存 item を壊さない。
  - 平文 buffer は zeroize する。
  - `PASSWORD_STORE_GPG_OPTS` は読まない。
- Reason: 外部 provider は平文を直接 truncate し、symlink を追従し、
  GPG の timeout も無かった。secret の保存は atomic にし、入力は argv で
  固定する。
- Limitation: gpg-agent / pinentry の待ち時間は timeout の範囲内で許容する。

## ADR-022: `[[direct]]` の exe 解決に cmdline fallback を使う

- Status: accepted
- Context:
  - broker の vendor unit は `PrivateTmp=yes` / `ProtectSystem=strict` /
    `ProtectHome=read-only` / `PrivateDevices=yes` / `ReadWritePaths=...` を持つ。
    systemd の user manager は、mount namespace を作る sandbox を非特権で
    実現するために user namespace も作る。
  - その sandbox 内の broker から sandbox 外のプロセスの
    `/proc/<pid>/exe` を readlink すると EACCES になる。Thunar / gvfsd-smb
    の `[[direct]]` 解決が失敗し、Secret Service が deny される。
  - `/proc/<pid>/cmdline` は同じ条件でも読める。gvfsd-smb の argv[0] は
    `/usr/lib/gvfsd-smb` で、設定した exe と一致する。
  - `CapabilityBoundingSet=` は、この user namespace 内の CAP_SETPCAP に
    依存している。mount namespace を作る directive をすべて外すと
    user namespace も作られず、218/CAPABILITIES で起動できない。
- Decision:
  - `/proc/<pid>/exe` が EACCES のときだけ、`/proc/<pid>/cmdline` の
    argv[0] を exe とみなして `[[direct]]` を照合する。exe が読めた場合や、
    EACCES 以外の error では cmdline を使わない。
  - argv[0] は最初の NUL までを読み、絶対パスのみ受け付ける。空、
    相対パス、非 UTF-8、NUL 終端の無い entry、4096 bytes を超える entry は
    拒否する。読み取り自体も上限を設ける。
  - 読み取りの前後で `/proc/<pid>/stat` の starttime を比較し、
    PID 再利用を検出したら拒否する。
  - `/proc/<pid>/status` の effective UID が broker の effective UID と
    一致することを、exe / cmdline の読み取り前に確認する。`cmdline` は別
    UID のプロセスでも読めるため、この確認を省略しない。
- Limitation:
  - argv[0] は同一 UID のプロセスが自由に設定できる。ADR-009 と同じく
    threat model 外とする。exe の照合でも同一 UID は同じ exe を exec
    できるため、強度は大きく変わらない。
  - starttime は execve では変わらない。前後の比較は PID 再利用だけを
    検出し、exec との race は防がない。同一 UID 前提で許容する。
- Consequences:
  - vendor unit の hardening を維持したまま `[[direct]]` が動く。
  - ansible の `/etc/systemd/user/pass-secret-broker.service` override を
    削除し、vendor unit を enable するだけにできる。
  - cmdline の parse と sandbox 越しの解決にテストが必要になる。
  - vendor unit のコメントに、cmdline fallback と argv[0] 偽装の制限を
    書く。
- Verification:
  - systemd user manager で、`CapabilityBoundingSet=` だけの unit は
    218/CAPABILITIES で起動せず、`PrivateTmp=yes` を加えると起動することを
    確認した。`PrivateUsers=yes` だけでも `/proc/<pid>/exe` は EACCES になり、
    cmdline は読める。
  - `tests/systemd/proc_exe_sandbox.sh` で同じ条件を再現できる。
  - `PR_SET_DUMPABLE=0` にしたプロセスでも exe は EACCES、cmdline は
    読める。この性質を integration test で使う。
- Rejected:
  - vendor unit を緩める: broker の filesystem sandbox を失う。broker は
    sandbox の内外から届く D-Bus message を parse するため、hardening を
    維持する価値がある。
  - `/etc` の full unit override を続ける: vendor unit との二重管理が残り、
    directive が増えるたびに同じ不整合を起こす。
  - exe を読む別プロセスを sandbox の外に置く: 同じ exe であることは
    確認できるが、broker とそのプロセスの間の IPC と unit が増える。
    同一 UID を threat model 外にする現状では、cmdline fallback で足りる。

## ADR-023: Locked / Unlock を GPG の PIN 要求に結びつける

- Status: accepted
- Decision:
  - store は起動直後 `Locked=true`。復号に成功した時点で `false` にする。
  - `Unlock` は渡された object に対して gpg 復号を 1 回実行し、pinentry が
    PGP カード PIN を要求するのを待つ。成功したら object と `/` を返す。
  - 復号失敗が pinentry 不在、`Inappropriate ioctl`、PIN / passphrase の
    拒否、secret key 不在に由来する場合は
    `org.freedesktop.Secret.Error.IsLocked` を返す。generic な `Failed` には
    しない。
  - `Lock` は store を locked と記録する。gpg-agent の cache は消さない。
  - `provider-run` は private bus を `PASS_SECRET_BROKER_BUS_ADDRESS` で
    渡し、`DBUS_SESSION_BUS_ADDRESS` は変更しない。
- Reason: 従来は `Locked=false` / `Unlock` no-op だった。client は store を
  unlock 済みと判断して Unlock を呼ばず、復号に失敗すると空のパスワード相当
  として扱っていた。PIN 未入力の store を locked として公開し、Unlock で
  pinentry を起動すれば、起動時に PIN を要求できる。private bus を
  `DBUS_SESSION_BUS_ADDRESS` に上書きすると、gpg が起動する pinentry-gnome3
  が desktop の session bus に到達できない。
- Rejected:
  - `Prompt` object を返して非同期に unlock する: Prompt / 通知の実装範囲が
    広がる。初期実装では `Unlock` を同期にする。
- Limitation: `Unlock` は pinentry の完了まで待つため、broker の reply timeout
  (既定 120 秒) を超える PIN 入力は `NoReply` になる。`Lock` は表示上の状態
  だけで、agent の cache は残る。

## ADR-024: provider の runtime directory と呼び出し元 UID を境界にする

- Status: accepted
- Decision:
  - `$XDG_RUNTIME_DIR/pass-secret-broker/` 全体 (`registry/`、`<app>.bus`、
    `<app>.bus.conf`) を sandbox の `$XDG_RUNTIME_DIR` に bind しない。
  - registry の entry を受理する前に、対象 PID の effective UID が broker と
    同じことを `/proc/<pid>/status` で確認する。
  - `<app>.bus.conf` は symlink / FIFO を辿らず、古い path を unlink してから
    `O_NOFOLLOW | O_EXCL` の 0600 regular file として作る。
  - `provider-run` は session bus の `org.freedesktop.secrets` 所有者 PID を
    provider に渡し、provider は private bus の sender PID と starttime を
    照合する。private bus の eavesdrop と `BecomeMonitor` は拒否する。
  - broker は `provider.start_command` を先に実行し、起動前に存在した socket
    へ接続しない。起動できた provider の socket だけを待つ。
- Reason:
  - private bus socket が sandbox から見えると、app は provider に直接
    `GetSecret` できる。ただし broker は session bus の `org.freedesktop.secrets`
    を所有しており、同じ UID の app はその owner にはなれない。owner PID を
    照合すれば、パスや UID では区別できない直接接続を拒否できる。
  - registry は wrapper が書くが、PID 再利用や別 UID の process を entry と
    して受理しない。exe / cmdline 側と同じ UID 前提に揃える。
  - runtime directory は app から書き込める構成もあり得る。provider-run が
    symlink を辿ると、同じ UID の任意 file を上書きできる。
- Limitation:
  - 同一 UID の sandbox 外プロセスは引き続き対象外 (ADR-006 / ADR-009)。
  - broker から見た provider の name owner 検証は未実装。起動後に provider
    socket を同じ UID が差し替える競合までは防げない。runtime directory を
    sandbox から隠す運用を併用する。
- Tests:
  - `Registry::lookup` は別 UID の PID を拒否する。
  - `provider_run::tests::bus_config_write_does_not_follow_a_symlink`。
  - `private_bus_rejects_a_client_that_is_not_the_broker`。
  - `provider_rejects_a_wrong_broker_pid`。
  - `pre_existing_provider_socket_is_not_trusted`。
