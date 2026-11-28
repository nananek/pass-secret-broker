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
- Decision: app ごとに `pass-secret-service` を private bus で起動し、
  store も `~/.password-store/secret-service/<app>` に分ける。
  broker は item の attribute filter をしない。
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
- Superseded by: ADR-011 (systemd unit の配備方法)。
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
  - `pass-secret-service`: GPL-3.0-or-later。broker は D-Bus 越しに別プロセスとして
    呼び出すだけで、リンクも同梱もしない。
- Reason: broker 本体と計画中の Rust 依存は permissive license で揃う。
  GPL の provider は runtime dependency として分離できる。

## ADR-011: `[[direct]]` の exe 解決に cmdline fallback を使う

- Status: proposed
- Context:
  - broker の vendor unit は `PrivateTmp=yes` / `ProtectSystem=strict` /
    `ProtectHome=read-only` / `PrivateDevices=yes` / `ReadWritePaths=...` を持つ。
    systemd の user manager は、mount namespace を作る sandbox を非特権で
    実現するために user namespace も作る。
  - その sandbox 内の broker から sandbox 外のプロセスの `/proc/<pid>/exe`
    を readlink すると EACCES になる。Thunar / gvfsd-smb の `[[direct]]`
    解決が失敗し、Secret Service が deny される。
  - `/proc/<pid>/cmdline` は同じ条件でも読める。gvfsd-smb の argv[0] は
    `/usr/lib/gvfsd-smb` で、設定した exe と一致する。
  - `CapabilityBoundingSet=` は、この user namespace 内の CAP_SETPCAP に
    依存している。mount namespace を作る directive をすべて外すと
    user namespace も作られず、218/CAPABILITIES で起動できない。
- Decision:
  - `/proc/<pid>/exe` が EACCES のときだけ、`/proc/<pid>/cmdline` の
    argv[0] を exe とみなして `[[direct]]` を照合する。
  - argv[0] は最初の NUL までを読み、絶対パスのみ受け付ける。空、
    相対パス、NUL 終端の無い entry、長大な entry は拒否する。
    読み取りの上限を設ける。
  - 読み取りの前後で `/proc/<pid>/stat` の starttime を比較し、
    PID 再利用を検出したら拒否する。
  - exe が読めた場合は cmdline を使わない。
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
  - この VM の systemd user manager で確認した。
    `CapabilityBoundingSet=` だけの unit は 218/CAPABILITIES で起動しない。
    `PrivateTmp=yes` を加えると起動する。
    `PrivateUsers=yes` だけでも `/proc/<pid>/exe` は EACCES になり、
    cmdline は読める。
  - `tests/systemd/proc_exe_sandbox.sh` で同じ条件を再現できる。
- Rejected:
  - vendor unit を緩める: broker の filesystem sandbox を失う。broker は
    sandbox の内外から届く D-Bus message を parse するため、hardening を
    維持する価値がある。
  - `/etc` の full unit override を続ける: vendor unit との二重管理が残り、
    directive が増えるたびに同じ不整合を起こす。
  - exe を読む別プロセスを sandbox の外に置く: 同じ exe であることは
    確認できるが、broker とそのプロセスの間の IPC と unit が増える。
    同一 UID を threat model 外にする現状では、cmdline fallback で足りる。
