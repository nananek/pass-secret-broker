# pass-secret-broker

sandboxed desktop app ごとに Secret Service の item を分離する broker です。

**Status: 設計段階です。実装はまだありません。**

## 問題

`pass-secret-service` は `org.freedesktop.secrets` を 1 つだけ提供し、
`~/.password-store/secret-service/Default` に全アプリの item を同居させている。
Secret Service API には per-app ACL が無いため、session bus に到達できる
アプリは `SearchItems` → `GetSecrets` で他のアプリの item も読める。

現状 `--talk=org.freedesktop.secrets` を持つ wrapper は aria / discord / geary / joplin である。Chromium など unsandboxed のアプリも同じ bus に居る。

## 方針

`pass-secret-broker` が session bus の `org.freedesktop.secrets` を所有し、
呼び出し元の `xdg-dbus-proxy` PID から app を特定して、app 専用の
`pass-secret-service` (private bus + 専用 store) に転送する。

アプリの session bus は今の `xdg-dbus-proxy` のままなので、
Notifications / portal / fcitx は壊さない。

## ドキュメント

- [設計](docs/design.md)
- [決定事項 (ADR)](docs/decisions.md)
- [現状インベントリ](docs/inventory.md)

## 名前

- binary / service: `pass-secret-broker`
- runtime dir: `$XDG_RUNTIME_DIR/pass-secret-broker/`
- 実装言語: Rust + zbus (予定。設計参照)

## License

MIT とする。`pass-secret-service` (GPL-3.0-or-later) は D-Bus 越しに別プロセスとして
呼び出すだけで、リンクも同梱もしない。
