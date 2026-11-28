# 現状インベントリ (2026-11-28)

この文書は設計時点の観測を記録したものである。secret の値は含めない。

## 1. `--talk=org.freedesktop.secrets` を持つ wrapper

`~/.dotfiles/bin/` を grep した結果、次の wrapper が見つかった。

- `aria`
- `discord`
- `geary`
- `joplin`

これらは `xdg-dbus-proxy` で `org.freedesktop.secrets` を許可しており、
現状は同じ `pass-secret-service` の `Default` collection を共有している。

## 2. sandbox 外の app

- Chromium: 現状 wrapper 無し。session bus に直接到達できるため、
  `org.freedesktop.secrets` を使う場合は broker から deny される
  (必要なら wrapper を追加する)。
- `agy` / Antigravity: 起動経路は未確認。pass store に
  `password_for_antigravity_on_gemini_*` があるため、Secret Service を
  使っている可能性が高い。wrapper / 起動経路を確認してから registry に
  追加する。
- Thunar / GVfs: SMB mount の login credential を libsecret 経由で使う。現状は unsandboxed である。broker 導入時に拒否すると SMB mount が壊れるため、`exe` allow rule で `thunar` / `gvfsd` を `thunar` app に map し、専用 store へ移行する (ADR-009)。

## 3. 既存の共有 store

`~/.password-store/secret-service/` は `pass-secret-service` の
systemd unit で `~/.password-store/secret-service` だけが bind されている。

観測された entry (filename prefix のみ):

| prefix | 推定 app |
|---|---|
| `Default/net_cozic_joplin_desktop_*` | Joplin |
| `Default/geary_imap_password_*` | Geary |
| `Default/com_poppingmoon_aria_fluttersecurestorage_*` | aria |
| `Default/chromium_safe_storage_*` | Chromium |
| `Default/password_for_antigravity_on_gemini_*` | agy / Antigravity |
| `Default/<smb-user>_<host>_*` | Thunar / GVfs の SMB login credential |
| `Default/keyring_https_github_com_<owner>_copilot_cli_*` | Copilot CLI |
| `Default/password_for_antigravity_on_gemini__*` | agy / Antigravity (別 entry) |

`Default/attributes.redb` / `collections.redb` は旧 pass-secret-service の metadata である。値は GPG 暗号化された `.gpg` ファイルである。

internal provider 移行後の store は次の形になる。旧 store とは自動変換しない。

```
~/.password-store/secret-service/<app>/
  .gpg-id
  metadata.json
  Default/<item-id>.gpg
```

外部 provider を `-d ~/.password-store/secret-service/<app>` で動かしていた
期間の store は `<app>/secret-service/<collection>` になる。internal provider
はこの二重の `secret-service` を引き継がない。

`<smb-user>` / `<host>` はローカルのユーザー名・ホスト名なので記載しない。
filename / label に user@host が入る = **secret だけでなく metadata も
shared store から見える**。

## 4. 取り出し

```sh
pass ls secret-service/Default
pass show secret-service/Default/<entry>
```

GPG 復号は YubiKey で承認する。移行は各 app の新 store に再入力する。

## 5. 現状の systemd unit

`pass-secret-service.service`:

- `Type=dbus`, `BusName=org.freedesktop.secrets`
- `ExecStart=/usr/bin/pass-secret-service --notify-on-access`
- hardening: `TemporaryFileSystem=%h:ro`, `BindPaths=%h/.password-store/secret-service`,
  `BindReadOnlyPaths=%h/.password-store/.gpg-id`, `BindPaths=%h/.gnupg`
- Secret Service API に caller 認証が無いことは unit のコメントにも明記

broker 導入後はこの unit を session bus の owner から外し、
app ごとの provider に置き換える。internal provider は
`pass-secret-broker provider` として同じ binary で動かす。

## 6. 移行対象の優先度

1. Joplin: E2EE password / Joplin Server password / passwordCache が
   共有 store にある。keytar の動作確認もしやすい。
2. Geary: IMAP password。通知と portal の非破壊確認に使う。
3. Thunar / GVfs: SMB login credential を `thunar` store に移行。
   `exe` allow rule で unsandboxed の `thunar` / `gvfsd` を map する。
4. aria / discord: 既存 wrapper の registry 登録を追加。
5. agy / Chromium: 起動経路を確認して wrapper か allow rule を決める。
