# moi-secure-storage

Use [moi-secure-storage 0.2.0](https://github.com/moi-meta/moi-secure-storage/tree/v0.2.0) with [moi 0.85](https://github.com/moi-meta/moi/blob/v0.85.0/docs/sdk-upgrades.md). The catalog also admits 1.0.0-rc.1, 1.0.0-rc.2 and stable 1.0.x. For an older SDK, keep [0.1.0](https://github.com/moi-meta/moi-secure-storage/tree/v0.1.0) and its original pins.

An optional OS credential store for moi 0.85.0 to 1.0.x. Install with `moi add moi-secure-storage@0.2.0`. It adds no Android permission or crypto package. Use [moi-settings](https://github.com/moi-meta/moi-settings) for ordinary preferences.

```scheme
(import moi-secure-storage:vault)

(defn sign-out []
  (vault/perform :logout
    (fn [] (vault/delete! "org.example.notes" "session"))))

(defn refresh [authenticate!]
  (vault/perform :refresh
    (fn []
      (vault/with-secret "org.example.notes" "session" authenticate!))))
```

Return these effects from update. In a worker call `(vault/put! "org.example.notes" "session" token)` to create or replace **1 to 2048 bytes**. Clear your input after use. The app ID and record name each allow 1 to 96 lowercase ASCII letters, digits, dots, underscores or hyphens. Use a stable reverse DNS app ID. Names and service identifiers are public metadata. The namespace prevents accidental collisions, including between apps sharing a user account. It is not a desktop sandbox.

`with-secret` calls a synchronous consumer only on success, discards its result and zeroes the borrowed bytevector on exit, including failure. Do not retain it, re-enter a captured continuation or pass it to an operation that needs it later. The native transfer buffer is erased on cleanup. The garbage collector, OS and provider can retain other copies. Keep secrets out of application models, events, inspector and replay history, logs and exception messages.

`put!`, `with-secret` and `delete!` block. Use `perform` to serialize them on a worker lane and dispatch only a status under a public effect key. Status values are `ok`, `missing`, `locked`, `cancelled`, `invalidated` and `unavailable`. Bad arguments raise. Worker exceptions or a non-status return produce `failed`. Cancelling a queued operation skips it. Cancelling an in-flight call suppresses its late event, and a committed change can persist. Re-read before retrying. No status authorizes a plaintext fallback.

| Target | Store and limits |
| --- | --- |
| Windows x64 | [Generic Windows credentials](https://learn.microsoft.com/en-us/windows/win32/api/wincred/nf-wincred-credwritew) scoped to the current user on this machine. Other programs under the same account can access them. Access denial maps to locked. |
| Android ARM64 and x86_64 | Per-record [Android Keystore](https://developer.android.com/privacy-and-security/keystore) AES-256 key, authenticated app and item identifiers, v1 AES-GCM ciphertext in private no-backup storage. The wrapping key stays in Keystore. No biometric requirement or hardware guarantee. Missing keys for existing ciphertext and authentication failures yield invalidated. Delete before intentionally resetting a lost key. |
| macOS Intel and Apple silicon | Generic password in the user's [Keychain](https://developer.apple.com/documentation/security/secitemcopymatching(_:_:)). Access policies and prompts depend on application signing. Denial and forbidden interaction yield locked, explicit user cancellation yields cancelled. |
| Linux x64 | [libsecret](https://gnome.pages.gitlab.gnome.org/libsecret/func.password_store_sync.html) with the default Secret Service collection. The session needs libsecret-1.so.0 and a provider. Backend errors including some lock and dismissal paths collapse to unavailable. No matching accessible item yields missing. |

These credentials can outlive an app on desktop. Loss of a key, profile, signing identity or device can make them inaccessible. Plan reauthentication or independent recovery. No rollback protection, secure deletion guarantee, generic signing handle or recovery service is provided. Preserve the v1 namespace for upgrades, write new formats to a separate name, verify before deleting the original and never overwrite on a failed read.

Run `moi test --suite package-probe --source ../moi-secure-storage` in SDK 0.85.0 or later. It creates a unique disposable credential, exercises binary updates, namespacing, clearing and removal. Linux also checks failure without a provider. Set `MOI_REQUIRE_KEYRING=1` to require a working service. MIT licensed.
