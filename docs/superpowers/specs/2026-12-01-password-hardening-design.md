# Password hardening – design

Date: 2026-12-01 · Repo: KronigDev/mRemoteNG (branch `dev`)

## Requirements (from the owner)

1. Stored passwords must never be plaintext and never be decryptable with a key that ships in the code (`"mR3m"`).
2. The same connections file must be usable on several PCs (so DPAPI cannot be what encrypts the file).
3. A master password is **mandatory**; it encrypts the whole connections file (not only password fields).
4. Optional per PC: "remember master password on this PC" – stored with DPAPI (current Windows user), so that PC does not prompt at start.
5. Harden everything else that stores secrets: plaintext spots, SQL storage, command lines, key derivation. "No weaknesses."

## Decisions

### Crypto core
- Key derivation: PBKDF2-HMAC-SHA256, **600 000 iterations**, 16-byte random salt, 32-byte key (`Rfc2898DeriveBytes.Pbkdf2`).
- Cipher: AES-256-GCM (`System.Security.Cryptography.AesGcm`), 12-byte random nonce per value, 16-byte tag, AAD = UTF-8 `"mrng3"`.
- Key is derived **once per file**, not per value.
- Encrypted value format: `v3:` + Base64(nonce ‖ ciphertext ‖ tag).
- Key envelope (stored where the old `Protected` marker was):
  `mrng3$pbkdf2-sha256$<iterations>$<Base64 salt>$<encrypted value of "mRemoteNG master key check">`.
  The verifier proves the password is correct; a new password always gets a new salt.

### Connections file (XML)
- New format `ConfVersion="3.0"`. Root attributes: `Protected` = envelope, `KeyProtection="MasterKey"`, `FullFileEncryption="true"` (always), `EncryptionEngine="AES"`, `BlockCipherMode="GCM"`, `KdfIterations="600000"` (informational).
- Password attributes inside are additionally encrypted with the same key.
- Saving without a master key throws `MasterPasswordRequiredException`; the file on disk is never overwritten in that case.
- Files ≤ 2.9 (default key, legacy password, DPAPI) still load. After loading, a master password is enforced; if the legacy password satisfies the policy it is reused silently, otherwise the user sets a new one. The file is then saved immediately as 3.0.
- Rolling backups and `.vX.Y.bak` format copies in the old format are re-encrypted to 3.0 when they can be read without asking the user (default key, the current legacy password, DPAPI on this PC). Ones that cannot be read are left untouched and listed in the log. No new `.v2.9.bak` copy is written when upgrading to 3.0.
- The DPAPI-protects-the-file option and the "encrypt complete file" checkbox are removed from Options > Security (both are now implied/replaced).
- XML export uses the current master key (same format).

### Master password
- Policy for a new master password: at least 12 characters **and** zxcvbn score ≥ 3.
- Unlock: remembered key on this PC → otherwise prompt (with "Remember on this PC" checkbox), 3 attempts. Cancel or 3 failures: nothing is loaded and nothing is saved.
- Change: File menu "Change master password…" (new salt; old remembered key deleted).
- Turning "Password protect" off on the root node is no longer possible.
- Remembered keys: `%LOCALAPPDATA%\mRemoteNG\RememberedKeys\<keyId>.bin`, DPAPI CurrentUser, entropy `"mRemoteNG remembered master key v3"`, keyId = first 32 hex chars of SHA-256(salt). Options > Security gets "Forget remembered master passwords on this PC".

### SQL storage
- `tblRoot.Protected` holds the envelope (no schema change; column is varchar(4048)). Row password columns use the `v3:` format. Legacy rows load and are rewritten on the next save. `SavePassword` applies to all three password columns.

### Other secrets
- `OptionPasswords` never writes the weak legacy form any more (portable included); if DPAPI is unavailable the value is not stored and a warning is logged.
- Default-connection passwords (`ConDefaultPassword`, `ConDefaultVNCProxyPassword`, `ConDefaultRDGatewayPassword`, `ConDefaultRDGatewayAccessToken`) are stored DPAPI-protected.
- Registry policy passwords accept `dpapi-machine:` + Base64 (DPAPI LocalMachine, entropy `"mRemoteNG policy password"`); the legacy form is still read with a warning. Fix: the update-proxy policy value is no longer written to user.config in plaintext.
- AWS secret key in HKCU is stored DPAPI-protected.
- `EncryptionKeyDerivationIterations` default and minimum → 600 000 (profile store; iterations are stored per row, so existing data still opens).
- CSV export: "include passwords" off by default; turning it on shows a plaintext warning.
- PowerShell protocol: the password goes on the command line only as a DPAPI-protected SecureString string (`ConvertFrom-SecureString` format), never in clear.
- External tools: new per-tool option "Pass password in environment variable `MRNG_PASSWORD`"; using `%PASSWORD%` shows a warning in the editor.
- Temporary PuTTY private keys are written to `%LOCALAPPDATA%\mRemoteNG\Temp` with an ACL for the current user only; leftovers are deleted at startup.
