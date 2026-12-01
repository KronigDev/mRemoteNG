# Password Hardening Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development (recommended) or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** No stored secret in mRemoteNG is plaintext or decryptable with a key from the code; the connections file is fully encrypted under a mandatory, portable master password that each PC may optionally remember via DPAPI.

**Architecture:** A new `mRemoteNG.Security.MasterKey` namespace derives one AES-256-GCM key per file from the master password (PBKDF2-SHA256, 600k) and exposes it through an `ICryptographyProvider` adapter, so existing XML/SQL serializers keep their shape. Format 3.0 of the connections file stores a key envelope in the root `Protected` attribute; older formats load through the existing code and are migrated. The remaining secret stores (settings, registry, AWS, command lines, temp files) get targeted fixes.

**Tech Stack:** C# / .NET 11 WinForms, NUnit 3 + NSubstitute, `System.Security.Cryptography` (AesGcm, Rfc2898DeriveBytes, ProtectedData).

**Spec:** `docs/superpowers/specs/2026-12-01-password-hardening-design.md`

## Global Constraints

- Every number, string and format in the spec's "Decisions" section is binding (600 000 iterations, `v3:` prefix, envelope layout, AAD `"mrng3"`, verifier text `"mRemoteNG master key check"`, policy ≥ 12 chars and zxcvbn score ≥ 3, DPAPI entropies, file locations).
- Never write a secret in the legacy form (`LegacyRijndaelCryptographyProvider` / `"mR3m"`). Reading legacy data stays possible for migration only.
- Keep line endings and BOM of every file you edit (most `.cs` files are UTF-8 with BOM; check with `file <path>`).
- New user-visible strings go into `mRemoteNG/Language/Language.resx` (+ `Language.Designer.cs` property), English only.
- Build (from repo root, Git Bash):
  ```bash
  export PATH="/c/Program Files/dotnet:$PATH:$HOME/.dotnet/tools"
  t4 mRemoteNG/Properties/AssemblyInfo.tt -P platformType=x64 -r:"mRemoteNG/libs/Microsoft.VisualStudio.Interop.dll"
  export MSBuildSDKsPath="C:\\Program Files\\dotnet\\sdk\\11.0.100\\Sdks" DOTNET_MSBUILD_SDK_RESOLVER_CLI_DIR="C:\\Program Files\\dotnet" DOTNET_ROOT="C:\\Program Files\\dotnet"
  "/c/Program Files (x86)/Microsoft Visual Studio/18/BuildTools/MSBuild/Current/Bin/MSBuild.exe" mRemoteNGTests/mRemoteNGTests.csproj -p:Configuration=Release -p:Platform=x64 -p:MSBuildEnableWorkloadResolver=false -v:minimal -nologo
  ```
  Test: `dotnet test mRemoteNGTests/mRemoteNGTests.csproj --no-build --no-restore -c Release -p:Platform=x64 --filter "FullyQualifiedName~<Name>"`.
  Before every commit: `git checkout -- mRemoteNG/Properties/AssemblyInfo.cs` (T4 output is not committed).
- Tests that derive keys use `iterations: 1000` to stay fast; production code always uses `MasterKeyEnvelope.DefaultIterations`.
- Commit messages end with `Co-Authored-By: Claude Opus 5.5 <noreply@anthropic.com>`.

## Review Focus

1. **Remembered key is stale** (file's master password was changed on another PC → new salt): must fall back to the prompt, not throw. → test in Task 2 and Task 5.
2. **Cancel / 3 wrong passwords at startup**: nothing loaded, and no save may ever overwrite the file with an empty or default-key document. → tests in Task 4 (saver refuses) and Task 5 (deserializer returns null).
3. **Portable build on another PC**: DPAPI-protected option values are unreadable there → read as empty with a warning, no exception. → test in Task 8.
4. **Legacy file whose password fails the new policy**: must ask for a new master password; must not silently keep the weak password. → test in Task 6.
5. **Background save without a key** (`SaveConnectionsAsync` thread): reported via MessageCollector, file untouched, no crash. → test in Task 4.

---

### Task 1: Master key core (envelope, key, provider adapter)

**Files:**
- Create: `mRemoteNG/Security/MasterKey/MasterKey.cs`, `mRemoteNG/Security/MasterKey/MasterKeyEnvelope.cs`, `mRemoteNG/Security/MasterKey/MasterKeyCryptographyProvider.cs`
- Test: `mRemoteNGTests/Security/MasterKey/MasterKeyTests.cs`

**Interfaces:**
- Produces:
  - `sealed class MasterKey : IDisposable` — `internal MasterKey(byte[] key32)`; `string Encrypt(string plainText)` → `"v3:"+Base64(nonce‖ct‖tag)` (empty in → empty out); `string Decrypt(string cipherText)` throws `EncryptionException` on bad prefix/Base64/tag; `byte[] ExportKeyBytes()` (copy); `Dispose()` zeroes the key; `static bool IsV3(string value)`.
  - `sealed class MasterKeyEnvelope` — `const int DefaultIterations = 600_000`; `const int MinimumIterations = 1000`; `int Iterations`; `byte[] Salt`; `string KeyId` (first 32 lowercase hex chars of SHA-256(Salt)); `static MasterKeyEnvelope Create(string password, out MasterKey key, int iterations = DefaultIterations)`; `static bool TryParse(string value, out MasterKeyEnvelope envelope)`; `static bool IsEnvelope(string value)` (prefix `mrng3$`); `bool TryUnlock(string password, out MasterKey key)`; `bool TryUnlock(byte[] keyBytes, out MasterKey key)`; `override string ToString()` (exact spec layout).
  - `sealed class MasterKeyCryptographyProvider : ICryptographyProvider` — ctor `(MasterKey key, MasterKeyEnvelope envelope)`; `Encrypt(plain, _)`/`Decrypt(cipher, _)` ignore the SecureString and use the key; `CipherEngine = AES`, `CipherMode = GCM`, `KeyDerivationIterations` returns `envelope.Iterations` (setter ignored), `BlockSizeInBytes = 16`; `MasterKey Key`, `MasterKeyEnvelope Envelope`.

- [ ] **Step 1: Write failing tests** in `MasterKeyTests`:
  - `EncryptDecryptRoundTrip`: `Create("correct horse battery staple", out var k, 1000)`; `k.Decrypt(k.Encrypt("pässwört€"))` == `"pässwört€"`; `k.Encrypt("x")` starts with `"v3:"`.
  - `SamePlaintextGivesDifferentCiphertext`: two `Encrypt("a")` differ.
  - `EnvelopeRoundTripsThroughString`: `TryParse(env.ToString(), out var p)` true; `p.Iterations==1000`; `p.Salt` equals; `p.TryUnlock("correct horse battery staple", out var k2)` true and `k2.Decrypt(k.Encrypt("s"))=="s"`.
  - `WrongPasswordDoesNotUnlock`: `TryUnlock("wrong", out _)` false.
  - `EnvelopeFormat`: `env.ToString()` matches `^mrng3\$pbkdf2-sha256\$1000\$[A-Za-z0-9+/=]+\$v3:[A-Za-z0-9+/=]+$`.
  - `NewEnvelopeHasNewSalt`: two `Create` with same password → different `Salt` and `KeyId`.
  - `TamperedCiphertextThrows`: flip one char in the Base64 body → `Decrypt` throws `EncryptionException`.
  - `TryParseRejectsGarbage`: `"ThisIsNotProtected"`, `"mrng3$pbkdf2-sha1$1000$x$y"`, `"mrng3$pbkdf2-sha256$10$..."` (below minimum) → false.
  - `ProviderAdapterUsesMasterKey`: `new MasterKeyCryptographyProvider(k, env).Decrypt(k.Encrypt("p"), null)` == `"p"`; `.KeyDerivationIterations == 1000`.
  - `TryUnlockWithKeyBytes`: `env.TryUnlock(k.ExportKeyBytes(), out _)` true; with 32 random bytes false.
- [ ] **Step 2: Build and run** `--filter FullyQualifiedName~MasterKeyTests` → compile failure (types missing).
- [ ] **Step 3: Implement** the three classes. PBKDF2 via `Rfc2898DeriveBytes.Pbkdf2(password, salt, iterations, HashAlgorithmName.SHA256, 32)` (password as UTF-8). `AesGcm` with tag size 16, AAD `"mrng3"`. Verifier = `key.Encrypt("mRemoteNG master key check")`; `TryUnlock` derives, decrypts verifier in try/catch, compares with `CryptographicOperations.FixedTimeEquals` on UTF-8 bytes.
- [ ] **Step 4: Run tests** → all PASS.
- [ ] **Step 5: Commit** `feat(security): AES-256-GCM master key with PBKDF2-SHA256 envelope`.

### Task 2: Remembered master keys (DPAPI per PC)

**Files:**
- Create: `mRemoteNG/Security/MasterKey/RememberedMasterKeyStore.cs`
- Test: `mRemoteNGTests/Security/MasterKey/RememberedMasterKeyStoreTests.cs`

**Interfaces:**
- Consumes: `MasterKey`, `MasterKeyEnvelope` (Task 1).
- Produces: `sealed class RememberedMasterKeyStore` — `RememberedMasterKeyStore()` (directory `%LOCALAPPDATA%\mRemoteNG\RememberedKeys`), `RememberedMasterKeyStore(string directory)`; `void Remember(MasterKeyEnvelope envelope, MasterKey key)`; `bool TryRecall(MasterKeyEnvelope envelope, out MasterKey key)`; `void Forget(MasterKeyEnvelope envelope)`; `int ForgetAll()`; `static RememberedMasterKeyStore Default { get; }`.

- [ ] **Step 1: Failing tests** (temp directory per test, deleted in TearDown):
  - `RememberThenRecall`: recall returns a key that decrypts data from the original key.
  - `RecallUnknownReturnsFalse`.
  - `StaleEntryAfterPasswordChange`: remember for env1; a new envelope env2 (new salt) → `TryRecall(env2)` false. Also write env1's file content into env2's file name → `TryRecall(env2)` false and the file is deleted (key does not unlock env2's verifier).
  - `CorruptFileReturnsFalse`: write random bytes to `<keyId>.bin` → false, no exception, file deleted.
  - `StoredFileIsNotRawKey`: file bytes do not contain `key.ExportKeyBytes()` as a subsequence.
  - `ForgetAllRemovesFiles` returns count 2 after remembering two envelopes.
- [ ] **Step 2: Run** → compile failure.
- [ ] **Step 3: Implement**: file `<KeyId>.bin` = `ProtectedData.Protect(keyBytes, UTF8("mRemoteNG remembered master key v3"), CurrentUser)`; `TryRecall` unprotects and validates with `envelope.TryUnlock(byte[])`; any `CryptographicException`/`IOException` → delete file (best effort) and return false. Create directory on `Remember`.
- [ ] **Step 4: Run tests** → PASS.
- [ ] **Step 5: Commit** `feat(security): remember master key per PC with DPAPI`.

### Task 3: Master password policy, dialog and resolver

**Files:**
- Create: `mRemoteNG/Security/MasterKey/MasterPasswordPolicy.cs`, `mRemoteNG/Security/MasterKey/IMasterKeyResolver.cs`, `mRemoteNG/Security/MasterKey/InteractiveMasterKeyResolver.cs`, `mRemoteNG/Security/MasterKey/MasterPasswordRequiredException.cs`
- Modify: `mRemoteNG/UI/Forms/FrmPassword.cs` (+ Designer), `mRemoteNG/Tools/MiscTools.cs`, `mRemoteNG/Language/Language.resx` + `Language.Designer.cs`
- Test: `mRemoteNGTests/Security/MasterKey/MasterPasswordPolicyTests.cs`, `mRemoteNGTests/Security/MasterKey/InteractiveMasterKeyResolverTests.cs`

**Interfaces:**
- Consumes: Tasks 1–2; `PasswordStrengthMeter.Evaluate(string)` (`Security/PasswordCreation/PasswordStrengthMeter.cs`, `.Score` 0–4).
- Produces:
  - `static class MasterPasswordPolicy` — `const int MinimumLength = 12`; `const int MinimumScore = 3`; `string? Validate(string password)` (null = OK, else localized reason).
  - `sealed record MasterPasswordAnswer(string Password, bool Remember)`.
  - `interface IMasterKeyResolver { MasterKey? Unlock(MasterKeyEnvelope envelope, string displayName); (MasterKeyEnvelope Envelope, MasterKey Key)? CreateNew(string displayName); }`
  - `sealed class InteractiveMasterKeyResolver : IMasterKeyResolver` — ctor `(RememberedMasterKeyStore store, Func<string, bool, MasterPasswordAnswer?> prompt)` where `prompt(displayName, isNew)`; parameterless ctor uses `RememberedMasterKeyStore.Default` and `MiscTools.MasterPasswordDialog`. `Unlock`: recall → else up to 3 prompts → on success remember if requested. `CreateNew`: prompt (isNew=true) until policy passes or cancel; creates envelope with `DefaultIterations`; remembers if requested.
  - `class MasterPasswordRequiredException : Exception`.
  - `MiscTools.MasterPasswordDialog(string displayName, bool isNew) : MasterPasswordAnswer?` — `FrmPassword` gets a "Remember on this PC" checkbox (`chkRemember`, unchecked by default) shown only in master mode, and in new-master mode OK is refused with the `MasterPasswordPolicy.Validate` message.
- [ ] **Step 1: Failing tests**:
  - Policy: `"short"` → not null; `"aaaaaaaaaaaa"` (12, weak) → not null; `"Tr0ub4dour&3-Kiwi-Lantern"` → null.
  - Resolver `UnlockUsesRememberedKeyWithoutPrompt` (prompt delegate fails the test if called).
  - `UnlockPromptsThreeTimesThenGivesUp`: prompt returns wrong password each time → `null`, prompt called exactly 3 times.
  - `UnlockRemembersWhenAsked`: prompt returns `(correct, true)` → store `TryRecall` true afterwards.
  - `UnlockCancelReturnsNull`: prompt returns null → `null` after 1 call.
  - `CreateNewRejectsWeakThenAcceptsStrong`: prompt returns weak, then strong → envelope unlockable with the strong one; prompt called 2 times.
  - (Resolver tests construct envelopes with `iterations: 1000`; `CreateNew` gets an internal ctor parameter `int iterations` defaulting to `DefaultIterations` so tests can pass 1000.)
- [ ] **Step 2: Run** → compile failure.
- [ ] **Step 3: Implement** classes and dialog changes. Strings: `MasterPasswordRememberOnThisPc` = "Remember on this PC", `MasterPasswordTooShort` = "The master password must be at least 12 characters long.", `MasterPasswordTooWeak` = "This master password is too easy to guess. Use a longer passphrase.".
- [ ] **Step 4: Run tests** → PASS (also existing `FrmPassword` tests).
- [ ] **Step 5: Commit** `feat(security): master password policy, remember-on-this-PC dialog and resolver`.

### Task 4: Connections file format 3.0 – writing

**Files:**
- Modify: `mRemoteNG/Tree/Root/RootNodeInfo.cs` (add `[Browsable(false)] MasterKeyCryptographyProvider? MasterKeyProvider { get; set; }`), `mRemoteNG/Config/Serializers/ConnectionSerializers/Xml/XmlRootNodeSerializer.cs`, `.../Xml/XmlConnectionSerializerFactory.cs`, `.../Xml/XmlConnectionsDeserializer.cs` (`MaxSupportedConfVersion = 3.0`), `mRemoteNG/Config/Connections/XmlConnectionsSaver.cs`, `mRemoteNG/Config/Connections/ConnectionsFileFormatCopy.cs`, `mRemoteNG/Security/Factories/ConnectionsFileCryptoProviderFactory.cs`, `mRemoteNG/App/Export.cs`
- Create: `.../Xml/XmlConnectionNodeSerializer30.cs` (inherits `XmlConnectionNodeSerializer29`, `Version = new Version(3, 0)`), `mRemoteNG/Schemas/mremoteng_confcons_v3_0.xsd` (copy of v2_9 plus optional `KeyProtection` attribute on the root); register the xsd wherever v2_9 is registered (grep `confcons_v2_9`).
- Test: `mRemoteNGTests/Config/Serializers/ConnectionSerializers/Xml/XmlConnectionsMasterKeyTests.cs`

**Interfaces:**
- Consumes: Task 1, Task 3 (`MasterPasswordRequiredException`).
- Produces: `ConnectionsFileCryptoProviderFactory.Build(RootNodeInfo root) : MasterKeyCryptographyProvider` (throws `MasterPasswordRequiredException` when `root.MasterKeyProvider` is null); the old parameterless `Build()` and the `UseDpapiProtection` branch are removed. `XmlConnectionSerializerFactory.Build(MasterKeyCryptographyProvider provider, ConnectionTreeModel model, SaveFilter? filter)` always sets `UseFullEncryption = true` and uses `XmlConnectionNodeSerializer30`.
- [ ] **Step 1: Failing tests**:
  - `SavedFileIsVersion30AndFullyEncrypted`: build a tree with one connection (`Password="s3cret!"`, `Hostname="srv01"`), root with a provider from `Create(..., 1000)`; serialize; root element has `ConfVersion="3.0"`, `KeyProtection="MasterKey"`, `FullFileEncryption="true"`, `Protected` passes `MasterKeyEnvelope.TryParse`; document text contains neither `srv01` nor `s3cret!`.
  - `SavedFileCannotBeOpenedWithDefaultKey`: `new LegacyRijndaelCryptographyProvider()` and `AeadCryptographyProvider` with `"mR3m"` both fail to decrypt the root inner text.
  - `SaverRefusesWithoutMasterKey`: `XmlConnectionsSaver.Save` with `MasterKeyProvider = null` throws `MasterPasswordRequiredException`; a pre-existing file at the path is byte-identical afterwards.
  - `BackgroundSaveWithoutKeyIsReported` (Review Focus 5): `ConnectionsService.SaveConnections(...)` with a root without key → no exception escapes, the file is unchanged, `MessageCollector` received an error message.
  - `NoFormatCopyWhenUpgradingTo30`: an existing 2.9 file at the path → after saving 3.0 no `*.v2.9.bak` exists.
- [ ] **Step 2: Run** → FAIL.
- [ ] **Step 3: Implement.** `XmlRootNodeSerializer` writes `Protected = provider.Envelope.ToString()` and `KeyProtection="MasterKey"` when given a `MasterKeyCryptographyProvider`. `ConnectionsFileFormatCopy.KeepIfUpgrading` returns null when the new version ≥ 3.0. `Export.cs` XML export uses `ConnectionsFileCryptoProviderFactory.Build(root)`. Remove `UseDpapiProtection` / `EncryptCompleteConnectionsFile` reads from the save path.
- [ ] **Step 4: Run** new tests plus `XmlConnectionsSerializerTests`, `XmlRootNodeSerializerTests`, `XmlConnectionsDocumentCompilerTests`, `ValidateXmlSchemas`; update expectations in those tests that asserted the old default-key behaviour (they must now build a root with a master key).
- [ ] **Step 5: Commit** `feat(connections): format 3.0, whole file encrypted under the master key`.

### Task 5: Connections file format 3.0 – reading

**Files:**
- Modify: `.../Xml/XmlConnectionsDeserializer.cs`, `mRemoteNG/Config/Serializers/XmlConnectionsDecryptor.cs`, `mRemoteNG/Config/Connections/XmlConnectionsLoader.cs`
- Test: extend `XmlConnectionsMasterKeyTests.cs`

**Interfaces:**
- Consumes: Tasks 1–4.
- Produces: `XmlConnectionsDeserializer` gets property `IMasterKeyResolver MasterKeyResolver { get; set; }` (default `new InteractiveMasterKeyResolver()`), and `string DisplayName` used for prompts. For `ConfVersion >= 3.0` and `KeyProtection="MasterKey"`: parse `Protected` envelope → `MasterKeyResolver.Unlock` → null ⇒ `Deserialize` returns null; otherwise decrypt with a `MasterKeyCryptographyProvider` and set `RootNodeInfo.MasterKeyProvider` and `Password = true`. `XmlConnectionsLoader` sets `DisplayName = Path.GetFileName(path)`.
- [ ] **Step 1: Failing tests** (fake `IMasterKeyResolver` via NSubstitute):
  - `RoundTripThroughFile`: serialize (Task 4) → deserialize with resolver returning the key → connection `Hostname=="srv01"`, `Password=="s3cret!"`, root `MasterKeyProvider` not null.
  - `ResolverReturnsNullGivesNull` (Review Focus 2).
  - `TamperedEnvelopeGivesError`: `Protected="mrng3$garbage"` → `Deserialize` throws or returns null, never returns a tree.
  - `StaleRememberedKeyFallsBackToPrompt` (Review Focus 1): real `InteractiveMasterKeyResolver` with a temp store containing a key for an old envelope and a prompt returning the right password → tree loaded, prompt called once.
  - `LegacyFilesStillLoad`: existing tests in `XmlConnectionsDeserializerTests` and `XmlConnectionsDpapiRoundTripTests` (reading part) still pass unchanged; loaded legacy roots have `MasterKeyProvider == null`.
- [ ] **Step 2: Run** → FAIL.
- [ ] **Step 3: Implement** the 3.0 branch before the legacy branches in `Deserialize`/`CreateDecryptor`; skip `LegacyFullFileDecrypt` for 3.0 documents (they are XML).
- [ ] **Step 4: Run** all `FullyQualifiedName~Xml` tests → PASS.
- [ ] **Step 5: Commit** `feat(connections): open format 3.0 with remembered key or master password prompt`.

### Task 6: Mandatory master password, migration and backups

**Files:**
- Create: `mRemoteNG/Security/MasterKey/MasterPasswordEnforcer.cs`, `mRemoteNG/Config/Connections/LegacyBackupReEncryptor.cs`
- Modify: `mRemoteNG/Connection/ConnectionsService.cs` (`LoadConnections`, `NewConnectionsFile`), `mRemoteNG/UI/Controls/ConnectionInfoPropertyGrid/ConnectionInfoPropertyGrid.cs` (`UpdateRootInfoNode`: switching off is refused with message `MasterPasswordCannotBeRemoved` = "A master password is required. Use File > Change master password… to change it."), File menu (find with `grep -rn "mMenFileSaveAs" mRemoteNG/UI/Menu`): new item "Change master password…", Language strings.
- Test: `mRemoteNGTests/Security/MasterKey/MasterPasswordEnforcerTests.cs`, `mRemoteNGTests/Config/Connections/LegacyBackupReEncryptorTests.cs`

**Interfaces:**
- Consumes: Tasks 1–5.
- Produces:
  - `sealed class MasterPasswordEnforcer` — ctor `(IMasterKeyResolver resolver, RememberedMasterKeyStore store)`; `bool EnsureMasterKey(RootNodeInfo root, string displayName)`: already has key → true; legacy `root.Password && MasterPasswordPolicy.Validate(root.PasswordString) == null` → create envelope from that password, no prompt, true; else `resolver.CreateNew(displayName)` → set provider and `root.Password = true`, true; cancel → false. `bool ChangeMasterPassword(RootNodeInfo root, string displayName)`: `CreateNew`, forget the old envelope in the store, set new provider.
  - `static class LegacyBackupReEncryptor` — `IReadOnlyList<string> ReEncrypt(string connectionFilePath, MasterKeyCryptographyProvider provider, string? legacyPassword)`: for every file in the same directory named `<file>.*` except the file itself whose `ConfVersion` < 3.0, deserialize non-interactively (resolver/requestor that only offers `legacyPassword`), serialize as 3.0 with `provider`, write atomically (temp file + `File.Replace`); returns the paths it could **not** re-encrypt.
  - In `ConnectionsService.LoadConnections` (XML and SQL): after a successful load call `EnsureMasterKey`; if it returns true and the loaded file was < 3.0 (or SQL legacy), save immediately and, for XML, run `LegacyBackupReEncryptor` and log the returned paths as warnings. If it returns false, show `MasterPasswordNotSet` ("Connections cannot be saved until a master password is set.").
  - `NewConnectionsFile` calls `EnsureMasterKey` before the first save; cancel aborts creating the file.
- [ ] **Step 1: Failing tests**:
  - Enforcer `LegacyStrongPasswordIsReused` (no prompt; resulting envelope unlocks with that password).
  - `LegacyWeakPasswordAsksForNew` (Review Focus 4): root password `"abc"` → `CreateNew` called once; resulting key does **not** unlock with `"abc"`.
  - `DefaultKeyFileAsksForNew`; `CancelReturnsFalseAndLeavesRootWithoutKey`.
  - `ChangeMasterPasswordForgetsOldRememberedKey`.
  - Re-encryptor (temp dir): a 2.9 backup saved with the default key → becomes 3.0 and opens with the provider's key; a 2.9 backup protected with an unknown password → untouched (same bytes) and returned in the list; the current file itself is not touched; a `.v2.9.bak` copy is handled like a backup.
- [ ] **Step 2: Run** → FAIL.
- [ ] **Step 3: Implement**; reuse `XmlConnectionsDeserializer` with `AuthenticationRequestor = () => legacyPassword` once (then `Optional.Empty`) and DPAPI files read via the existing DPAPI branch.
- [ ] **Step 4: Run** new tests + `ConnectionsService`/`ConnectionInfoPropertyGrid` tests → PASS.
- [ ] **Step 5: Commit** `feat(security): mandatory master password with migration of old files and backups`.

### Task 7: SQL storage on the master key

**Files:**
- Modify: `mRemoteNG/Config/Connections/SqlConnectionsSaver.cs` (lines ~115–175), `mRemoteNG/Config/Connections/SqlConnectionsLoader.cs`, `mRemoteNG/Config/Serializers/ConnectionSerializers/Sql/DataTableSerializer.cs` (~538–649), `.../Sql/DataTableDeserializer.cs` (~260), `.../Sql/SqlDatabaseMetaDataRetriever.cs` (root insert ~74–105)
- Test: `mRemoteNGTests/Config/Serializers/ConnectionSerializers/Sql/DataTableMasterKeyTests.cs`

**Interfaces:**
- Consumes: Tasks 1, 3, 6.
- Produces: `tblRoot.Protected` = envelope string. Loader: `MasterKeyEnvelope.IsEnvelope(metaData.Protected)` → `IMasterKeyResolver.Unlock(env, Language.SQLServer)` → `DataTableDeserializer(new MasterKeyCryptographyProvider(...), null)` and root gets the provider; otherwise legacy path as today (root `MasterKeyProvider` null → Task 6 enforcer runs and saves). Saver: requires `root.MasterKeyProvider` (else `MasterPasswordRequiredException`), writes envelope to `tblRoot.Protected`, encrypts rows with it, applies `SaveFilter.SavePassword` to `Password`, `RDGatewayPassword` and `VNCProxyPassword`. Change-detection in `DataTableSerializer` compares **decrypted** existing values (decrypt failure ⇒ changed) instead of re-encrypting.
- [ ] **Step 1: Failing tests**: `RowsRoundTripWithMasterKey` (DataTableSerializer → DataTableDeserializer, all three passwords equal, raw cells start with `v3:` and contain no plaintext); `UnchangedRowIsNotRewritten` (serialize twice → second pass marks no row modified); `SavePasswordFalseClearsAllThree`; `LegacyCellsStillDeserialize` (cells made with `LegacyRijndaelCryptographyProvider` + `"mR3m"` read through the legacy loader path).
- [ ] **Step 2: Run** → FAIL.
- [ ] **Step 3: Implement.**
- [ ] **Step 4: Run** `FullyQualifiedName~Sql` → PASS.
- [ ] **Step 5: Commit** `feat(sql): encrypt SQL connection storage with the master key`.

### Task 8: Secrets in settings, registry policy and Options > Security

**Files:**
- Modify: `mRemoteNG/Security/OptionPasswords.cs`, `mRemoteNG/Connection/DefaultConnectionInfo.cs` (`LoadFrom`/`SaveTo`), `mRemoteNG/Config/Settings/Registry/OptRegistryUpdatesPage.cs:~221-233`, `OptRegistryCredentialsPage.cs:~139-157`, `OptRegistrySqlServerPage.cs:~127-145`, `mRemoteNG/Properties/OptionsSecurityPage.settings` + `.Designer.cs` + `App.config` (`EncryptionKeyDerivationIterations` → 600000), `mRemoteNG/UI/Forms/OptionsPages/SecurityPage.cs` + Designer (remove DPAPI and full-file checkboxes, iterations numeric minimum 600000, add button "Forget remembered master passwords on this PC" → `RememberedMasterKeyStore.Default.ForgetAll()` and a message with the count), Language strings.
- Test: `mRemoteNGTests/Security/OptionPasswordsTests.cs`, `mRemoteNGTests/Connection/DefaultConnectionInfoTests.cs`

**Interfaces:**
- Produces: `OptionPasswords.Protect(string)` — DPAPI always (portable too); DPAPI failure ⇒ returns `""` and logs `WarningMsg` "… could not be protected and was not saved". `OptionPasswords.UnprotectPolicyValue(string stored)` — `dpapi-machine:` prefix ⇒ `ProtectedData.Unprotect(..., UTF8("mRemoteNG policy password"), LocalMachine)`; otherwise legacy decrypt + `WarningMsg` recommending the DPAPI form. `OptionPasswords.ProtectStoredPasswords` also migrates the four `ConDefault*` password settings. `DefaultConnectionInfo` protects/unprotects exactly `Password`, `VNCProxyPassword`, `RDGatewayPassword`, `RDGatewayAccessToken`; an unprefixed stored value is taken as legacy plaintext and re-protected on the next `SaveTo`.
- [ ] **Step 1: Failing tests**: `PortableAlsoUsesDpapi` (`Protect(x, portable: true)` starts with `"dpapi:"`); `ValueFromOtherUserReadsEmpty` (Review Focus 3: a `"dpapi:"` value with random bytes → `Unprotect` returns `""`, no throw); `PolicyValueMachineScopeRoundTrip`; `DefaultConnectionPasswordsAreProtectedInSettings` (after `SaveTo(settings)` `ConDefaultPassword` starts with `"dpapi:"` and `LoadFrom` restores the clear text); `LegacyPlainDefaultPasswordIsReadAndReprotected`; `UpdateProxyPolicyDoesNotStorePlaintext`.
- [ ] **Step 2: Run** → FAIL.
- [ ] **Step 3: Implement.** Document the policy format in `mRemoteNGDocumentation` (registry settings page): PowerShell one-liner
  `[Convert]::ToBase64String([Security.Cryptography.ProtectedData]::Protect([Text.Encoding]::UTF8.GetBytes('<pw>'),[Text.Encoding]::UTF8.GetBytes('mRemoteNG policy password'),'LocalMachine'))`, value = `dpapi-machine:` + output.
- [ ] **Step 4: Run** `FullyQualifiedName~OptionPasswords|FullyQualifiedName~DefaultConnection|FullyQualifiedName~Registry|FullyQualifiedName~SecurityPage` → PASS.
- [ ] **Step 5: Commit** `fix(security): no plaintext or default-key secrets in settings and registry policies`.

### Task 9: AWS secret key in the registry

**Files:**
- Modify: `ExternalConnectors/AWS/EC2FetchDataService.cs` (~105–115 write, matching read), `ExternalConnectors/ExternalConnectors.csproj` (add `System.Security.Cryptography.ProtectedData` package reference via `Directory.Packages.props` if not already referenced)
- Create: `ExternalConnectors/AWS/AwsSecretProtector.cs`
- Test: `mRemoteNGTests/ExternalConnectors/AwsSecretProtectorTests.cs` (if `mRemoteNGTests` does not reference `ExternalConnectors`, add the ProjectReference)

**Interfaces:**
- Produces: `public static class AwsSecretProtector { string Protect(string secret); string Unprotect(string stored); }` — `dpapi:` + DPAPI CurrentUser, entropy `"mRemoteNG AWS secret"`; unprefixed = legacy plaintext (returned as is; the caller re-saves it protected).
- [ ] **Step 1: Failing tests**: round trip; protected value ≠ secret and starts with `dpapi:`; legacy plaintext passes through `Unprotect`.
- [ ] **Step 2: Run** → FAIL. **Step 3: Implement** and use it for `Key` (secret) and `KeyID`; after reading a legacy value, write it back protected. **Step 4: Run** → PASS.
- [ ] **Step 5: Commit** `fix(aws): protect stored AWS credentials with DPAPI`.

### Task 10: Exports, command lines and temporary key files

**Files:**
- Modify: `mRemoteNG/UI/Forms/FrmExport.cs` (~143: include-password default false; when checked while format is CSV show warning `CsvExportPasswordWarning` = "CSV files store passwords as plain text. Anyone who gets the file can read them. Continue?", No ⇒ uncheck), `mRemoteNG/Connection/Protocol/PowerShell/Connection.Protocol.PowerShell.cs` (~69–91, ~191), `mRemoteNG/Tools/ExternalTool.cs` (~178), `mRemoteNG/Tools/ExternalToolArgumentParser.cs`, External Tools editor window (find with `grep -rln "class ExternalToolsWindow" mRemoteNG/UI`), `mRemoteNG/Config/Serializers/MiscSerializers/ExternalToolsXmlSerializer*` (persist new flag; grep `ExternalTool` serializer), `mRemoteNG/Connection/Protocol/PuttyBase.cs` (~151–168), startup cleanup in `mRemoteNG/App/Startup.cs`.
- Create: `mRemoteNG/Tools/SecureTempFiles.cs`
- Test: `mRemoteNGTests/Connection/Protocol/PowerShellArgumentsTests.cs`, `mRemoteNGTests/Tools/ExternalToolPasswordTests.cs`, `mRemoteNGTests/Tools/SecureTempFilesTests.cs`, `mRemoteNGTests/UI/Forms/FrmExportTests.cs` (if present; else add).

**Interfaces:**
- Produces:
  - `internal static string ProtocolPowerShell.BuildArguments(string hostname, string username, string password, int loginAttempts)` — password passed as `-Password '<hex>'` where hex = `Convert.ToHexString(ProtectedData.Protect(Encoding.Unicode.GetBytes(password), null, CurrentUser)).ToLowerInvariant()`; the script uses `ConvertTo-SecureString $Password -ErrorAction Stop` (no `-AsPlainText`). Hostname/username single quotes are doubled (`'` → `''`).
  - `ExternalTool.PasswordInEnvironment : bool` (default false; persisted); when true the child gets env var `MRNG_PASSWORD`; `ExternalToolArgumentParser` unchanged except a public `static bool UsesPasswordVariable(string arguments)`; the editor shows a warning label when it returns true.
  - `static class SecureTempFiles { string Directory { get; } string CreateFile(string extension, byte[] content); int DeleteLeftovers(); }` — directory `%LOCALAPPDATA%\mRemoteNG\Temp`, ACL: owner = current user, inheritance disabled, single FullControl ACE for the current user SID; files named with a random GUID.
- [ ] **Step 1: Failing tests**: `ArgumentsContainNoPlainPassword` (password `"P@ss'word"` not in the result; result contains 2×(len UTF-16) hex chars after `-Password '`); `HexDecryptsBackToPassword` via `ProtectedData.Unprotect`; `QuotesInHostnameAreEscaped`; `UsesPasswordVariableDetectsCaseInsensitive`; `EnvironmentOptionSetsVariable` (start info built by a new `internal ProcessStartInfo ExternalTool.BuildStartInfo(ConnectionInfo)` contains `MRNG_PASSWORD` when the flag is on and not otherwise); `TempDirectoryAclAllowsOnlyCurrentUser`; `DeleteLeftoversRemovesFiles`; `CsvPasswordsOffByDefault`.
- [ ] **Step 2: Run** → FAIL. **Step 3: Implement**; PuTTY temp keys use `SecureTempFiles.CreateFile(".ppk", ...)`; `Startup` calls `SecureTempFiles.DeleteLeftovers()`. **Step 4: Run** → PASS.
- [ ] **Step 5: Commit** `fix(security): keep passwords off command lines, CSV warning, private temp key files`.

### Task 11: Changelog, docs, full verification

**Files:**
- Modify: `CHANGELOG.md` (under `## [1.78.2]`: `### Security` section listing each change in user terms; note that files are saved in format 3.0 which older versions cannot open), `mRemoteNGDocumentation` page about master password (find the existing one with `grep -rli "master password\|password protect" mRemoteNGDocumentation`).
- [ ] **Step 1:** Full local build + `dotnet test` (all tests) → `Fehler: 0` / `Failed: 0`.
- [ ] **Step 2:** `grep -rn "LegacyRijndaelCryptographyProvider()" mRemoteNG --include=*.cs` → every hit is in a read/migration path (no `.Encrypt(` on it outside tests).
- [ ] **Step 3:** Manual smoke test is impossible headless; instead run the new round-trip tests once with `MasterKeyEnvelope.DefaultIterations` (temporary local change, not committed) and confirm a 3.0 load takes < 2 s.
- [ ] **Step 4:** Commit `docs: security changes in changelog and documentation`, push `dev`, wait for CI green.
