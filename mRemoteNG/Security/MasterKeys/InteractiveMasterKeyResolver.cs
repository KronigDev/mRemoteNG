using System;
using System.Runtime.Versioning;
using mRemoteNG.Tools;

namespace mRemoteNG.Security.MasterKeys
{
    /// <summary>
    /// Unlocks with a key remembered on this PC if there is one, otherwise asks for the master
    /// password (three tries). Remembers the key when the user ticks "Remember on this PC".
    /// </summary>
    [SupportedOSPlatform("windows")]
    public sealed class InteractiveMasterKeyResolver : IMasterKeyResolver
    {
        public const int MaximumAttempts = 3;

        private readonly RememberedMasterKeyStore _store;
        private readonly Func<string, bool, string, MasterPasswordAnswer> _prompt;
        private readonly int _iterations;

        public InteractiveMasterKeyResolver()
            : this(RememberedMasterKeyStore.Default, (Func<string, bool, string, MasterPasswordAnswer>)MiscTools.MasterPasswordDialog)
        {
        }

        /// <param name="prompt">(displayName, isNewPassword) → answer, or null when cancelled.</param>
        public InteractiveMasterKeyResolver(RememberedMasterKeyStore store, Func<string, bool, MasterPasswordAnswer> prompt,
                                            int iterations = MasterKeyEnvelope.DefaultIterations)
            : this(store, prompt == null ? null : (name, isNew, _) => prompt(name, isNew), iterations)
        {
        }

        /// <param name="prompt">(displayName, isNewPassword, message about the previous attempt or null) → answer, or null when cancelled.</param>
        public InteractiveMasterKeyResolver(RememberedMasterKeyStore store, Func<string, bool, string, MasterPasswordAnswer> prompt,
                                            int iterations = MasterKeyEnvelope.DefaultIterations)
        {
            _store = store ?? throw new ArgumentNullException(nameof(store));
            _prompt = prompt ?? throw new ArgumentNullException(nameof(prompt));
            _iterations = iterations;
        }

        public MasterKey Unlock(MasterKeyEnvelope envelope, string displayName)
        {
            if (_store.TryRecall(envelope, out MasterKey remembered))
                return remembered;

            string error = null;
            for (int attempt = 0; attempt < MaximumAttempts; attempt++)
            {
                MasterPasswordAnswer answer = _prompt(displayName, false, error);
                if (answer == null) return null;
                if (!envelope.TryUnlock(answer.Password, out MasterKey key))
                {
                    error = string.Format(Resources.Language.Language.MasterPasswordWrong, MaximumAttempts - attempt - 1);
                    continue;
                }

                if (answer.Remember)
                    TryRemember(envelope, key);
                return key;
            }

            return null;
        }

        /// <summary>Remembering is a convenience: if it fails (no DPAPI in this session, no folder), the file still opens.</summary>
        private void TryRemember(MasterKeyEnvelope envelope, MasterKey key)
        {
            try
            {
                _store.Remember(envelope, key);
            }
            catch (Exception ex)
            {
                App.Runtime.MessageCollector?.AddMessage(Messages.MessageClass.WarningMsg,
                    $"The master password could not be remembered on this PC: {ex.Message}");
            }
        }

        public (MasterKeyEnvelope Envelope, MasterKey Key)? CreateNew(string displayName)
        {
            string error = null;
            while (true)
            {
                MasterPasswordAnswer answer = _prompt(displayName, true, error);
                if (answer == null) return null;
                error = MasterPasswordPolicy.Validate(answer.Password);
                if (error != null) continue;

                MasterKeyEnvelope envelope = MasterKeyEnvelope.Create(answer.Password, out MasterKey key, _iterations);
                if (answer.Remember)
                    TryRemember(envelope, key);
                return (envelope, key);
            }
        }
    }
}
