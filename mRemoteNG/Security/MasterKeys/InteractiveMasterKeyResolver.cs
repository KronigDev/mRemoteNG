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
        private readonly Func<string, bool, MasterPasswordAnswer> _prompt;
        private readonly int _iterations;

        public InteractiveMasterKeyResolver()
            : this(RememberedMasterKeyStore.Default, MiscTools.MasterPasswordDialog)
        {
        }

        /// <param name="prompt">(displayName, isNewPassword) → answer, or null when cancelled.</param>
        public InteractiveMasterKeyResolver(RememberedMasterKeyStore store, Func<string, bool, MasterPasswordAnswer> prompt,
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

            for (int attempt = 0; attempt < MaximumAttempts; attempt++)
            {
                MasterPasswordAnswer answer = _prompt(displayName, false);
                if (answer == null) return null;
                if (!envelope.TryUnlock(answer.Password, out MasterKey key)) continue;

                if (answer.Remember)
                    _store.Remember(envelope, key);
                return key;
            }

            return null;
        }

        public (MasterKeyEnvelope Envelope, MasterKey Key)? CreateNew(string displayName)
        {
            while (true)
            {
                MasterPasswordAnswer answer = _prompt(displayName, true);
                if (answer == null) return null;
                if (MasterPasswordPolicy.Validate(answer.Password) != null) continue;

                MasterKeyEnvelope envelope = MasterKeyEnvelope.Create(answer.Password, out MasterKey key, _iterations);
                if (answer.Remember)
                    _store.Remember(envelope, key);
                return (envelope, key);
            }
        }
    }
}
