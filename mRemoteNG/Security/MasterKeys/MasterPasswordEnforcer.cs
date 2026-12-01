using System;
using System.Runtime.Versioning;
using mRemoteNG.Tree.Root;

namespace mRemoteNG.Security.MasterKeys
{
    /// <summary>
    /// Makes sure a connections root has a master key before anything is saved. A file from an older
    /// version that already had a strong password keeps it; any other file gets a new master password.
    /// </summary>
    [SupportedOSPlatform("windows")]
    public sealed class MasterPasswordEnforcer
    {
        private readonly IMasterKeyResolver _resolver;
        private readonly RememberedMasterKeyStore _store;
        private readonly int _iterations;

        public MasterPasswordEnforcer()
            : this(new InteractiveMasterKeyResolver(), RememberedMasterKeyStore.Default)
        {
        }

        public MasterPasswordEnforcer(IMasterKeyResolver resolver, RememberedMasterKeyStore store,
                                      int iterations = MasterKeyEnvelope.DefaultIterations)
        {
            _resolver = resolver ?? throw new ArgumentNullException(nameof(resolver));
            _store = store ?? throw new ArgumentNullException(nameof(store));
            _iterations = iterations;
        }

        /// <returns>True when the root has a master key afterwards; false when the user cancelled.</returns>
        public bool EnsureMasterKey(RootNodeInfo root, string displayName)
        {
            if (root == null) throw new ArgumentNullException(nameof(root));
            if (root.MasterKeyProvider != null) return true;

            string legacyPassword = LegacyCustomPassword(root);
            if (legacyPassword != null && MasterPasswordPolicy.Validate(legacyPassword) == null)
            {
                MasterKeyEnvelope envelope = MasterKeyEnvelope.Create(legacyPassword, out MasterKey key, _iterations);
                Apply(root, envelope, key);
                return true;
            }

            (MasterKeyEnvelope Envelope, MasterKey Key)? created = _resolver.CreateNew(displayName);
            if (created == null) return false;

            Apply(root, created.Value.Envelope, created.Value.Key);
            return true;
        }

        /// <returns>True when a new master password was set; false when the user cancelled (the old one stays).</returns>
        public bool ChangeMasterPassword(RootNodeInfo root, string displayName)
        {
            if (root == null) throw new ArgumentNullException(nameof(root));

            (MasterKeyEnvelope Envelope, MasterKey Key)? created = _resolver.CreateNew(displayName);
            if (created == null) return false;

            Apply(root, created.Value.Envelope, created.Value.Key);
            return true;
        }

        /// <summary>Forgets the key of an old master password on this PC (after the change was saved).</summary>
        public void Forget(MasterKeyEnvelope envelope) => _store.Forget(envelope);

        /// <summary>The password an older version protected the file with, or null for the public default key.</summary>
        public static string LegacyCustomPassword(RootNodeInfo root)
        {
            string password = root.PasswordString;
            return !string.IsNullOrEmpty(password) && password != root.DefaultPassword ? password : null;
        }

        private static void Apply(RootNodeInfo root, MasterKeyEnvelope envelope, MasterKey key)
        {
            root.MasterKeyProvider = new MasterKeyCryptographyProvider(key, envelope);
            root.Password = true;
        }
    }
}
