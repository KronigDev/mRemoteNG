using System;
using System.Security.Cryptography;

namespace mRemoteNG.Security.MasterKeys
{
    /// <summary>
    /// When the connections are reloaded (an SQL database another client changed), the key of the
    /// connections already open is used again if the envelope is the same, instead of asking again.
    /// </summary>
    public sealed class OpenKeyFirstResolver(IMasterKeyResolver inner, Func<MasterKeyCryptographyProvider> openKey) : IMasterKeyResolver
    {
        public MasterKey Unlock(MasterKeyEnvelope envelope, string displayName)
        {
            MasterKeyCryptographyProvider open = openKey();
            if (open != null && open.Envelope.KeyId == envelope.KeyId)
            {
                byte[] keyBytes = open.Key.ExportKeyBytes();
                try
                {
                    if (envelope.TryUnlock(keyBytes, out MasterKey key))
                        return key;
                }
                finally
                {
                    CryptographicOperations.ZeroMemory(keyBytes);
                }
            }

            return inner.Unlock(envelope, displayName);
        }

        public (MasterKeyEnvelope Envelope, MasterKey Key)? CreateNew(string displayName) => inner.CreateNew(displayName);
    }
}
