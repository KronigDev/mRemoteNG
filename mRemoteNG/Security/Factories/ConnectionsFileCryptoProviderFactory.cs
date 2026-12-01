using System;
using mRemoteNG.Security.MasterKeys;
using mRemoteNG.Tree.Root;

namespace mRemoteNG.Security.Factories
{
    /// <summary>
    /// The cryptography provider that saves connections (file, export, profile store): always the
    /// master key of the root node. There is no fallback to the public default key or to DPAPI –
    /// without a master key nothing is saved.
    /// </summary>
    public class ConnectionsFileCryptoProviderFactory
    {
        /// <exception cref="MasterPasswordRequiredException">No master password is set for this root.</exception>
        public MasterKeyCryptographyProvider Build(RootNodeInfo rootNode)
        {
            if (rootNode == null)
                throw new ArgumentNullException(nameof(rootNode));

            return rootNode.MasterKeyProvider ?? throw new MasterPasswordRequiredException();
        }
    }
}
