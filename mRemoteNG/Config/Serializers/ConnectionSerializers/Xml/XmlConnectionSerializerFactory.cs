using System.Linq;
using System.Runtime.Versioning;
using mRemoteNG.Connection;
using mRemoteNG.Security;
using mRemoteNG.Security.MasterKeys;
using mRemoteNG.Tree;
using mRemoteNG.Tree.Root;

namespace mRemoteNG.Config.Serializers.ConnectionSerializers.Xml
{
    [SupportedOSPlatform("windows")]
    public class XmlConnectionSerializerFactory
    {
        /// <summary>
        /// The format the app saves in (3.0): the whole file encrypted under the master key, password
        /// fields inside encrypted once more.
        /// </summary>
        public ISerializer<ConnectionInfo, string> Build(
            MasterKeyCryptographyProvider masterKeyProvider,
            ConnectionTreeModel connectionTreeModel,
            SaveFilter? saveFilter = null)
        {
            if (masterKeyProvider == null)
                throw new MasterPasswordRequiredException();

            XmlConnectionNodeSerializer30 connectionNodeSerializer = new(
                masterKeyProvider,
                new System.Security.SecureString(),
                saveFilter ?? new SaveFilter());

            return new XmlConnectionsSerializer(masterKeyProvider, connectionNodeSerializer)
            {
                UseFullEncryption = true
            };
        }

        /// <summary>
        /// The old format 2.9 with any provider. Only for tests that need files as older versions wrote
        /// them, and for timing the encryption options; the app never saves with it.
        /// </summary>
        internal ISerializer<ConnectionInfo, string> Build(
            ICryptographyProvider cryptographyProvider,
            ConnectionTreeModel connectionTreeModel,
            SaveFilter? saveFilter = null,
            bool useFullEncryption = false)
        {
            System.Security.SecureString encryptionKey = connectionTreeModel
                .RootNodes.OfType<RootNodeInfo>()
                .First().PasswordString
                .ConvertToSecureString();

            XmlConnectionNodeSerializer29 connectionNodeSerializer = new(
                cryptographyProvider,
                encryptionKey,
                saveFilter ?? new SaveFilter());

            return new XmlConnectionsSerializer(cryptographyProvider, connectionNodeSerializer)
            {
                UseFullEncryption = useFullEncryption
            };
        }
    }
}
