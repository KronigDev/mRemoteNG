using System;
using System.Runtime.Versioning;
using System.Security;
using mRemoteNG.Security;

namespace mRemoteNG.Config.Serializers.ConnectionSerializers.Xml
{
    /// <summary>
    /// Format 3.0: the attributes of 2.9, written under the master key with the whole file encrypted
    /// (see <see cref="XmlConnectionSerializerFactory"/>).
    /// </summary>
    // ReSharper disable once InconsistentNaming
    [SupportedOSPlatform("windows")]
    public class XmlConnectionNodeSerializer30(ICryptographyProvider cryptographyProvider,
                                         SecureString encryptionKey,
                                         SaveFilter saveFilter)
        : XmlConnectionNodeSerializer29(cryptographyProvider, encryptionKey, saveFilter)
    {
        public override Version Version { get; } = new Version(3, 0);
    }
}
