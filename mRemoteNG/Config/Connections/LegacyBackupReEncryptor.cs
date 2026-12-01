using System;
using System.Collections.Generic;
using System.IO;
using System.Linq;
using System.Runtime.Versioning;
using System.Security;
using mRemoteNG.Config.Serializers.ConnectionSerializers.Xml;
using mRemoteNG.Security;
using mRemoteNG.Security.MasterKeys;
using mRemoteNG.Tools;
using mRemoteNG.Tree;
using mRemoteNG.Tree.Root;

namespace mRemoteNG.Config.Connections
{
    /// <summary>
    /// After a connections file moved to format 3.0, its rolling backups and format copies still hold
    /// the passwords under the old protection (usually the public default key). Every one of them that
    /// can be opened without asking the user – default key, the password the file had before, or DPAPI
    /// on this PC – is rewritten in format 3.0 under the new master key.
    /// </summary>
    [SupportedOSPlatform("windows")]
    public static class LegacyBackupReEncryptor
    {
        /// <returns>The backups that could not be opened and so still use the old protection.</returns>
        public static IReadOnlyList<string> ReEncrypt(string connectionFilePath, MasterKeyCryptographyProvider provider, string legacyPassword)
        {
            if (string.IsNullOrEmpty(connectionFilePath)) throw new ArgumentException("A file path is required.", nameof(connectionFilePath));
            if (provider == null) throw new ArgumentNullException(nameof(provider));

            string directory = Path.GetDirectoryName(Path.GetFullPath(connectionFilePath));
            string fileName = Path.GetFileName(connectionFilePath);
            List<string> failed = new();
            if (directory == null || !Directory.Exists(directory)) return failed;

            foreach (string candidate in Directory.GetFiles(directory, fileName + ".*"))
            {
                if (string.Equals(Path.GetFullPath(candidate), Path.GetFullPath(connectionFilePath), StringComparison.OrdinalIgnoreCase)) continue;
                if (candidate.EndsWith(".tmp", StringComparison.OrdinalIgnoreCase)) continue;

                string content;
                try
                {
                    content = File.ReadAllText(candidate);
                }
                catch (Exception ex) when (ex is IOException or UnauthorizedAccessException)
                {
                    failed.Add(candidate);
                    continue;
                }

                Version version = ConnectionsFileFormatCopy.ReadVersion(new StringReader(content));
                if (version != null && version >= new Version(3, 0)) continue;

                if (!TryReEncrypt(candidate, content, provider, legacyPassword))
                    failed.Add(candidate);
            }

            return failed;
        }

        private static bool TryReEncrypt(string path, string content, MasterKeyCryptographyProvider provider, string legacyPassword)
        {
            try
            {
                bool passwordOffered = false;
                Optional<SecureString> OfferLegacyPasswordOnce()
                {
                    if (passwordOffered || legacyPassword == null) return Optional<SecureString>.Empty;
                    passwordOffered = true;
                    return legacyPassword.ConvertToSecureString();
                }

                XmlConnectionsDeserializer deserializer = new(OfferLegacyPasswordOnce)
                {
                    MasterKeyResolver = new NeverPromptResolver()
                };
                ConnectionTreeModel model = deserializer.Deserialize(content, import: true);
                RootNodeInfo root = model?.RootNodes.OfType<RootNodeInfo>().FirstOrDefault();
                if (root == null) return false;

                root.MasterKeyProvider = provider;
                string xml = new XmlConnectionSerializerFactory().Build(provider, model, new SaveFilter()).Serialize(root);
                if (string.IsNullOrWhiteSpace(xml)) return false;

                string temporary = path + "." + Guid.NewGuid().ToString("N") + ".tmp";
                File.WriteAllText(temporary, xml);
                File.Replace(temporary, path, null);
                return true;
            }
            catch (Exception)
            {
                return false;
            }
        }

        private sealed class NeverPromptResolver : IMasterKeyResolver
        {
            public MasterKey Unlock(MasterKeyEnvelope envelope, string displayName) => null;
            public (MasterKeyEnvelope Envelope, MasterKey Key)? CreateNew(string displayName) => null;
        }
    }
}
