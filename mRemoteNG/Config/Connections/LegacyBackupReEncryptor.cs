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
        /// <param name="previous">After a master password change: the old key, so backups in format 3.0
        /// made under it are moved to the new key as well. Null to leave format 3.0 backups alone.</param>
        public static IReadOnlyList<string> ReEncrypt(string connectionFilePath, MasterKeyCryptographyProvider provider, string legacyPassword,
                                                      MasterKeyCryptographyProvider previous = null)
        {
            if (string.IsNullOrEmpty(connectionFilePath)) throw new ArgumentException("A file path is required.", nameof(connectionFilePath));
            if (provider == null) throw new ArgumentNullException(nameof(provider));

            string directory = Path.GetDirectoryName(Path.GetFullPath(connectionFilePath));
            string fileName = Path.GetFileName(connectionFilePath);
            List<string> failed = new();
            if (directory == null || !Directory.Exists(directory)) return failed;

            foreach (string candidate in Candidates(directory, fileName, connectionFilePath))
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
                if (version != null && version >= new Version(3, 0))
                {
                    if (previous == null) continue;
                    string keyId = KeyIdOf(content);
                    if (keyId == provider.Envelope.KeyId) continue;
                    if (keyId != previous.Envelope.KeyId || !TryReEncrypt(candidate, content, provider, null, previous))
                        failed.Add(candidate);
                    continue;
                }

                if (!TryReEncrypt(candidate, content, provider, legacyPassword, null))
                    failed.Add(candidate);
            }

            return failed;
        }

        /// <summary>
        /// Rolling backups (in the configured name format, which may be customised), format copies and
        /// anything else named after the file; never the file itself or our own temporary files.
        /// </summary>
        private static IEnumerable<string> Candidates(string directory, string fileName, string connectionFilePath)
        {
            string backupPattern = string.Format(Properties.OptionsBackupPage.Default.BackupFileNameFormat, fileName, "*");
            IEnumerable<string> backups = Enumerable.Empty<string>();
            try
            {
                backups = Directory.GetFiles(directory, backupPattern);
            }
            catch (Exception ex) when (ex is ArgumentException or IOException)
            {
                // A format that is not a valid search pattern; the default pattern below still applies.
            }

            return backups.Concat(Directory.GetFiles(directory, fileName + ".*"))
                          .Concat(Directory.GetFiles(directory).Where(f => ConnectionsFileFormatCopy.IsCopyOf(connectionFilePath, f)))
                          .Select(Path.GetFullPath)
                          .Distinct(StringComparer.OrdinalIgnoreCase);
        }

        private static string KeyIdOf(string content)
        {
            try
            {
                string envelope = SecureXmlHelper.LoadXmlFromString(content).DocumentElement?.GetAttribute("Protected");
                return MasterKeyEnvelope.TryParse(envelope, out MasterKeyEnvelope parsed) ? parsed.KeyId : null;
            }
            catch (Exception)
            {
                return null;
            }
        }

        private static bool TryReEncrypt(string path, string content, MasterKeyCryptographyProvider provider, string legacyPassword,
                                         MasterKeyCryptographyProvider previous)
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
                    MasterKeyResolver = new KnownKeyResolver(previous)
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

        /// <summary>Never asks: opens only what the known key (if any) opens.</summary>
        private sealed class KnownKeyResolver(MasterKeyCryptographyProvider known) : IMasterKeyResolver
        {
            public MasterKey Unlock(MasterKeyEnvelope envelope, string displayName)
            {
                if (known == null || known.Envelope.KeyId != envelope.KeyId) return null;
                byte[] keyBytes = known.Key.ExportKeyBytes();
                try
                {
                    return envelope.TryUnlock(keyBytes, out MasterKey key) ? key : null;
                }
                finally
                {
                    System.Security.Cryptography.CryptographicOperations.ZeroMemory(keyBytes);
                }
            }

            public (MasterKeyEnvelope Envelope, MasterKey Key)? CreateNew(string displayName) => null;
        }
    }
}
