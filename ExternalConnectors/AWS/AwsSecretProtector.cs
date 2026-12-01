using System;
using System.Runtime.Versioning;
using System.Security.Cryptography;
using System.Text;

namespace ExternalConnectors.AWS
{
    /// <summary>
    /// The AWS access key and secret kept in HKCU\SOFTWARE\mRemoteAWSInterface. They used to be
    /// stored in clear; now they are protected with DPAPI for the current Windows user. A value in
    /// clear from an earlier version is still read (and saved protected the next time).
    /// </summary>
    [SupportedOSPlatform("windows")]
    public static class AwsSecretProtector
    {
        private const string Prefix = "dpapi:";
        private static readonly byte[] Entropy = Encoding.UTF8.GetBytes("mRemoteNG AWS secret");

        public static bool IsProtected(string stored) =>
            stored != null && stored.StartsWith(Prefix, StringComparison.Ordinal);

        public static string Protect(string secret)
        {
            if (string.IsNullOrEmpty(secret)) return "";
            byte[] protectedBytes = ProtectedData.Protect(Encoding.UTF8.GetBytes(secret), Entropy, DataProtectionScope.CurrentUser);
            return Prefix + Convert.ToBase64String(protectedBytes);
        }

        /// <returns>The secret; a value from an earlier version as it is; "" when it cannot be read here.</returns>
        public static string Unprotect(string stored)
        {
            if (string.IsNullOrEmpty(stored)) return "";
            if (!IsProtected(stored)) return stored;
            try
            {
                byte[] protectedBytes = Convert.FromBase64String(stored.Substring(Prefix.Length));
                return Encoding.UTF8.GetString(ProtectedData.Unprotect(protectedBytes, Entropy, DataProtectionScope.CurrentUser));
            }
            catch (Exception ex) when (ex is CryptographicException or FormatException)
            {
                return "";
            }
        }
    }
}
