using System;
using System.IO;
using System.Runtime.Versioning;
using System.Security.Cryptography;
using System.Text;

namespace mRemoteNG.Security.MasterKeys
{
    /// <summary>
    /// "Remember on this PC": keeps derived master keys protected with DPAPI for the current Windows
    /// user, one file per envelope (<c>&lt;KeyId&gt;.bin</c>). The connections file itself never depends
    /// on this – it stays readable on any PC with the master password.
    /// </summary>
    [SupportedOSPlatform("windows")]
    public sealed class RememberedMasterKeyStore
    {
        private static readonly byte[] Entropy = Encoding.UTF8.GetBytes("mRemoteNG remembered master key v3");
        private static readonly Lazy<RememberedMasterKeyStore> DefaultInstance = new(() => new RememberedMasterKeyStore());

        private readonly string _directory;

        public static RememberedMasterKeyStore Default => DefaultInstance.Value;

        public RememberedMasterKeyStore()
            : this(Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.LocalApplicationData), "mRemoteNG", "RememberedKeys"))
        {
        }

        public RememberedMasterKeyStore(string directory)
        {
            _directory = directory ?? throw new ArgumentNullException(nameof(directory));
        }

        public void Remember(MasterKeyEnvelope envelope, MasterKey key)
        {
            Directory.CreateDirectory(_directory);
            byte[] keyBytes = key.ExportKeyBytes();
            try
            {
                byte[] protectedBytes = ProtectedData.Protect(keyBytes, Entropy, DataProtectionScope.CurrentUser);
                File.WriteAllBytes(PathFor(envelope), protectedBytes);
            }
            finally
            {
                CryptographicOperations.ZeroMemory(keyBytes);
            }
        }

        public bool TryRecall(MasterKeyEnvelope envelope, out MasterKey key)
        {
            key = null;
            string path = PathFor(envelope);
            if (!File.Exists(path)) return false;

            byte[] keyBytes = null;
            try
            {
                keyBytes = ProtectedData.Unprotect(File.ReadAllBytes(path), Entropy, DataProtectionScope.CurrentUser);
                if (envelope.TryUnlock(keyBytes, out key))
                    return true;
            }
            catch (Exception ex) when (ex is CryptographicException or IOException or UnauthorizedAccessException)
            {
            }
            finally
            {
                if (keyBytes != null) CryptographicOperations.ZeroMemory(keyBytes);
            }

            TryDelete(path);
            return false;
        }

        public void Forget(MasterKeyEnvelope envelope) => TryDelete(PathFor(envelope));

        public int ForgetAll()
        {
            if (!Directory.Exists(_directory)) return 0;
            int count = 0;
            foreach (string file in Directory.GetFiles(_directory, "*.bin"))
            {
                if (TryDelete(file)) count++;
            }

            return count;
        }

        private string PathFor(MasterKeyEnvelope envelope) => Path.Combine(_directory, envelope.KeyId + ".bin");

        private static bool TryDelete(string path)
        {
            try
            {
                if (!File.Exists(path)) return false;
                File.Delete(path);
                return true;
            }
            catch (Exception ex) when (ex is IOException or UnauthorizedAccessException)
            {
                return false;
            }
        }
    }
}
