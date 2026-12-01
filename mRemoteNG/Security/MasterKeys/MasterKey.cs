using System;
using System.Security.Cryptography;
using System.Text;

namespace mRemoteNG.Security.MasterKeys
{
    /// <summary>
    /// A 256-bit AES-GCM key derived once from the master password (see <see cref="MasterKeyEnvelope"/>).
    /// Values are stored as <c>v3:</c> + Base64(nonce ‖ ciphertext ‖ tag), with a fresh random nonce each time.
    /// </summary>
    public sealed class MasterKey : IDisposable
    {
        public const string ValuePrefix = "v3:";
        private const int KeySize = 32;
        private const int NonceSize = 12;
        private const int TagSize = 16;
        private static readonly byte[] AssociatedData = Encoding.UTF8.GetBytes("mrng3");

        private readonly byte[] _key;
        private bool _disposed;

        internal MasterKey(byte[] key)
        {
            if (key == null || key.Length != KeySize)
                throw new ArgumentException($"The key must be {KeySize} bytes long.", nameof(key));
            _key = (byte[])key.Clone();
        }

        public static bool IsV3(string value) =>
            value != null && value.StartsWith(ValuePrefix, StringComparison.Ordinal);

        public string Encrypt(string plainText) => Encrypt(plainText, null);

        public string Decrypt(string cipherText) => Decrypt(cipherText, null);

        /// <param name="context">Bound to the ciphertext as additional authenticated data: decrypting
        /// with another context fails. Null for ordinary values.</param>
        public string Encrypt(string plainText, string context)
        {
            ThrowIfDisposed();
            if (string.IsNullOrEmpty(plainText)) return "";

            byte[] plainBytes = Encoding.UTF8.GetBytes(plainText);
            byte[] payload = new byte[NonceSize + plainBytes.Length + TagSize];
            Span<byte> nonce = payload.AsSpan(0, NonceSize);
            Span<byte> cipher = payload.AsSpan(NonceSize, plainBytes.Length);
            Span<byte> tag = payload.AsSpan(NonceSize + plainBytes.Length, TagSize);
            RandomNumberGenerator.Fill(nonce);
            try
            {
                using AesGcm aes = new(_key, TagSize);
                aes.Encrypt(nonce, plainBytes, cipher, tag, AssociatedDataFor(context));
            }
            finally
            {
                CryptographicOperations.ZeroMemory(plainBytes);
            }

            return ValuePrefix + Convert.ToBase64String(payload);
        }

        public string Decrypt(string cipherText, string context)
        {
            ThrowIfDisposed();
            if (string.IsNullOrEmpty(cipherText)) return "";
            if (!IsV3(cipherText))
                throw new EncryptionException("The value is not in the master key format.");

            byte[] payload;
            try
            {
                payload = Convert.FromBase64String(cipherText.Substring(ValuePrefix.Length));
            }
            catch (FormatException)
            {
                throw new EncryptionException("The encrypted value is not valid Base64.");
            }

            if (payload.Length < NonceSize + TagSize)
                throw new EncryptionException("The encrypted value is too short.");

            int cipherLength = payload.Length - NonceSize - TagSize;
            byte[] plainBytes = new byte[cipherLength];
            try
            {
                using AesGcm aes = new(_key, TagSize);
                aes.Decrypt(payload.AsSpan(0, NonceSize), payload.AsSpan(NonceSize, cipherLength),
                            payload.AsSpan(NonceSize + cipherLength, TagSize), plainBytes, AssociatedDataFor(context));
                return Encoding.UTF8.GetString(plainBytes);
            }
            catch (CryptographicException)
            {
                throw new EncryptionException("The encrypted value could not be decrypted: wrong key or the data was changed.");
            }
            finally
            {
                CryptographicOperations.ZeroMemory(plainBytes);
            }
        }

        private static byte[] AssociatedDataFor(string context) =>
            string.IsNullOrEmpty(context) ? AssociatedData : Encoding.UTF8.GetBytes("mrng3|" + context);

        /// <summary>A copy of the raw key, for remembering it on this PC.</summary>
        public byte[] ExportKeyBytes()
        {
            ThrowIfDisposed();
            return (byte[])_key.Clone();
        }

        public void Dispose()
        {
            if (_disposed) return;
            CryptographicOperations.ZeroMemory(_key);
            _disposed = true;
        }

        private void ThrowIfDisposed()
        {
            ObjectDisposedException.ThrowIf(_disposed, this);
        }
    }
}
