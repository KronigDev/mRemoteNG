using System;
using System.Globalization;
using System.Security.Cryptography;
using System.Text;

namespace mRemoteNG.Security.MasterKeys
{
    /// <summary>
    /// Everything needed to turn the master password back into the <see cref="MasterKey"/>, plus a
    /// verifier that proves a password is the right one:
    /// <c>mrng3$pbkdf2-sha256$&lt;iterations&gt;$&lt;Base64 salt&gt;$&lt;key.Encrypt(VerifierText)&gt;</c>.
    /// The key is PBKDF2-HMAC-SHA256 of the UTF-8 password. A new password always gets a new salt.
    /// </summary>
    public sealed class MasterKeyEnvelope
    {
        public const int DefaultIterations = 600_000;
        public const int MinimumIterations = 1000;
        /// <summary>A crafted file cannot make each unlock attempt run for minutes.</summary>
        public const int MaximumIterations = 10_000_000;
        private const string Prefix = "mrng3";
        private const string Algorithm = "pbkdf2-sha256";
        private const string VerifierText = "mRemoteNG master key check";
        private const int SaltSize = 16;
        private const int KeySize = 32;

        private readonly string _verifier;

        public int Iterations { get; }
        public byte[] Salt { get; }

        /// <summary>Identifies this envelope (and so this password and salt) without revealing anything: SHA-256 of the salt, first 32 hex characters.</summary>
        public string KeyId { get; }

        private MasterKeyEnvelope(int iterations, byte[] salt, string verifier)
        {
            Iterations = iterations;
            Salt = salt;
            _verifier = verifier;
            KeyId = Convert.ToHexString(SHA256.HashData(salt)).Substring(0, 32).ToLowerInvariant();
        }

        public static MasterKeyEnvelope Create(string password, out MasterKey key, int iterations = DefaultIterations)
        {
            if (string.IsNullOrEmpty(password))
                throw new ArgumentException("The master password cannot be empty.", nameof(password));
            if (iterations < MinimumIterations || iterations > MaximumIterations)
                throw new ArgumentOutOfRangeException(nameof(iterations), $"Between {MinimumIterations} and {MaximumIterations} iterations are allowed.");

            byte[] salt = RandomNumberGenerator.GetBytes(SaltSize);
            key = DeriveKey(password, salt, iterations);
            return new MasterKeyEnvelope(iterations, salt, key.Encrypt(VerifierText));
        }

        public static bool IsEnvelope(string value) =>
            value != null && value.StartsWith(Prefix + "$", StringComparison.Ordinal);

        public static bool TryParse(string value, out MasterKeyEnvelope envelope)
        {
            envelope = null;
            if (!IsEnvelope(value)) return false;

            string[] parts = value.Split('$');
            if (parts.Length != 5 || parts[1] != Algorithm) return false;
            if (!int.TryParse(parts[2], NumberStyles.None, CultureInfo.InvariantCulture, out int iterations)
                || iterations < MinimumIterations || iterations > MaximumIterations)
                return false;
            if (!MasterKey.IsV3(parts[4])) return false;

            byte[] salt;
            try
            {
                salt = Convert.FromBase64String(parts[3]);
            }
            catch (FormatException)
            {
                return false;
            }

            if (salt.Length != SaltSize) return false;
            envelope = new MasterKeyEnvelope(iterations, salt, parts[4]);
            return true;
        }

        public bool TryUnlock(string password, out MasterKey key)
        {
            key = null;
            if (string.IsNullOrEmpty(password)) return false;
            return TryAccept(DeriveKey(password, Salt, Iterations), out key);
        }

        public bool TryUnlock(byte[] keyBytes, out MasterKey key)
        {
            key = null;
            if (keyBytes == null || keyBytes.Length != KeySize) return false;
            return TryAccept(new MasterKey(keyBytes), out key);
        }

        private bool TryAccept(MasterKey candidate, out MasterKey key)
        {
            key = null;
            try
            {
                byte[] expected = Encoding.UTF8.GetBytes(VerifierText);
                byte[] actual = Encoding.UTF8.GetBytes(candidate.Decrypt(_verifier));
                if (CryptographicOperations.FixedTimeEquals(expected, actual))
                {
                    key = candidate;
                    return true;
                }
            }
            catch (EncryptionException)
            {
            }

            candidate.Dispose();
            return false;
        }

        private static MasterKey DeriveKey(string password, byte[] salt, int iterations)
        {
            byte[] passwordBytes = Encoding.UTF8.GetBytes(password);
            byte[] keyBytes = Rfc2898DeriveBytes.Pbkdf2(passwordBytes, salt, iterations, HashAlgorithmName.SHA256, KeySize);
            try
            {
                return new MasterKey(keyBytes);
            }
            finally
            {
                CryptographicOperations.ZeroMemory(passwordBytes);
                CryptographicOperations.ZeroMemory(keyBytes);
            }
        }

        public override string ToString() =>
            string.Join("$", Prefix, Algorithm, Iterations.ToString(CultureInfo.InvariantCulture), Convert.ToBase64String(Salt), _verifier);
    }
}
