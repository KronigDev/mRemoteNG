using System;
using System.Security;

namespace mRemoteNG.Security.MasterKeys
{
    /// <summary>
    /// Lets the existing serializers, which call <see cref="ICryptographyProvider"/> with a password,
    /// use the already derived <see cref="MasterKey"/>. The password arguments are ignored.
    /// </summary>
    public sealed class MasterKeyCryptographyProvider : ICryptographyProvider
    {
        public MasterKey Key { get; }
        public MasterKeyEnvelope Envelope { get; }

        public MasterKeyCryptographyProvider(MasterKey key, MasterKeyEnvelope envelope)
        {
            Key = key ?? throw new ArgumentNullException(nameof(key));
            Envelope = envelope ?? throw new ArgumentNullException(nameof(envelope));
        }

        public int BlockSizeInBytes => 16;
        public BlockCipherEngines CipherEngine => BlockCipherEngines.AES;
        public BlockCipherModes CipherMode => BlockCipherModes.GCM;

        public int KeyDerivationIterations
        {
            get => Envelope.Iterations;
            set { }
        }

        public string Encrypt(string plainText, SecureString encryptionKey) => Key.Encrypt(plainText);

        public string Decrypt(string cipherText, SecureString decryptionKey) => Key.Decrypt(cipherText);

        /// <summary>
        /// The whole content of a connections file (format 3.0). It is bound to the file's key envelope
        /// and format version, so it cannot be replaced by content encrypted for anything else.
        /// </summary>
        public string EncryptBody(string content) => Key.Encrypt(content, BodyContext);

        public string DecryptBody(string content) => Key.Decrypt(content, BodyContext);

        private string BodyContext => "body|3.0|" + Envelope;
    }
}
