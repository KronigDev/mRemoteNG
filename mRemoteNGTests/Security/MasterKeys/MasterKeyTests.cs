using System;
using System.Security.Cryptography;
using mRemoteNG.Security;
using mRemoteNG.Security.MasterKeys;
using NUnit.Framework;

namespace mRemoteNGTests.Security.MasterKeys
{
    public class MasterKeyTests
    {
        private const string Password = "correct horse battery staple";

        private static MasterKeyEnvelope CreateEnvelope(out MasterKey key, string password = Password) =>
            MasterKeyEnvelope.Create(password, out key, iterations: 1000);

        [Test]
        public void EncryptDecryptRoundTrip()
        {
            CreateEnvelope(out var key);

            Assert.That(key.Decrypt(key.Encrypt("pässwört€")), Is.EqualTo("pässwört€"));
            Assert.That(key.Encrypt("x"), Does.StartWith("v3:"));
        }

        [Test]
        public void EmptyStaysEmpty()
        {
            CreateEnvelope(out var key);

            Assert.That(key.Encrypt(""), Is.EqualTo(""));
            Assert.That(key.Decrypt(""), Is.EqualTo(""));
        }

        [Test]
        public void SamePlaintextGivesDifferentCiphertext()
        {
            CreateEnvelope(out var key);

            Assert.That(key.Encrypt("a"), Is.Not.EqualTo(key.Encrypt("a")));
        }

        [Test]
        public void EnvelopeRoundTripsThroughString()
        {
            MasterKeyEnvelope envelope = CreateEnvelope(out var key);

            Assert.That(MasterKeyEnvelope.TryParse(envelope.ToString(), out MasterKeyEnvelope parsed), Is.True);
            Assert.That(parsed.Iterations, Is.EqualTo(1000));
            Assert.That(parsed.Salt, Is.EqualTo(envelope.Salt));
            Assert.That(parsed.TryUnlock(Password, out var unlocked), Is.True);
            Assert.That(unlocked.Decrypt(key.Encrypt("s")), Is.EqualTo("s"));
        }

        [Test]
        public void WrongPasswordDoesNotUnlock()
        {
            MasterKeyEnvelope envelope = CreateEnvelope(out _);

            Assert.That(envelope.TryUnlock("wrong", out _), Is.False);
        }

        [Test]
        public void EnvelopeFormat()
        {
            MasterKeyEnvelope envelope = CreateEnvelope(out _);

            Assert.That(envelope.ToString(), Does.Match(@"^mrng3\$pbkdf2-sha256\$1000\$[A-Za-z0-9+/=]+\$v3:[A-Za-z0-9+/=]+$"));
            Assert.That(MasterKeyEnvelope.IsEnvelope(envelope.ToString()), Is.True);
        }

        [Test]
        public void NewEnvelopeHasNewSalt()
        {
            MasterKeyEnvelope first = CreateEnvelope(out _);
            MasterKeyEnvelope second = CreateEnvelope(out _);

            Assert.That(second.Salt, Is.Not.EqualTo(first.Salt));
            Assert.That(second.KeyId, Is.Not.EqualTo(first.KeyId));
            Assert.That(first.KeyId, Does.Match("^[0-9a-f]{32}$"));
        }

        [Test]
        public void TamperedCiphertextThrows()
        {
            CreateEnvelope(out var key);
            string cipher = key.Encrypt("secret value");
            char[] chars = cipher.ToCharArray();
            int index = 10;
            chars[index] = chars[index] == 'A' ? 'B' : 'A';

            Assert.Throws<EncryptionException>(() => key.Decrypt(new string(chars)));
        }

        [Test]
        public void DecryptRejectsOtherFormats()
        {
            CreateEnvelope(out var key);

            Assert.Throws<EncryptionException>(() => key.Decrypt("not-v3"));
            Assert.Throws<EncryptionException>(() => key.Decrypt("v3:%%%"));
        }

        [TestCase("ThisIsNotProtected")]
        [TestCase("mrng3$pbkdf2-sha1$1000$AAAA$v3:AAAA")]
        [TestCase("mrng3$pbkdf2-sha256$10$AAAAAAAAAAAAAAAAAAAAAA==$v3:AAAA")]
        [TestCase("mrng3$pbkdf2-sha256$1000$%%%$v3:AAAA")]
        [TestCase("")]
        [TestCase("mrng3$pbkdf2-sha256$2147483647$AAAAAAAAAAAAAAAAAAAAAA==$v3:AAAA")]
        [TestCase("mrng3$pbkdf2-sha256$10000001$AAAAAAAAAAAAAAAAAAAAAA==$v3:AAAA")]
        public void TryParseRejectsGarbage(string value)
        {
            Assert.That(MasterKeyEnvelope.TryParse(value, out _), Is.False);
        }

        [Test]
        public void ProviderAdapterUsesMasterKey()
        {
            MasterKeyEnvelope envelope = CreateEnvelope(out var key);
            MasterKeyCryptographyProvider provider = new(key, envelope);

            Assert.That(provider.Decrypt(key.Encrypt("p"), null), Is.EqualTo("p"));
            Assert.That(key.Decrypt(provider.Encrypt("q", null)), Is.EqualTo("q"));
            Assert.That(provider.KeyDerivationIterations, Is.EqualTo(1000));
            Assert.That(provider.CipherEngine, Is.EqualTo(BlockCipherEngines.AES));
            Assert.That(provider.CipherMode, Is.EqualTo(BlockCipherModes.GCM));
        }

        [Test]
        public void TryUnlockWithKeyBytes()
        {
            MasterKeyEnvelope envelope = CreateEnvelope(out var key);

            Assert.That(envelope.TryUnlock(key.ExportKeyBytes(), out _), Is.True);
            Assert.That(envelope.TryUnlock(RandomNumberGenerator.GetBytes(32), out _), Is.False);
        }

        [Test]
        public void DefaultIterationsIsSixHundredThousand()
        {
            Assert.That(MasterKeyEnvelope.DefaultIterations, Is.EqualTo(600_000));
        }
    }
}
