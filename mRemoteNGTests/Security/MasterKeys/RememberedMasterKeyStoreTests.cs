using System;
using System.IO;
using System.Linq;
using System.Security.Cryptography;
using mRemoteNG.Security.MasterKeys;
using NUnit.Framework;

namespace mRemoteNGTests.Security.MasterKeys
{
    public class RememberedMasterKeyStoreTests
    {
        private string _directory;
        private RememberedMasterKeyStore _store;

        [SetUp]
        public void SetUp()
        {
            _directory = Path.Combine(Path.GetTempPath(), "mrng-remembered-" + Guid.NewGuid().ToString("N"));
            _store = new RememberedMasterKeyStore(_directory);
        }

        [TearDown]
        public void TearDown()
        {
            if (Directory.Exists(_directory))
                Directory.Delete(_directory, true);
        }

        private static MasterKeyEnvelope NewEnvelope(out MasterKey key) =>
            MasterKeyEnvelope.Create("a long enough master password", out key, iterations: 1000);

        private string FileFor(MasterKeyEnvelope envelope) => Path.Combine(_directory, envelope.KeyId + ".bin");

        [Test]
        public void RememberThenRecall()
        {
            MasterKeyEnvelope envelope = NewEnvelope(out MasterKey key);
            string cipher = key.Encrypt("secret");

            _store.Remember(envelope, key);

            Assert.That(_store.TryRecall(envelope, out MasterKey recalled), Is.True);
            Assert.That(recalled.Decrypt(cipher), Is.EqualTo("secret"));
        }

        [Test]
        public void RecallUnknownReturnsFalse()
        {
            MasterKeyEnvelope envelope = NewEnvelope(out _);

            Assert.That(_store.TryRecall(envelope, out _), Is.False);
        }

        [Test]
        public void StaleEntryAfterPasswordChange()
        {
            MasterKeyEnvelope oldEnvelope = NewEnvelope(out MasterKey oldKey);
            MasterKeyEnvelope newEnvelope = NewEnvelope(out _);
            _store.Remember(oldEnvelope, oldKey);

            Assert.That(_store.TryRecall(newEnvelope, out _), Is.False);

            File.Copy(FileFor(oldEnvelope), FileFor(newEnvelope));
            Assert.That(_store.TryRecall(newEnvelope, out _), Is.False);
            Assert.That(File.Exists(FileFor(newEnvelope)), Is.False);
        }

        [Test]
        public void CorruptFileReturnsFalse()
        {
            MasterKeyEnvelope envelope = NewEnvelope(out _);
            Directory.CreateDirectory(_directory);
            File.WriteAllBytes(FileFor(envelope), RandomNumberGenerator.GetBytes(64));

            Assert.That(_store.TryRecall(envelope, out _), Is.False);
            Assert.That(File.Exists(FileFor(envelope)), Is.False);
        }

        [Test]
        public void StoredFileIsNotRawKey()
        {
            MasterKeyEnvelope envelope = NewEnvelope(out MasterKey key);
            _store.Remember(envelope, key);

            byte[] stored = File.ReadAllBytes(FileFor(envelope));
            byte[] raw = key.ExportKeyBytes();

            bool containsRaw = Enumerable.Range(0, stored.Length - raw.Length + 1)
                .Any(i => stored.AsSpan(i, raw.Length).SequenceEqual(raw));
            Assert.That(containsRaw, Is.False);
        }

        [Test]
        public void ForgetRemovesOne()
        {
            MasterKeyEnvelope envelope = NewEnvelope(out MasterKey key);
            _store.Remember(envelope, key);

            _store.Forget(envelope);

            Assert.That(_store.TryRecall(envelope, out _), Is.False);
        }

        [Test]
        public void ForgetAllRemovesFiles()
        {
            MasterKeyEnvelope first = NewEnvelope(out MasterKey firstKey);
            MasterKeyEnvelope second = NewEnvelope(out MasterKey secondKey);
            _store.Remember(first, firstKey);
            _store.Remember(second, secondKey);

            Assert.That(_store.ForgetAll(), Is.EqualTo(2));
            Assert.That(_store.TryRecall(first, out _), Is.False);
        }

        [Test]
        public void ForgetAllOnMissingDirectoryReturnsZero()
        {
            Assert.That(_store.ForgetAll(), Is.Zero);
        }
    }
}
