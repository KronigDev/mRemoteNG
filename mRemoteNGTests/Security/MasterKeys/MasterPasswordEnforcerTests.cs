using System;
using System.IO;
using mRemoteNG.Security.MasterKeys;
using mRemoteNG.Tree.Root;
using NSubstitute;
using NUnit.Framework;

namespace mRemoteNGTests.Security.MasterKeys
{
    public class MasterPasswordEnforcerTests
    {
        private const string Strong = "Tr0ub4dour&3-Kiwi-Lantern";
        private string _directory;
        private RememberedMasterKeyStore _store;
        private IMasterKeyResolver _resolver;
        private MasterPasswordEnforcer _enforcer;

        [SetUp]
        public void SetUp()
        {
            _directory = Path.Combine(Path.GetTempPath(), "mrng-enforcer-" + Guid.NewGuid().ToString("N"));
            _store = new RememberedMasterKeyStore(_directory);
            _resolver = Substitute.For<IMasterKeyResolver>();
            _enforcer = new MasterPasswordEnforcer(_resolver, _store, iterations: 1000);
        }

        [TearDown]
        public void TearDown()
        {
            if (Directory.Exists(_directory))
                Directory.Delete(_directory, true);
        }

        private void ResolverCreates(string password)
        {
            _resolver.CreateNew(Arg.Any<string>()).Returns(_ =>
            {
                MasterKeyEnvelope envelope = MasterKeyEnvelope.Create(password, out MasterKey key, 1000);
                return (envelope, key);
            });
        }

        [Test]
        public void RootWithKeyNeedsNothing()
        {
            MasterKeyEnvelope envelope = MasterKeyEnvelope.Create(Strong, out MasterKey key, 1000);
            RootNodeInfo root = new(RootNodeType.Connection) { MasterKeyProvider = new MasterKeyCryptographyProvider(key, envelope) };

            Assert.That(_enforcer.EnsureMasterKey(root, "file"), Is.True);
            _resolver.DidNotReceiveWithAnyArgs().CreateNew(default);
        }

        [Test]
        public void LegacyStrongPasswordIsReused()
        {
            RootNodeInfo root = new(RootNodeType.Connection) { PasswordString = Strong };

            Assert.That(_enforcer.EnsureMasterKey(root, "file"), Is.True);

            _resolver.DidNotReceiveWithAnyArgs().CreateNew(default);
            Assert.That(root.MasterKeyProvider.Envelope.TryUnlock(Strong, out _), Is.True);
            Assert.That(root.Password, Is.True);
        }

        [Test]
        public void LegacyWeakPasswordAsksForNew()
        {
            RootNodeInfo root = new(RootNodeType.Connection) { PasswordString = "abc" };
            ResolverCreates(Strong);

            Assert.That(_enforcer.EnsureMasterKey(root, "file"), Is.True);

            _resolver.Received(1).CreateNew("file");
            Assert.That(root.MasterKeyProvider.Envelope.TryUnlock("abc", out _), Is.False);
            Assert.That(root.MasterKeyProvider.Envelope.TryUnlock(Strong, out _), Is.True);
        }

        [Test]
        public void DefaultKeyFileAsksForNew()
        {
            RootNodeInfo root = new(RootNodeType.Connection);
            ResolverCreates(Strong);

            Assert.That(_enforcer.EnsureMasterKey(root, "file"), Is.True);
            _resolver.Received(1).CreateNew("file");
            Assert.That(root.MasterKeyProvider, Is.Not.Null);
            Assert.That(root.Password, Is.True);
        }

        [Test]
        public void CancelReturnsFalseAndLeavesRootWithoutKey()
        {
            RootNodeInfo root = new(RootNodeType.Connection);
            _resolver.CreateNew(Arg.Any<string>()).Returns(((MasterKeyEnvelope, MasterKey)?)null);

            Assert.That(_enforcer.EnsureMasterKey(root, "file"), Is.False);
            Assert.That(root.MasterKeyProvider, Is.Null);
        }

        [Test]
        public void ChangeMasterPasswordForgetsOldRememberedKey()
        {
            MasterKeyEnvelope oldEnvelope = MasterKeyEnvelope.Create(Strong, out MasterKey oldKey, 1000);
            _store.Remember(oldEnvelope, oldKey);
            RootNodeInfo root = new(RootNodeType.Connection) { MasterKeyProvider = new MasterKeyCryptographyProvider(oldKey, oldEnvelope) };
            ResolverCreates("An0ther-Long-Passphrase!");

            Assert.That(_enforcer.ChangeMasterPassword(root, "file"), Is.True);
            _enforcer.Forget(oldEnvelope); // the service does this once the change is saved

            Assert.That(_store.TryRecall(oldEnvelope, out _), Is.False);
            Assert.That(root.MasterKeyProvider.Envelope.KeyId, Is.Not.EqualTo(oldEnvelope.KeyId));
        }

        [Test]
        public void ChangeMasterPasswordCancelKeepsOldKey()
        {
            MasterKeyEnvelope oldEnvelope = MasterKeyEnvelope.Create(Strong, out MasterKey oldKey, 1000);
            RootNodeInfo root = new(RootNodeType.Connection) { MasterKeyProvider = new MasterKeyCryptographyProvider(oldKey, oldEnvelope) };
            _resolver.CreateNew(Arg.Any<string>()).Returns(((MasterKeyEnvelope, MasterKey)?)null);

            Assert.That(_enforcer.ChangeMasterPassword(root, "file"), Is.False);
            Assert.That(root.MasterKeyProvider.Envelope, Is.SameAs(oldEnvelope));
        }
    }
}
