using System;
using System.Collections.Generic;
using System.IO;
using mRemoteNG.Security.MasterKeys;
using NUnit.Framework;

namespace mRemoteNGTests.Security.MasterKeys
{
    public class InteractiveMasterKeyResolverTests
    {
        private const string Strong = "Tr0ub4dour&3-Kiwi-Lantern";
        private string _directory;
        private RememberedMasterKeyStore _store;

        [SetUp]
        public void SetUp()
        {
            _directory = Path.Combine(Path.GetTempPath(), "mrng-resolver-" + Guid.NewGuid().ToString("N"));
            _store = new RememberedMasterKeyStore(_directory);
        }

        [TearDown]
        public void TearDown()
        {
            if (Directory.Exists(_directory))
                Directory.Delete(_directory, true);
        }

        private InteractiveMasterKeyResolver Resolver(Func<string, bool, MasterPasswordAnswer> prompt) =>
            new(_store, prompt, iterations: 1000);

        private static Func<string, bool, MasterPasswordAnswer> Answers(List<int> calls, params MasterPasswordAnswer[] answers) =>
            (_, _) =>
            {
                calls.Add(1);
                return calls.Count <= answers.Length ? answers[calls.Count - 1] : null;
            };

        [Test]
        public void UnlockUsesRememberedKeyWithoutPrompt()
        {
            MasterKeyEnvelope envelope = MasterKeyEnvelope.Create(Strong, out MasterKey key, 1000);
            _store.Remember(envelope, key);

            MasterKey unlocked = Resolver((_, _) => throw new AssertionException("must not prompt")).Unlock(envelope, "file");

            Assert.That(unlocked, Is.Not.Null);
        }

        [Test]
        public void UnlockPromptsThreeTimesThenGivesUp()
        {
            MasterKeyEnvelope envelope = MasterKeyEnvelope.Create(Strong, out _, 1000);
            List<int> calls = new();
            MasterPasswordAnswer wrong = new("wrong", false);

            MasterKey unlocked = Resolver(Answers(calls, wrong, wrong, wrong, wrong)).Unlock(envelope, "file");

            Assert.That(unlocked, Is.Null);
            Assert.That(calls.Count, Is.EqualTo(3));
        }

        [Test]
        public void UnlockRemembersWhenAsked()
        {
            MasterKeyEnvelope envelope = MasterKeyEnvelope.Create(Strong, out _, 1000);
            List<int> calls = new();

            MasterKey unlocked = Resolver(Answers(calls, new MasterPasswordAnswer(Strong, true))).Unlock(envelope, "file");

            Assert.That(unlocked, Is.Not.Null);
            Assert.That(_store.TryRecall(envelope, out _), Is.True);
        }

        [Test]
        public void FailureToRememberDoesNotFailTheUnlock()
        {
            string blocker = Path.Combine(Path.GetTempPath(), "mrng-blocker-" + Guid.NewGuid().ToString("N"));
            File.WriteAllText(blocker, "a file where the key folder should be");
            try
            {
                MasterKeyEnvelope envelope = MasterKeyEnvelope.Create(Strong, out _, 1000);
                var resolver = new InteractiveMasterKeyResolver(new RememberedMasterKeyStore(blocker),
                    (_, _) => new MasterPasswordAnswer(Strong, true), iterations: 1000);

                Assert.That(resolver.Unlock(envelope, "file"), Is.Not.Null);
                Assert.That(resolver.CreateNew("file"), Is.Not.Null);
            }
            finally
            {
                File.Delete(blocker);
            }
        }

        [Test]
        public void UnlockWithoutRememberStoresNothing()
        {
            MasterKeyEnvelope envelope = MasterKeyEnvelope.Create(Strong, out _, 1000);
            List<int> calls = new();

            Resolver(Answers(calls, new MasterPasswordAnswer(Strong, false))).Unlock(envelope, "file");

            Assert.That(_store.TryRecall(envelope, out _), Is.False);
        }

        [Test]
        public void UnlockCancelReturnsNull()
        {
            MasterKeyEnvelope envelope = MasterKeyEnvelope.Create(Strong, out _, 1000);
            List<int> calls = new();

            MasterKey unlocked = Resolver(Answers(calls)).Unlock(envelope, "file");

            Assert.That(unlocked, Is.Null);
            Assert.That(calls.Count, Is.EqualTo(1));
        }

        [Test]
        public void CreateNewRejectsWeakThenAcceptsStrong()
        {
            List<int> calls = new();

            (MasterKeyEnvelope Envelope, MasterKey Key)? created = Resolver(Answers(calls,
                new MasterPasswordAnswer("weak", false), new MasterPasswordAnswer(Strong, false))).CreateNew("file");

            Assert.That(created, Is.Not.Null);
            Assert.That(created.Value.Envelope.TryUnlock(Strong, out _), Is.True);
            Assert.That(created.Value.Envelope.Iterations, Is.EqualTo(1000));
            Assert.That(calls.Count, Is.EqualTo(2));
        }

        [Test]
        public void CreateNewRemembersWhenAsked()
        {
            List<int> calls = new();

            (MasterKeyEnvelope Envelope, MasterKey Key)? created = Resolver(Answers(calls, new MasterPasswordAnswer(Strong, true))).CreateNew("file");

            Assert.That(_store.TryRecall(created.Value.Envelope, out _), Is.True);
        }

        [Test]
        public void CreateNewCancelReturnsNull()
        {
            List<int> calls = new();

            Assert.That(Resolver(Answers(calls)).CreateNew("file"), Is.Null);
        }

        [Test]
        public void UnlockTellsTheUserWhenThePasswordWasWrong()
        {
            MasterKeyEnvelope envelope = MasterKeyEnvelope.Create(Strong, out _, 1000);
            List<string> errors = new();
            var resolver = new InteractiveMasterKeyResolver(_store, (_, _, error) =>
            {
                errors.Add(error);
                return new MasterPasswordAnswer(errors.Count < 3 ? "wrong" : Strong, false);
            }, iterations: 1000);

            Assert.That(resolver.Unlock(envelope, "file"), Is.Not.Null);

            Assert.That(errors[0], Is.Null);
            Assert.That(errors[1], Does.Contain("2"));
            Assert.That(errors[2], Does.Contain("1"));
        }
    }
}
