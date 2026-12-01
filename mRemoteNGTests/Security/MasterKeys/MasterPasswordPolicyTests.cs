using System.Linq;
using mRemoteNG.Security.MasterKeys;
using NUnit.Framework;

namespace mRemoteNGTests.Security.MasterKeys
{
    public class MasterPasswordPolicyTests
    {
        [TestCase("short")]
        [TestCase("aaaaaaaaaaaa")]
        [TestCase("password1234")]
        [TestCase("")]
        public void WeakPasswordsAreRejected(string password)
        {
            Assert.That(MasterPasswordPolicy.Validate(password), Is.Not.Null);
        }

        [Test]
        public void VeryLongRepetitivePasswordIsRejected()
        {
            Assert.That(MasterPasswordPolicy.Validate(new string('a', 300)), Is.Not.Null);
        }

        [Test]
        public void VeryLongVariedPassphraseIsAccepted()
        {
            string passphrase = string.Concat(System.Linq.Enumerable.Range(0, 30).Select(i => $"Kiwi{i * 7919 % 1000}-Lantern{i}!"));
            Assert.That(passphrase.Length, Is.GreaterThan(256));

            Assert.That(MasterPasswordPolicy.Validate(passphrase), Is.Null);
        }

        [Test]
        public void StrongPassphraseIsAccepted()
        {
            Assert.That(MasterPasswordPolicy.Validate("Tr0ub4dour&3-Kiwi-Lantern"), Is.Null);
        }

        [Test]
        public void Limits()
        {
            Assert.That(MasterPasswordPolicy.MinimumLength, Is.EqualTo(12));
            Assert.That(MasterPasswordPolicy.MinimumScore, Is.EqualTo(3));
        }
    }
}
