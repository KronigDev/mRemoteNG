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
