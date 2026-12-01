using ExternalConnectors.AWS;
using NUnit.Framework;

namespace mRemoteNGTests.ExternalConnectors
{
    public class AwsSecretProtectorTests
    {
        private const string Secret = "wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY";

        [Test]
        public void ProtectedSecretComesBack()
        {
            string stored = AwsSecretProtector.Protect(Secret);

            Assert.That(stored, Does.StartWith("dpapi:"));
            Assert.That(stored, Does.Not.Contain(Secret));
            Assert.That(AwsSecretProtector.Unprotect(stored), Is.EqualTo(Secret));
        }

        [Test]
        public void LegacyPlaintextPassesThrough()
        {
            Assert.That(AwsSecretProtector.Unprotect(Secret), Is.EqualTo(Secret));
            Assert.That(AwsSecretProtector.IsProtected(Secret), Is.False);
        }

        [Test]
        public void EmptyStaysEmpty()
        {
            Assert.That(AwsSecretProtector.Protect(""), Is.Empty);
            Assert.That(AwsSecretProtector.Unprotect(null), Is.Empty);
        }

        [Test]
        public void UnreadableValueReadsAsEmpty()
        {
            Assert.That(AwsSecretProtector.Unprotect("dpapi:AAAA"), Is.Empty);
        }
    }
}
