using mRemoteNG.Security.MasterKeys;
using NSubstitute;
using NUnit.Framework;

namespace mRemoteNGTests.Security.MasterKeys
{
    public class OpenKeyFirstResolverTests
    {
        private const string Strong = "Tr0ub4dour&3-Kiwi-Lantern";

        [Test]
        public void SameEnvelopeReusesTheOpenKeyWithoutAsking()
        {
            MasterKeyEnvelope envelope = MasterKeyEnvelope.Create(Strong, out MasterKey key, 1000);
            var open = new MasterKeyCryptographyProvider(key, envelope);
            IMasterKeyResolver inner = Substitute.For<IMasterKeyResolver>();
            MasterKeyEnvelope.TryParse(envelope.ToString(), out MasterKeyEnvelope reloaded);

            MasterKey result = new OpenKeyFirstResolver(inner, () => open).Unlock(reloaded, "SQL");

            Assert.That(result, Is.Not.Null);
            Assert.That(result.Decrypt(key.Encrypt("x")), Is.EqualTo("x"));
            inner.DidNotReceiveWithAnyArgs().Unlock(default, default);
        }

        [Test]
        public void OtherEnvelopeAsksTheInnerResolver()
        {
            MasterKeyEnvelope envelope = MasterKeyEnvelope.Create(Strong, out MasterKey key, 1000);
            MasterKeyEnvelope other = MasterKeyEnvelope.Create(Strong, out _, 1000);
            IMasterKeyResolver inner = Substitute.For<IMasterKeyResolver>();

            new OpenKeyFirstResolver(inner, () => new MasterKeyCryptographyProvider(key, envelope)).Unlock(other, "SQL");

            inner.Received(1).Unlock(other, "SQL");
        }

        [Test]
        public void NoOpenKeyAsksTheInnerResolver()
        {
            MasterKeyEnvelope envelope = MasterKeyEnvelope.Create(Strong, out _, 1000);
            IMasterKeyResolver inner = Substitute.For<IMasterKeyResolver>();

            new OpenKeyFirstResolver(inner, () => null).Unlock(envelope, "SQL");

            inner.Received(1).Unlock(envelope, "SQL");
        }
    }
}
