using System.Configuration;
using System.Reflection;
using mRemoteNG.Security.Factories;
using NUnit.Framework;

namespace mRemoteNGTests.Security
{
    [NonParallelizable]
    public class KeyDerivationIterationsTests
    {
        [Test]
        public void DefaultIsSixHundredThousand()
        {
            var attribute = typeof(mRemoteNG.Properties.OptionsSecurityPage)
                .GetProperty(nameof(mRemoteNG.Properties.OptionsSecurityPage.EncryptionKeyDerivationIterations))
                .GetCustomAttribute<DefaultSettingValueAttribute>();

            Assert.That(attribute.Value, Is.EqualTo("600000"));
        }

        [Test]
        public void ProviderFromSettingsNeverUsesFewerIterations()
        {
            int saved = mRemoteNG.Properties.OptionsSecurityPage.Default.EncryptionKeyDerivationIterations;
            try
            {
                mRemoteNG.Properties.OptionsSecurityPage.Default.EncryptionKeyDerivationIterations = 10000;

                Assert.That(new CryptoProviderFactoryFromSettings().Build().KeyDerivationIterations, Is.EqualTo(600000));
            }
            finally
            {
                mRemoteNG.Properties.OptionsSecurityPage.Default.EncryptionKeyDerivationIterations = saved;
            }
        }
    }
}
