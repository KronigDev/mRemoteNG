using mRemoteNG.Connection;
using mRemoteNG.Properties;
using mRemoteNG.Security;
using NUnit.Framework;

namespace mRemoteNGTests.Connection
{
    /// <summary>
    /// Uses its own <see cref="Settings"/> instance, never <see cref="Settings.Default"/>, and puts
    /// <see cref="DefaultConnectionInfo.Instance"/> back exactly as it was: other tests depend on both.
    /// </summary>
    [NonParallelizable]
    public class DefaultConnectionPasswordSettingsTests
    {
        private Settings _snapshot;
        private Settings _settings;

        [SetUp]
        public void Setup()
        {
            _snapshot = new Settings();
            DefaultConnectionInfo.Instance.SaveTo(_snapshot, a => "ConDefault" + a);
            _settings = new Settings();
        }

        [TearDown]
        public void Teardown()
        {
            DefaultConnectionInfo.Instance.LoadFrom(_snapshot, a => "ConDefault" + a);
        }

        [Test]
        public void DefaultConnectionPasswordsAreProtectedInSettings()
        {
            DefaultConnectionInfo.Instance.Password = "default-pw";
            DefaultConnectionInfo.Instance.VNCProxyPassword = "default-vnc";
            DefaultConnectionInfo.Instance.RDGatewayPassword = "default-gw";
            DefaultConnectionInfo.Instance.RDGatewayAccessToken = "default-token";

            DefaultConnectionInfo.Instance.SaveTo(_settings, a => "ConDefault" + a);

            Assert.That(OptionPasswords.IsProtected(_settings.ConDefaultPassword), Is.True);
            Assert.That(OptionPasswords.IsProtected(_settings.ConDefaultVNCProxyPassword), Is.True);
            Assert.That(OptionPasswords.IsProtected(_settings.ConDefaultRDGatewayPassword), Is.True);
            Assert.That(OptionPasswords.IsProtected(_settings.ConDefaultRDGatewayAccessToken), Is.True);

            DefaultConnectionInfo.Instance.Password = "";
            DefaultConnectionInfo.Instance.LoadFrom(_settings, a => "ConDefault" + a);

            Assert.That(DefaultConnectionInfo.Instance.Password, Is.EqualTo("default-pw"));
            Assert.That(DefaultConnectionInfo.Instance.RDGatewayAccessToken, Is.EqualTo("default-token"));
        }

        [Test]
        public void LegacyPlainDefaultPasswordIsReadAndReprotected()
        {
            DefaultConnectionInfo.Instance.SaveTo(_settings, a => "ConDefault" + a);
            _settings.ConDefaultPassword = "plain-from-old-version";

            DefaultConnectionInfo.Instance.LoadFrom(_settings, a => "ConDefault" + a);
            Assert.That(DefaultConnectionInfo.Instance.Password, Is.EqualTo("plain-from-old-version"));

            DefaultConnectionInfo.Instance.SaveTo(_settings, a => "ConDefault" + a);
            Assert.That(OptionPasswords.IsProtected(_settings.ConDefaultPassword), Is.True);
        }

        [Test]
        public void OtherDefaultsAreNotTouched()
        {
            DefaultConnectionInfo.Instance.Username = "someone";

            DefaultConnectionInfo.Instance.SaveTo(_settings, a => "ConDefault" + a);

            Assert.That(_settings.ConDefaultUsername, Is.EqualTo("someone"));
        }
    }
}
