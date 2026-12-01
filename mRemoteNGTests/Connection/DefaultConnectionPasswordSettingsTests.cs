using mRemoteNG.Connection;
using mRemoteNG.Properties;
using mRemoteNG.Security;
using NUnit.Framework;

namespace mRemoteNGTests.Connection
{
    [NonParallelizable]
    public class DefaultConnectionPasswordSettingsTests
    {
        private string _password, _vnc, _gateway, _token;

        [SetUp]
        public void Setup()
        {
            _password = Settings.Default.ConDefaultPassword;
            _vnc = Settings.Default.ConDefaultVNCProxyPassword;
            _gateway = Settings.Default.ConDefaultRDGatewayPassword;
            _token = Settings.Default.ConDefaultRDGatewayAccessToken;
        }

        [TearDown]
        public void Teardown()
        {
            Settings.Default.ConDefaultPassword = _password;
            Settings.Default.ConDefaultVNCProxyPassword = _vnc;
            Settings.Default.ConDefaultRDGatewayPassword = _gateway;
            Settings.Default.ConDefaultRDGatewayAccessToken = _token;
            DefaultConnectionInfo.Instance.LoadFrom(Settings.Default, a => "ConDefault" + a);
        }

        [Test]
        public void DefaultConnectionPasswordsAreProtectedInSettings()
        {
            DefaultConnectionInfo.Instance.Password = "default-pw";
            DefaultConnectionInfo.Instance.VNCProxyPassword = "default-vnc";
            DefaultConnectionInfo.Instance.RDGatewayPassword = "default-gw";
            DefaultConnectionInfo.Instance.RDGatewayAccessToken = "default-token";

            DefaultConnectionInfo.Instance.SaveTo(Settings.Default, a => "ConDefault" + a);

            Assert.That(OptionPasswords.IsProtected(Settings.Default.ConDefaultPassword), Is.True);
            Assert.That(OptionPasswords.IsProtected(Settings.Default.ConDefaultVNCProxyPassword), Is.True);
            Assert.That(OptionPasswords.IsProtected(Settings.Default.ConDefaultRDGatewayPassword), Is.True);
            Assert.That(OptionPasswords.IsProtected(Settings.Default.ConDefaultRDGatewayAccessToken), Is.True);

            DefaultConnectionInfo.Instance.Password = "";
            DefaultConnectionInfo.Instance.LoadFrom(Settings.Default, a => "ConDefault" + a);

            Assert.That(DefaultConnectionInfo.Instance.Password, Is.EqualTo("default-pw"));
            Assert.That(DefaultConnectionInfo.Instance.RDGatewayAccessToken, Is.EqualTo("default-token"));
        }

        [Test]
        public void LegacyPlainDefaultPasswordIsReadAndReprotected()
        {
            Settings.Default.ConDefaultPassword = "plain-from-old-version";

            DefaultConnectionInfo.Instance.LoadFrom(Settings.Default, a => "ConDefault" + a);
            Assert.That(DefaultConnectionInfo.Instance.Password, Is.EqualTo("plain-from-old-version"));

            DefaultConnectionInfo.Instance.SaveTo(Settings.Default, a => "ConDefault" + a);
            Assert.That(OptionPasswords.IsProtected(Settings.Default.ConDefaultPassword), Is.True);
        }

        [Test]
        public void OtherDefaultsAreNotTouched()
        {
            DefaultConnectionInfo.Instance.Username = "someone";

            DefaultConnectionInfo.Instance.SaveTo(Settings.Default, a => "ConDefault" + a);

            Assert.That(Settings.Default.ConDefaultUsername, Is.EqualTo("someone"));
        }
    }
}
