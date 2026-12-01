using System;
using System.Security.Cryptography;
using System.Text;
using System.Text.RegularExpressions;
using mRemoteNG.Connection.Protocol.PowerShell;
using NUnit.Framework;

namespace mRemoteNGTests.Connection.Protocol
{
    public class PowerShellArgumentsTests
    {
        private const string Password = "P@ss'word";

        private static string PasswordArgument(string arguments)
        {
            Match match = Regex.Match(arguments, @"-Password ""'([0-9a-f]*)'""");
            Assert.That(match.Success, Is.True, arguments);
            return match.Groups[1].Value;
        }

        [Test]
        public void ArgumentsContainNoPlainPassword()
        {
            string arguments = ProtocolPowerShell.BuildArguments("server01", "admin", Password, 3);

            Assert.That(arguments, Does.Not.Contain(Password));
            Assert.That(arguments, Does.Not.Contain("-AsPlainText"));
            Assert.That(PasswordArgument(arguments), Is.Not.Empty);
        }

        [Test]
        public void HexDecryptsBackToPassword()
        {
            string hex = PasswordArgument(ProtocolPowerShell.BuildArguments("server01", "admin", Password, 3));

            byte[] clear = ProtectedData.Unprotect(Convert.FromHexString(hex), null, DataProtectionScope.CurrentUser);
            Assert.That(Encoding.Unicode.GetString(clear), Is.EqualTo(Password));
        }

        [Test]
        public void EmptyPasswordStaysEmpty()
        {
            Assert.That(PasswordArgument(ProtocolPowerShell.BuildArguments("server01", "admin", "", 3)), Is.Empty);
        }

        [Test]
        public void QuotesInHostnameAndUsernameAreEscaped()
        {
            string arguments = ProtocolPowerShell.BuildArguments("ser'ver", "o'brien", "", 3);

            Assert.That(arguments, Does.Contain("-Hostname \"'ser''ver'\""));
            Assert.That(arguments, Does.Contain("-Username \"'o''brien'\""));
        }
    }
}
