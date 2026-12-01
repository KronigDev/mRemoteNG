using System;
using System.Linq;
using mRemoteNG.App;
using mRemoteNG.Security;
using mRemoteNG.Security.SymmetricEncryption;
using NUnit.Framework;

namespace mRemoteNGTests.Security
{
    public class OptionPasswordsTests
    {
        private const string Password = "MySecret!";

        [Test]
        public void AProtectedPasswordComesBack()
        {
            string stored = OptionPasswords.Protect(Password, portable: false);

            Assert.That(OptionPasswords.Unprotect(stored), Is.EqualTo(Password));
        }

        [Test]
        public void AProtectedPasswordCannotBeReadWithTheDefaultKey()
        {
            string stored = OptionPasswords.Protect(Password, portable: false);

            Assert.That(stored, Does.Not.Contain(Password));
            Assert.That(() => new LegacyRijndaelCryptographyProvider().Decrypt(stored, Runtime.EncryptionKey),
                        Throws.InstanceOf<EncryptionException>());
        }

        [Test]
        public void APasswordSavedByAnEarlierVersionIsStillRead()
        {
            string stored = new LegacyRijndaelCryptographyProvider().Encrypt(Password, Runtime.EncryptionKey);

            Assert.That(OptionPasswords.Unprotect(stored), Is.EqualTo(Password));
        }

        [Test]
        public void AnEmptyPasswordStaysEmpty()
        {
            Assert.That(OptionPasswords.Protect("", portable: false), Is.Empty);
            Assert.That(OptionPasswords.Unprotect(""), Is.Empty);
        }

        [Test]
        public void APortableBuildAlsoUsesDpapi()
        {
            string stored = OptionPasswords.Protect(Password, portable: true);

            Assert.That(OptionPasswords.IsProtected(stored), Is.True);
            Assert.That(OptionPasswords.Unprotect(stored), Is.EqualTo(Password));
            Assert.That(() => new LegacyRijndaelCryptographyProvider().Decrypt(stored, Runtime.EncryptionKey), Throws.Exception);
        }

        [Test]
        public void APlainValueIsProtectedByReprotectPlain()
        {
            string moved = OptionPasswords.ReprotectPlain(Password);

            Assert.That(OptionPasswords.IsProtected(moved), Is.True);
            Assert.That(OptionPasswords.Unprotect(moved), Is.EqualTo(Password));
            Assert.That(OptionPasswords.ReprotectPlain(moved), Is.EqualTo(moved));
            Assert.That(OptionPasswords.ReprotectPlain(""), Is.Empty);
        }

        [Test]
        public void APolicyValueProtectedForTheMachineIsRead()
        {
            byte[] protectedBytes = System.Security.Cryptography.ProtectedData.Protect(
                System.Text.Encoding.UTF8.GetBytes(Password),
                System.Text.Encoding.UTF8.GetBytes("mRemoteNG policy password"),
                System.Security.Cryptography.DataProtectionScope.LocalMachine);
            string policyValue = "dpapi-machine:" + Convert.ToBase64String(protectedBytes);

            Assert.That(OptionPasswords.UnprotectPolicyValue(policyValue), Is.EqualTo(Password));
        }

        [Test]
        public void APolicyValueMadeHereIsMachineProtected()
        {
            string policyValue = OptionPasswords.ProtectPolicyValue(Password);

            Assert.That(policyValue, Does.StartWith("dpapi-machine:"));
            Assert.That(policyValue, Does.Not.Contain(Password));
            Assert.That(OptionPasswords.UnprotectPolicyValue(policyValue), Is.EqualTo(Password));
        }

        [Test]
        public void AnOldFormPolicyValueIsStillRead()
        {
            string old = new LegacyRijndaelCryptographyProvider().Encrypt(Password, Runtime.EncryptionKey);

            Assert.That(OptionPasswords.UnprotectPolicyValue(old), Is.EqualTo(Password));
        }

        [Test]
        public void APolicyValueIsKeptInTheSettingsOnlyProtected()
        {
            string old = new LegacyRijndaelCryptographyProvider().Encrypt(Password, Runtime.EncryptionKey);

            string forSettings = OptionPasswords.ProtectPolicyValueForSettings(old);

            Assert.That(OptionPasswords.IsProtected(forSettings), Is.True);
            Assert.That(forSettings, Does.Not.Contain(Password));
            Assert.That(OptionPasswords.Unprotect(forSettings), Is.EqualTo(Password));
        }

        [Test]
        public void APasswordProtectedForSomeoneElseReadsAsNone()
        {
            string foreign = "dpapi:" + Convert.ToBase64String(new byte[] { 1, 0, 0, 0, 0xd0, 0x8c, 0x9d, 0xdf, 1, 0x15, 0xd1, 0x11 });

            Assert.That(OptionPasswords.Unprotect(foreign), Is.Empty);
            Assert.That(OptionPasswords.Unprotect("dpapi:not base64!"), Is.Empty);
        }

        private static string Foreign(byte seed) =>
            "dpapi:" + Convert.ToBase64String(new byte[] { 1, 0, 0, 0, 0xd0, 0x8c, 0x9d, 0xdf, 1, 0x15, 0xd1, 0x11, seed });

        [Test]
        public void AnUnreadableValueIsReportedOnce()
        {
            string foreign = Foreign(42);
            int Warnings() => Runtime.MessageCollector.Messages.Count(m => m.Class == mRemoteNG.Messages.MessageClass.WarningMsg);
            int before = Warnings();

            OptionPasswords.Unprotect(foreign);
            OptionPasswords.Unprotect(foreign);

            Assert.That(Warnings(), Is.EqualTo(before + 1));
        }

        [Test]
        public void AnEmptyEntryDoesNotOverwriteAnUnreadableValue()
        {
            string foreign = Foreign(43);
            string readable = OptionPasswords.Protect(Password, portable: false);

            Assert.That(OptionPasswords.ProtectKeepingUnreadable("", foreign), Is.EqualTo(foreign));
            Assert.That(OptionPasswords.ProtectKeepingUnreadable("", readable), Is.Empty);
            Assert.That(OptionPasswords.Unprotect(OptionPasswords.ProtectKeepingUnreadable("new", foreign)), Is.EqualTo("new"));
        }

        [Test]
        public void AnOldFormPasswordIsMovedToDpapi()
        {
            string old = new LegacyRijndaelCryptographyProvider().Encrypt(Password, Runtime.EncryptionKey);

            string moved = OptionPasswords.Reprotect(old);

            Assert.That(OptionPasswords.IsProtected(moved), Is.True);
            Assert.That(OptionPasswords.Unprotect(moved), Is.EqualTo(Password));
        }

        [Test]
        public void ReprotectLeavesProtectedEmptyAndUnreadableValuesAsTheyAre()
        {
            string protectedValue = OptionPasswords.Protect(Password, portable: false);

            Assert.That(OptionPasswords.Reprotect(protectedValue), Is.EqualTo(protectedValue));
            Assert.That(OptionPasswords.Reprotect(""), Is.Empty);
            Assert.That(OptionPasswords.Reprotect("not a password!"), Is.EqualTo("not a password!"));
        }
    }
}
