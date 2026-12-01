using System.Threading;
using System.Windows.Forms;
using mRemoteNGTests.TestHelpers;
using NUnit.Framework;

namespace mRemoteNGTests.UI.Forms.OptionsPages
{
    [TestFixture]
    [Apartment(ApartmentState.STA)]
    public class OptionsSecurityPageTests : OptionsFormSetupAndTeardown
    {
        private void SelectSecurityPage() => new ListViewTester("lstOptionPages", _optionsForm).Select("Security");

        [Test]
        [SetUICulture("en-US")]
        public void PageExplainsHowConnectionFilesAreEncrypted()
        {
            SelectSecurityPage();

            Label info = _optionsForm.FindControl<Label>("lblConnectionFileEncryption");
            Assert.That(info.Text, Does.Contain("AES-256-GCM").And.Contain("master password").And.Contain("600 000"));
        }

        [Test]
        [SetUICulture("en-US")]
        public void AdvancedOptionsSayTheyAreForTheProfileStore()
        {
            SelectSecurityPage();

            Assert.That(_optionsForm.FindControl<GroupBox>("groupAdvancedSecurityOptions").Text, Does.Contain("profile store"));
            Assert.That(_optionsForm.FindControl<Button>("btnTestSettings").Text, Does.Contain("profile store"));
        }

        [Test]
        [SetUICulture("en-US")]
        public void ForgetRememberedPasswordsButtonExists()
        {
            SelectSecurityPage();

            Assert.That(_optionsForm.FindControl<Button>("btnForgetRememberedKeys").Text, Does.Contain("Forget"));
        }
    }
}
