using System.Threading;
using mRemoteNG.Config.Connections;
using mRemoteNG.UI.Forms;
using NUnit.Framework;

namespace mRemoteNGTests.UI.Forms
{
    [Apartment(ApartmentState.STA)]
    public class FrmExportPasswordTests
    {
        [Test]
        public void PasswordsAreOnByDefaultForTheEncryptedXmlExport()
        {
            using FrmExport form = new();

            Assert.That(form.IncludePassword, Is.EqualTo(new mRemoteNG.Security.SaveFilter().RestrictForExport().SavePassword));
        }

        [Test]
        public void ChoosingCsvWithDefaultPasswordsAsks()
        {
            using FrmExport form = new();
            form.Show();
            int asked = 0;
            form.ConfirmPlaintextPasswords = () => { asked++; return false; };
            form.SaveFormat = SaveFormat.mRXML;
            bool wasOn = form.IncludePassword;

            form.SaveFormat = SaveFormat.mRCSV;

            Assert.That(asked, Is.EqualTo(wasOn ? 1 : 0));
            Assert.That(form.IncludePassword, Is.False);
        }

        [Test]
        public void TurningOnPasswordsForCsvAsksAndNoKeepsThemOff()
        {
            using FrmExport form = new();
            form.Show();
            int asked = 0;
            form.IncludePassword = false;
            form.ConfirmPlaintextPasswords = () => { asked++; return false; };
            form.SaveFormat = SaveFormat.mRCSV;

            form.IncludePassword = true;

            Assert.That(asked, Is.EqualTo(1));
            Assert.That(form.IncludePassword, Is.False);
        }

        [Test]
        public void TurningOnPasswordsForCsvAndYesKeepsThemOn()
        {
            using FrmExport form = new();
            form.Show();
            form.IncludePassword = false;
            form.ConfirmPlaintextPasswords = () => true;
            form.SaveFormat = SaveFormat.mRCSV;

            form.IncludePassword = true;

            Assert.That(form.IncludePassword, Is.True);
        }

        [Test]
        public void SwitchingToCsvWithPasswordsAsks()
        {
            using FrmExport form = new();
            form.Show();
            int asked = 0;
            form.ConfirmPlaintextPasswords = () => { asked++; return false; };
            form.SaveFormat = SaveFormat.mRXML;
            form.IncludePassword = true;

            form.SaveFormat = SaveFormat.mRCSV;

            Assert.That(asked, Is.EqualTo(1));
            Assert.That(form.IncludePassword, Is.False);
        }

        [Test]
        public void XmlExportDoesNotAsk()
        {
            using FrmExport form = new();
            form.Show();
            form.ConfirmPlaintextPasswords = () => throw new AssertionException("must not ask for XML");
            form.SaveFormat = SaveFormat.mRXML;

            form.IncludePassword = true;

            Assert.That(form.IncludePassword, Is.True);
        }
    }
}
