using System;
using System.IO;
using System.Linq;
using System.Security.AccessControl;
using System.Security.Principal;
using System.Text;
using mRemoteNG.Tools;
using NUnit.Framework;

namespace mRemoteNGTests.Tools
{
    [NonParallelizable]
    public class SecureTempFilesTests
    {
        private string _savedPath;
        private string _directory;

        [SetUp]
        public void Setup()
        {
            _savedPath = SecureTempFiles.DirectoryPath;
            _directory = Path.Combine(Path.GetTempPath(), "mrng-securetemp-" + Guid.NewGuid().ToString("N"));
            SecureTempFiles.DirectoryPath = _directory;
        }

        [TearDown]
        public void Teardown()
        {
            SecureTempFiles.DirectoryPath = _savedPath;
            if (Directory.Exists(_directory))
                Directory.Delete(_directory, true);
        }

        [Test]
        public void DefaultLocationIsInLocalAppData()
        {
            Assert.That(_savedPath, Does.StartWith(Environment.GetFolderPath(Environment.SpecialFolder.LocalApplicationData)));
            Assert.That(_savedPath, Does.EndWith(Path.Combine("mRemoteNG", "Temp")));
        }

        [Test]
        public void FileHoldsTheContentAndExtension()
        {
            string path = SecureTempFiles.CreateFile(".ppk", Encoding.UTF8.GetBytes("key data"));

            Assert.That(Path.GetDirectoryName(path), Is.EqualTo(_directory));
            Assert.That(Path.GetExtension(path), Is.EqualTo(".ppk"));
            Assert.That(File.ReadAllText(path), Is.EqualTo("key data"));
        }

        [Test]
        public void TempDirectoryAclAllowsOnlyCurrentUser()
        {
            SecureTempFiles.CreateFile(".ppk", new byte[] { 1 });
            SecurityIdentifier me = WindowsIdentity.GetCurrent().User;

            DirectorySecurity security = new DirectoryInfo(_directory).GetAccessControl();
            var rules = security.GetAccessRules(true, true, typeof(SecurityIdentifier)).Cast<FileSystemAccessRule>().ToList();

            Assert.That(security.AreAccessRulesProtected, Is.True, "inheritance must be off");
            Assert.That(rules.Select(r => r.IdentityReference).Distinct(), Is.EquivalentTo(new[] { me }));
        }

        [Test]
        public void FileAclAllowsOnlyCurrentUser()
        {
            string path = SecureTempFiles.CreateFile(".ppk", new byte[] { 1 });
            SecurityIdentifier me = WindowsIdentity.GetCurrent().User;

            var rules = new FileInfo(path).GetAccessControl()
                .GetAccessRules(true, true, typeof(SecurityIdentifier)).Cast<FileSystemAccessRule>();

            Assert.That(rules.Select(r => r.IdentityReference).Distinct(), Is.EquivalentTo(new[] { me }));
        }

        [Test]
        public void DeleteLeftoversRemovesFiles()
        {
            SecureTempFiles.CreateFile(".ppk", new byte[] { 1 });
            SecureTempFiles.CreateFile(".ppk", new byte[] { 2 });

            Assert.That(SecureTempFiles.DeleteLeftovers(), Is.EqualTo(2));
            Assert.That(Directory.GetFiles(_directory), Is.Empty);
        }

        [Test]
        public void DeleteLeftoversWithoutDirectoryIsZero()
        {
            Assert.That(SecureTempFiles.DeleteLeftovers(), Is.Zero);
        }
    }
}
