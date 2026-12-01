using System;
using System.IO;
using System.Linq;
using System.Threading;
using System.Xml;
using mRemoteNG.App;
using mRemoteNG.Config.Putty;
using mRemoteNG.Config.Serializers.ConnectionSerializers.Xml;
using mRemoteNG.Connection;
using mRemoteNG.Security;
using mRemoteNG.Security.MasterKeys;
using mRemoteNG.Security.SymmetricEncryption;
using mRemoteNG.Tree;
using mRemoteNG.Tree.Root;
using NSubstitute;
using NUnit.Framework;

namespace mRemoteNGTests.Connection
{
    /// <summary>The master password as the connections service uses it: new files, migration, change.</summary>
    [Apartment(ApartmentState.STA)]
    [NonParallelizable]
    public class ConnectionsServiceMasterKeyTests
    {
        private const string Strong = "Tr0ub4dour&3-Kiwi-Lantern";
        private string _directory;
        private string _file;
        private IMasterKeyResolver _resolver;
        private ConnectionsService _service;

        [SetUp]
        public void Setup()
        {
            _directory = Path.Combine(Path.GetTempPath(), "mrng-service-" + Guid.NewGuid().ToString("N"));
            Directory.CreateDirectory(_directory);
            _file = Path.Combine(_directory, "confCons.xml");
            _resolver = Substitute.For<IMasterKeyResolver>();
            _service = new ConnectionsService(PuttySessionsManager.Instance)
            {
                MasterPasswordEnforcer = new MasterPasswordEnforcer(_resolver, new RememberedMasterKeyStore(Path.Combine(_directory, "keys")), iterations: 1000),
                MasterKeyResolver = _resolver // never a dialog in a test
            };
        }

        [TearDown]
        public void Teardown()
        {
            if (Directory.Exists(_directory))
                Directory.Delete(_directory, true);
        }

        private void ResolverCreates(string password) =>
            _resolver.CreateNew(Arg.Any<string>()).Returns(_ =>
            {
                MasterKeyEnvelope envelope = MasterKeyEnvelope.Create(password, out MasterKey key, 1000);
                return (envelope, key);
            });

        private static string Version(string path) =>
            SecureXmlHelper.LoadXmlFromString(File.ReadAllText(path)).DocumentElement.GetAttribute("ConfVersion");

        private static string LegacyFile()
        {
            ConnectionTreeModel model = new();
            RootNodeInfo root = new(RootNodeType.Connection);
            var connection = new ConnectionInfo { Name = "old", Hostname = "legacy-host", Password = "legacy-secret" };
            connection.Inheritance.TurnOffInheritanceCompletely();
            root.AddChild(connection);
            model.AddRootNode(root);
            return new XmlConnectionSerializerFactory().Build(new AeadCryptographyProvider(), model).Serialize(root);
        }

        [Test]
        public void CancelledNewFileIsNotCreatedAndReported()
        {
            _resolver.CreateNew(Arg.Any<string>()).Returns(((MasterKeyEnvelope, MasterKey)?)null);

            Assert.That(_service.NewConnectionsFile(_file), Is.False);
            Assert.That(File.Exists(_file), Is.False);
        }

        [Test]
        public void NewFileIsSavedInFormat30()
        {
            ResolverCreates(Strong);

            Assert.That(_service.NewConnectionsFile(_file), Is.True);
            Assert.That(Version(_file), Is.EqualTo("3.0"));
        }

        [Test]
        public void MigrationWithABrokenBackupStillSaves()
        {
            File.WriteAllText(_file, LegacyFile());
            File.WriteAllText(_file + ".20250101-1200000000.backup", "<mrng:Connections broken");
            ResolverCreates(Strong);

            _service.LoadConnections(false, false, _file);

            Assert.That(Version(_file), Is.EqualTo("3.0"));
            Assert.That(_service.IsConnectionsFileLoaded, Is.True);
            File.WriteAllText(_file, "overwritten");
            _service.SaveConnections();
            Assert.That(Version(_file), Is.EqualTo("3.0"), "saving must still work after the broken backup");
        }

        [Test]
        public void ChangeMasterPasswordReEncryptsBackupsUnderTheNewKey()
        {
            ResolverCreates(Strong);
            _service.NewConnectionsFile(_file);
            _service.SaveConnections(); // makes a rolling backup under the first key
            string[] backups = Directory.GetFiles(_directory, "confCons.xml.*");
            Assert.That(backups, Is.Not.Empty);
            ResolverCreates("An0ther-Long-Passphrase!");

            Assert.That(_service.ChangeMasterPassword(), Is.True);

            MasterKeyCryptographyProvider current = _service.ConnectionTreeModel.RootNodes.OfType<RootNodeInfo>().First().MasterKeyProvider;
            foreach (string backup in backups)
            {
                string envelope = SecureXmlHelper.LoadXmlFromString(File.ReadAllText(backup)).DocumentElement.GetAttribute("Protected");
                Assert.That(MasterKeyEnvelope.TryParse(envelope, out MasterKeyEnvelope parsed), Is.True, backup);
                Assert.That(parsed.KeyId, Is.EqualTo(current.Envelope.KeyId), backup);
            }
        }

        [Test]
        public void ChangeMasterPasswordThatCannotBeSavedKeepsTheOldKey()
        {
            ResolverCreates(Strong);
            _service.NewConnectionsFile(_file);
            RootNodeInfo root = _service.ConnectionTreeModel.RootNodes.OfType<RootNodeInfo>().First();
            MasterKeyEnvelope before = root.MasterKeyProvider.Envelope;
            Directory.Delete(_directory, true);
            Directory.CreateDirectory(_file); // a folder where the file should be: the save fails
            ResolverCreates("An0ther-Long-Passphrase!");

            Assert.That(_service.ChangeMasterPassword(), Is.False);
            Assert.That(root.MasterKeyProvider.Envelope, Is.SameAs(before));
        }

        [Test]
        public void CancelledMasterPasswordDoesNotOpenAnOldFile()
        {
            string legacy = LegacyFile();
            File.WriteAllText(_file, legacy);
            _resolver.CreateNew(Arg.Any<string>()).Returns(((MasterKeyEnvelope, MasterKey)?)null);
            string shownMessage = null;
            _service.LoadFailedDialog = (_, message, _) => shownMessage = message;

            _service.LoadConnections(false, false, _file);

            Assert.That(_service.ConnectionTreeModel, Is.Null);
            Assert.That(_service.IsConnectionsFileLoaded, Is.False);
            Assert.That(shownMessage, Does.Contain("master password"));
            Assert.That(File.ReadAllText(_file), Is.EqualTo(legacy));
        }
    }
}
