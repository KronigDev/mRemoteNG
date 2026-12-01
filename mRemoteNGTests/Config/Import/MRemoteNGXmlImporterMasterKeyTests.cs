using System;
using System.IO;
using System.Threading;
using mRemoteNG.Config.Import;
using mRemoteNG.Config.Serializers.ConnectionSerializers.Xml;
using mRemoteNG.Connection;
using mRemoteNG.Container;
using mRemoteNG.Security;
using mRemoteNG.Security.MasterKeys;
using mRemoteNG.Tree;
using mRemoteNG.Tree.Root;
using NSubstitute;
using NUnit.Framework;

namespace mRemoteNGTests.Config.Import
{
    [Apartment(ApartmentState.STA)]
    public class MRemoteNGXmlImporterMasterKeyTests
    {
        private string _directory;
        private string _file;
        private MasterKeyEnvelope _envelope;
        private MasterKey _key;

        [SetUp]
        public void Setup()
        {
            _directory = Path.Combine(Path.GetTempPath(), "mrng-import-" + Guid.NewGuid().ToString("N"));
            Directory.CreateDirectory(_directory);
            _file = Path.Combine(_directory, "shared.xml");
            _envelope = MasterKeyEnvelope.Create("Tr0ub4dour&3-Kiwi-Lantern", out _key, iterations: 1000);
            ConnectionTreeModel model = new();
            RootNodeInfo root = new(RootNodeType.Connection) { MasterKeyProvider = new MasterKeyCryptographyProvider(_key, _envelope) };
            root.AddChild(new ConnectionInfo { Name = "imported", Hostname = "srv" });
            model.AddRootNode(root);
            File.WriteAllText(_file, new XmlConnectionSerializerFactory().Build(root.MasterKeyProvider, model, new SaveFilter()).Serialize(root));
        }

        [TearDown]
        public void Teardown()
        {
            if (Directory.Exists(_directory))
                Directory.Delete(_directory, true);
        }

        [Test]
        public void PromptShowsTheFileName()
        {
            IMasterKeyResolver resolver = Substitute.For<IMasterKeyResolver>();
            resolver.Unlock(Arg.Any<MasterKeyEnvelope>(), Arg.Any<string>()).Returns(call =>
            {
                ((MasterKeyEnvelope)call[0]).TryUnlock(_key.ExportKeyBytes(), out MasterKey key);
                return key;
            });
            ContainerInfo destination = new();

            new MRemoteNGXmlImporter { MasterKeyResolver = resolver }.Import(_file, destination);

            resolver.Received(1).Unlock(Arg.Any<MasterKeyEnvelope>(), "shared.xml");
            Assert.That(destination.Children, Has.Count.EqualTo(1));
        }

        [Test]
        public void CancelledUnlockImportsNothingAndDoesNotThrow()
        {
            IMasterKeyResolver resolver = Substitute.For<IMasterKeyResolver>();
            resolver.Unlock(Arg.Any<MasterKeyEnvelope>(), Arg.Any<string>()).Returns((MasterKey)null);
            ContainerInfo destination = new();

            Assert.DoesNotThrow(() => new MRemoteNGXmlImporter { MasterKeyResolver = resolver }.Import(_file, destination));
            Assert.That(destination.Children, Is.Empty);
        }
    }
}
