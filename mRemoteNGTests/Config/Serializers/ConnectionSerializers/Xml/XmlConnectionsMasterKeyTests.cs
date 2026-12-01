using System;
using System.IO;
using System.Linq;
using System.Threading;
using System.Xml;
using mRemoteNG.App;
using mRemoteNG.Config.Connections;
using mRemoteNG.Config.Putty;
using mRemoteNG.Config.Serializers.ConnectionSerializers.Xml;
using mRemoteNG.Connection;
using mRemoteNG.Messages;
using mRemoteNG.Security;
using mRemoteNG.Security.MasterKeys;
using mRemoteNG.Security.SymmetricEncryption;
using mRemoteNG.Tree;
using mRemoteNG.Tree.Root;
using NSubstitute;
using NUnit.Framework;

namespace mRemoteNGTests.Config.Serializers.ConnectionSerializers.Xml;

[Apartment(ApartmentState.STA)]
public class XmlConnectionsMasterKeyTests
{
    private const string MasterPassword = "Tr0ub4dour&3-Kiwi-Lantern";
    private ConnectionTreeModel _model;
    private RootNodeInfo _root;
    private MasterKeyEnvelope _envelope;
    private MasterKey _key;
    private string _directory;

    [SetUp]
    public void Setup()
    {
        _envelope = MasterKeyEnvelope.Create(MasterPassword, out _key, iterations: 1000);
        _model = new ConnectionTreeModel();
        _root = new RootNodeInfo(RootNodeType.Connection)
        {
            MasterKeyProvider = new MasterKeyCryptographyProvider(_key, _envelope)
        };
        var connection = new ConnectionInfo { Name = "con1", Hostname = "srv01", Password = "s3cret!" };
        // Other tests change the global default inheritance; this connection keeps its own password.
        connection.Inheritance.TurnOffInheritanceCompletely();
        _root.AddChild(connection);
        _model.AddRootNode(_root);
        _directory = Path.Combine(Path.GetTempPath(), "mrng-mk-" + Guid.NewGuid().ToString("N"));
        Directory.CreateDirectory(_directory);
    }

    [TearDown]
    public void TearDown()
    {
        if (Directory.Exists(_directory))
            Directory.Delete(_directory, true);
    }

    private string Serialize() =>
        new XmlConnectionSerializerFactory().Build(_root.MasterKeyProvider, _model, new SaveFilter()).Serialize(_root);

    [Test]
    public void SavedFileIsVersion30AndFullyEncrypted()
    {
        string xml = Serialize();
        XmlDocument document = SecureXmlHelper.LoadXmlFromString(xml);
        XmlElement root = document.DocumentElement;

        Assert.That(root.GetAttribute("ConfVersion"), Is.EqualTo("3.0"));
        Assert.That(root.GetAttribute("KeyProtection"), Is.EqualTo("MasterKey"));
        Assert.That(root.GetAttribute("FullFileEncryption"), Is.EqualTo("true"));
        Assert.That(MasterKeyEnvelope.TryParse(root.GetAttribute("Protected"), out _), Is.True);
        Assert.That(xml, Does.Not.Contain("srv01"));
        Assert.That(xml, Does.Not.Contain("s3cret!"));
        Assert.That(xml, Does.Not.Contain("con1"));
    }

    [Test]
    public void SavedFileCannotBeOpenedWithDefaultKey()
    {
        XmlElement root = SecureXmlHelper.LoadXmlFromString(Serialize()).DocumentElement;
        string body = root.InnerText;
        var defaultKey = new RootNodeInfo(RootNodeType.Connection).DefaultPassword.ConvertToSecureString();

        Assert.That(() => new LegacyRijndaelCryptographyProvider().Decrypt(body, defaultKey), Throws.Exception);
        Assert.That(() => new AeadCryptographyProvider().Decrypt(body, defaultKey), Throws.Exception);
        Assert.That(_root.MasterKeyProvider.DecryptBody(body), Does.Contain("srv01"));
        Assert.That(() => _key.Decrypt(body), Throws.Exception, "the body is bound to the root");
    }

    [Test]
    public void SaverRefusesWithoutMasterKey()
    {
        string path = Path.Combine(_directory, "confCons.xml");
        File.WriteAllText(path, "existing content");
        _root.MasterKeyProvider = null;

        Assert.Throws<MasterPasswordRequiredException>(() => new XmlConnectionsSaver(path, new SaveFilter()).Save(_model));
        Assert.That(File.ReadAllText(path), Is.EqualTo("existing content"));
    }

    [Test]
    public void BackgroundSaveWithoutKeyIsReported()
    {
        string path = Path.Combine(_directory, "confCons.xml");
        File.WriteAllText(path, "existing content");
        _root.MasterKeyProvider = null;
        int before = Runtime.MessageCollector.Messages.Count(m => m.Class == MessageClass.ErrorMsg);
        var service = new ConnectionsService(PuttySessionsManager.Instance);

        Assert.DoesNotThrow(() => service.SaveConnections(_model, false, new SaveFilter(), path, forceSave: true));

        Assert.That(File.ReadAllText(path), Is.EqualTo("existing content"));
        Assert.That(Runtime.MessageCollector.Messages.Count(m => m.Class == MessageClass.ErrorMsg), Is.GreaterThan(before));
    }

    [Test]
    public void SaverWritesVersion30File()
    {
        string path = Path.Combine(_directory, "confCons.xml");

        new XmlConnectionsSaver(path, new SaveFilter()).Save(_model);

        XmlElement root = SecureXmlHelper.LoadXmlFromString(File.ReadAllText(path)).DocumentElement;
        Assert.That(root.GetAttribute("ConfVersion"), Is.EqualTo("3.0"));
        Assert.That(File.ReadAllText(path), Does.Not.Contain("srv01"));
    }

    [Test]
    public void NoFormatCopyWhenUpgradingTo30()
    {
        string path = Path.Combine(_directory, "confCons.xml");
        string legacy = new XmlConnectionSerializerFactory().Build(new AeadCryptographyProvider(), _model).Serialize(_root);
        File.WriteAllText(path, legacy);

        new XmlConnectionsSaver(path, new SaveFilter()).Save(_model);

        Assert.That(Directory.GetFiles(_directory, "*.v2.9.bak"), Is.Empty);
    }

    private ConnectionTreeModel Load(string xml, IMasterKeyResolver resolver) =>
        new XmlConnectionsDeserializer { MasterKeyResolver = resolver, DisplayName = "confCons.xml" }.Deserialize(xml);

    [Test]
    public void RoundTripThroughFile()
    {
        IMasterKeyResolver resolver = Substitute.For<IMasterKeyResolver>();
        resolver.Unlock(Arg.Any<MasterKeyEnvelope>(), "confCons.xml").Returns(call =>
        {
            ((MasterKeyEnvelope)call[0]).TryUnlock(MasterPassword, out MasterKey key);
            return key;
        });

        ConnectionTreeModel loaded = Load(Serialize(), resolver);

        ConnectionInfo connection = loaded.GetRecursiveChildList().Single(c => c.Name == "con1");
        Assert.That(connection.Hostname, Is.EqualTo("srv01"));
        Assert.That(connection.Password, Is.EqualTo("s3cret!"));
        RootNodeInfo loadedRoot = loaded.RootNodes.OfType<RootNodeInfo>().Single();
        Assert.That(loadedRoot.MasterKeyProvider, Is.Not.Null);
        Assert.That(loadedRoot.MasterKeyProvider.Envelope.KeyId, Is.EqualTo(_envelope.KeyId));
        Assert.That(loadedRoot.Password, Is.True);
    }

    [Test]
    public void ResolverReturnsNullGivesNull()
    {
        IMasterKeyResolver resolver = Substitute.For<IMasterKeyResolver>();
        resolver.Unlock(Arg.Any<MasterKeyEnvelope>(), Arg.Any<string>()).Returns((MasterKey)null);

        Assert.That(Load(Serialize(), resolver), Is.Null);
    }

    [Test]
    public void TamperedEnvelopeGivesNoTree()
    {
        XmlDocument document = SecureXmlHelper.LoadXmlFromString(Serialize());
        document.DocumentElement.SetAttribute("Protected", "mrng3$garbage");
        IMasterKeyResolver resolver = Substitute.For<IMasterKeyResolver>();

        ConnectionTreeModel loaded = null;
        try
        {
            loaded = Load(document.OuterXml, resolver);
        }
        catch (Exception)
        {
        }

        Assert.That(loaded, Is.Null);
        resolver.DidNotReceiveWithAnyArgs().Unlock(default, default);
    }

    [Test]
    public void TamperedBodyGivesNoTree()
    {
        XmlDocument document = SecureXmlHelper.LoadXmlFromString(Serialize());
        string body = document.DocumentElement.InnerText;
        document.DocumentElement.InnerText = body.Substring(0, body.Length - 8) + "AAAAAAA=";
        IMasterKeyResolver resolver = Substitute.For<IMasterKeyResolver>();
        resolver.Unlock(Arg.Any<MasterKeyEnvelope>(), Arg.Any<string>()).Returns(_key);

        ConnectionTreeModel loaded = null;
        try
        {
            loaded = Load(document.OuterXml, resolver);
        }
        catch (Exception)
        {
        }

        Assert.That(loaded, Is.Null);
    }

    [Test]
    public void StaleRememberedKeyFallsBackToPrompt()
    {
        var store = new RememberedMasterKeyStore(Path.Combine(_directory, "keys"));
        MasterKeyEnvelope oldEnvelope = MasterKeyEnvelope.Create("Old-Passphrase-Kiwi-2024!", out MasterKey oldKey, iterations: 1000);
        store.Remember(oldEnvelope, oldKey);
        int prompts = 0;
        var resolver = new InteractiveMasterKeyResolver(store, (_, _) =>
        {
            prompts++;
            return new MasterPasswordAnswer(MasterPassword, false);
        }, iterations: 1000);

        ConnectionTreeModel loaded = Load(Serialize(), resolver);

        Assert.That(loaded, Is.Not.Null);
        Assert.That(prompts, Is.EqualTo(1));
    }

    [Test]
    public void LegacyFileLoadsWithoutMasterKey()
    {
        string legacy = new XmlConnectionSerializerFactory().Build(new AeadCryptographyProvider(), _model).Serialize(_root);
        IMasterKeyResolver resolver = Substitute.For<IMasterKeyResolver>();

        ConnectionTreeModel loaded = Load(legacy, resolver);

        Assert.That(loaded.GetRecursiveChildList().Single(c => c.Name == "con1").Password, Is.EqualTo("s3cret!"));
        Assert.That(loaded.RootNodes.OfType<RootNodeInfo>().Single().MasterKeyProvider, Is.Null);
        resolver.DidNotReceiveWithAnyArgs().Unlock(default, default);
    }

    [Test]
    public void FailedImportDoesNotStopSavingTheOpenFile()
    {
        bool saved = Runtime.ConnectionsService.IsConnectionsFileLoaded;
        Runtime.ConnectionsService.IsConnectionsFileLoaded = true;
        try
        {
            Assert.That(() => new XmlConnectionsDeserializer().Deserialize("<mrng:Connections xmlns:mrng=\"http://mremoteng.org\" ConfVersion=\"2.9\" Protected=\"broken\"><Node", true), Throws.Exception);

            Assert.That(Runtime.ConnectionsService.IsConnectionsFileLoaded, Is.True);
        }
        finally
        {
            Runtime.ConnectionsService.IsConnectionsFileLoaded = saved;
        }
    }

    [Test]
    public void CancelledUnlockDoesNotStopSavingTheOpenFile()
    {
        bool saved = Runtime.ConnectionsService.IsConnectionsFileLoaded;
        Runtime.ConnectionsService.IsConnectionsFileLoaded = true;
        IMasterKeyResolver resolver = Substitute.For<IMasterKeyResolver>();
        resolver.Unlock(Arg.Any<MasterKeyEnvelope>(), Arg.Any<string>()).Returns((MasterKey)null);
        try
        {
            Assert.That(Load(Serialize(), resolver), Is.Null);

            Assert.That(Runtime.ConnectionsService.IsConnectionsFileLoaded, Is.True);
        }
        finally
        {
            Runtime.ConnectionsService.IsConnectionsFileLoaded = saved;
        }
    }

    private IMasterKeyResolver KeyResolver()
    {
        IMasterKeyResolver resolver = Substitute.For<IMasterKeyResolver>();
        resolver.Unlock(Arg.Any<MasterKeyEnvelope>(), Arg.Any<string>()).Returns(call =>
        {
            ((MasterKeyEnvelope)call[0]).TryUnlock(MasterPassword, out MasterKey key);
            return key;
        });
        return resolver;
    }

    private static ConnectionTreeModel LoadOrNull(Func<ConnectionTreeModel> load)
    {
        try
        {
            return load();
        }
        catch (Exception)
        {
            return null;
        }
    }

    [Test]
    public void PlainBodyIn30FileIsRejected()
    {
        XmlDocument document = SecureXmlHelper.LoadXmlFromString(Serialize());
        document.DocumentElement.SetAttribute("FullFileEncryption", "false");
        document.DocumentElement.InnerXml = "<Node Name=\"injected\" Type=\"Connection\" Hostname=\"attacker.example\" />";

        ConnectionTreeModel loaded = LoadOrNull(() => Load(document.OuterXml, KeyResolver()));

        Assert.That(loaded?.GetRecursiveChildList().Any(c => c.Name == "injected") ?? false, Is.False);
        Assert.That(loaded, Is.Null);
    }

    [Test]
    public void BodyNotBoundToTheRootIsRejected()
    {
        XmlDocument document = SecureXmlHelper.LoadXmlFromString(Serialize());
        document.DocumentElement.InnerText = _key.Encrypt("<Node Name=\"injected\" Type=\"Connection\" Hostname=\"attacker.example\" />");

        Assert.That(LoadOrNull(() => Load(document.OuterXml, KeyResolver())), Is.Null);
    }

    [Test]
    public void Version30WithoutMasterKeyMarkerIsRejected()
    {
        XmlDocument document = SecureXmlHelper.LoadXmlFromString(Serialize());
        document.DocumentElement.RemoveAttribute("KeyProtection");

        Assert.That(LoadOrNull(() => Load(document.OuterXml, KeyResolver())), Is.Null);
    }
}
