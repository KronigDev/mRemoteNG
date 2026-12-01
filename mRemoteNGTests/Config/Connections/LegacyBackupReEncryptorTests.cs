using System;
using System.IO;
using System.Linq;
using System.Threading;
using System.Xml;
using mRemoteNG.Config.Connections;
using mRemoteNG.Config.Serializers.ConnectionSerializers.Xml;
using mRemoteNG.Connection;
using mRemoteNG.Security;
using mRemoteNG.Security.MasterKeys;
using mRemoteNG.Security.SymmetricEncryption;
using mRemoteNG.Tree;
using mRemoteNG.Tree.Root;
using NUnit.Framework;

namespace mRemoteNGTests.Config.Connections;

[Apartment(ApartmentState.STA)]
public class LegacyBackupReEncryptorTests
{
    private const string MasterPassword = "Tr0ub4dour&3-Kiwi-Lantern";
    private string _directory;
    private string _filePath;
    private MasterKeyCryptographyProvider _provider;

    [SetUp]
    public void Setup()
    {
        _directory = Path.Combine(Path.GetTempPath(), "mrng-reencrypt-" + Guid.NewGuid().ToString("N"));
        Directory.CreateDirectory(_directory);
        _filePath = Path.Combine(_directory, "confCons.xml");
        MasterKeyEnvelope envelope = MasterKeyEnvelope.Create(MasterPassword, out MasterKey key, iterations: 1000);
        _provider = new MasterKeyCryptographyProvider(key, envelope);
    }

    [TearDown]
    public void TearDown()
    {
        if (Directory.Exists(_directory))
            Directory.Delete(_directory, true);
    }

    private static string LegacyFile(string rootPassword)
    {
        ConnectionTreeModel model = new();
        RootNodeInfo root = new(RootNodeType.Connection);
        if (rootPassword != null) root.PasswordString = rootPassword;
        var connection = new ConnectionInfo { Name = "old", Hostname = "legacy-host", Password = "legacy-secret" };
        connection.Inheritance.TurnOffInheritanceCompletely();
        root.AddChild(connection);
        model.AddRootNode(root);
        return new XmlConnectionSerializerFactory().Build(new AeadCryptographyProvider(), model).Serialize(root);
    }

    private ConnectionTreeModel OpenWithMasterKey(string path) =>
        new XmlConnectionsDeserializer { MasterKeyResolver = new FixedKeyResolver(_provider.Key) }.Deserialize(File.ReadAllText(path), true);

    [Test]
    public void DefaultKeyBackupBecomesFormat30()
    {
        string backup = _filePath + ".20250101-1200000000.backup";
        File.WriteAllText(backup, LegacyFile(null));

        var failed = LegacyBackupReEncryptor.ReEncrypt(_filePath, _provider, null);

        Assert.That(failed, Is.Empty);
        Assert.That(File.ReadAllText(backup), Does.Not.Contain("legacy-host"));
        XmlElement root = SecureXmlHelper.LoadXmlFromString(File.ReadAllText(backup)).DocumentElement;
        Assert.That(root.GetAttribute("ConfVersion"), Is.EqualTo("3.0"));
        ConnectionInfo connection = OpenWithMasterKey(backup).GetRecursiveChildList().Single(c => c.Name == "old");
        Assert.That(connection.Password, Is.EqualTo("legacy-secret"));
    }

    [Test]
    public void BackupWithTheKnownLegacyPasswordIsReEncrypted()
    {
        string backup = _filePath + ".20250101-1200000000.backup";
        File.WriteAllText(backup, LegacyFile("Old-Root-Password-1"));

        var failed = LegacyBackupReEncryptor.ReEncrypt(_filePath, _provider, "Old-Root-Password-1");

        Assert.That(failed, Is.Empty);
        Assert.That(OpenWithMasterKey(backup).GetRecursiveChildList().Single(c => c.Name == "old").Password, Is.EqualTo("legacy-secret"));
    }

    [Test]
    public void BackupWithUnknownPasswordIsLeftUntouchedAndReported()
    {
        string backup = _filePath + ".20250101-1200000000.backup";
        string content = LegacyFile("Some-Other-Password-9");
        File.WriteAllText(backup, content);

        var failed = LegacyBackupReEncryptor.ReEncrypt(_filePath, _provider, null);

        Assert.That(failed, Is.EquivalentTo(new[] { backup }));
        Assert.That(File.ReadAllText(backup), Is.EqualTo(content));
    }

    [Test]
    public void BackupsWithACustomNameFormatAreFound()
    {
        string format = mRemoteNG.Properties.OptionsBackupPage.Default.BackupFileNameFormat;
        mRemoteNG.Properties.OptionsBackupPage.Default.BackupFileNameFormat = "{0}-{1:yyyyMMdd}.old";
        try
        {
            string backup = _filePath + "-20250101.old";
            File.WriteAllText(backup, LegacyFile(null));

            LegacyBackupReEncryptor.ReEncrypt(_filePath, _provider, null);

            Assert.That(File.ReadAllText(backup), Does.Not.Contain("legacy-host"));
        }
        finally
        {
            mRemoteNG.Properties.OptionsBackupPage.Default.BackupFileNameFormat = format;
        }
    }

    [Test]
    public void Format30BackupUnderThePreviousKeyMovesToTheNewKey()
    {
        MasterKeyEnvelope newEnvelope = MasterKeyEnvelope.Create("An0ther-Long-Passphrase!", out MasterKey newKey, iterations: 1000);
        var newProvider = new MasterKeyCryptographyProvider(newKey, newEnvelope);
        ConnectionTreeModel model = new();
        RootNodeInfo root = new(RootNodeType.Connection) { MasterKeyProvider = _provider };
        root.AddChild(new ConnectionInfo { Name = "old", Hostname = "legacy-host" });
        model.AddRootNode(root);
        string backup = _filePath + ".20250101-1200000000.backup";
        File.WriteAllText(backup, new XmlConnectionSerializerFactory().Build(_provider, model, new SaveFilter()).Serialize(root));

        var failed = LegacyBackupReEncryptor.ReEncrypt(_filePath, newProvider, null, _provider);

        Assert.That(failed, Is.Empty);
        string envelope = SecureXmlHelper.LoadXmlFromString(File.ReadAllText(backup)).DocumentElement.GetAttribute("Protected");
        Assert.That(MasterKeyEnvelope.TryParse(envelope, out MasterKeyEnvelope parsed) && parsed.KeyId == newEnvelope.KeyId, Is.True);
    }

    [Test]
    public void FormatCopyIsHandledLikeABackup()
    {
        string copy = _filePath + ".v2.9.bak";
        File.WriteAllText(copy, LegacyFile(null));

        LegacyBackupReEncryptor.ReEncrypt(_filePath, _provider, null);

        Assert.That(File.ReadAllText(copy), Does.Not.Contain("legacy-host"));
    }

    [Test]
    public void CurrentFileAndOtherFilesAreNotTouched()
    {
        string legacy = LegacyFile(null);
        File.WriteAllText(_filePath, legacy);
        string other = Path.Combine(_directory, "other.xml");
        File.WriteAllText(other, legacy);

        LegacyBackupReEncryptor.ReEncrypt(_filePath, _provider, null);

        Assert.That(File.ReadAllText(_filePath), Is.EqualTo(legacy));
        Assert.That(File.ReadAllText(other), Is.EqualTo(legacy));
    }

    [Test]
    public void Format30BackupIsLeftAsIs()
    {
        string backup = _filePath + ".20250101-1200000000.backup";
        File.WriteAllText(backup, "<?xml version=\"1.0\" encoding=\"utf-8\"?><mrng:Connections xmlns:mrng=\"http://mremoteng.org\" ConfVersion=\"3.0\">x</mrng:Connections>");
        string before = File.ReadAllText(backup);

        var failed = LegacyBackupReEncryptor.ReEncrypt(_filePath, _provider, null);

        Assert.That(failed, Is.Empty);
        Assert.That(File.ReadAllText(backup), Is.EqualTo(before));
    }

    private sealed class FixedKeyResolver(MasterKey key) : IMasterKeyResolver
    {
        public MasterKey Unlock(MasterKeyEnvelope envelope, string displayName) =>
            envelope.TryUnlock(key.ExportKeyBytes(), out MasterKey unlocked) ? unlocked : null;

        public (MasterKeyEnvelope Envelope, MasterKey Key)? CreateNew(string displayName) => null;
    }
}
