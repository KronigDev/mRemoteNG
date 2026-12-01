using System.Data;
using System.Linq;
using System.Security;
using mRemoteNG.Config.Serializers.ConnectionSerializers.Sql;
using mRemoteNG.Connection;
using mRemoteNG.Security;
using mRemoteNG.Security.MasterKeys;
using mRemoteNG.Security.SymmetricEncryption;
using mRemoteNG.Tree;
using mRemoteNG.Tree.Root;
using NUnit.Framework;

namespace mRemoteNGTests.Config.Serializers;

public class DataTableMasterKeyTests
{
    private MasterKeyCryptographyProvider _provider;
    private ConnectionTreeModel _model;
    private ConnectionInfo _connection;

    [SetUp]
    public void Setup()
    {
        MasterKeyEnvelope envelope = MasterKeyEnvelope.Create("Tr0ub4dour&3-Kiwi-Lantern", out MasterKey key, iterations: 1000);
        _provider = new MasterKeyCryptographyProvider(key, envelope);
        _model = new ConnectionTreeModel();
        RootNodeInfo root = new(RootNodeType.Connection);
        _connection = new ConnectionInfo
        {
            Name = "sqlcon",
            Hostname = "sqlhost",
            Password = "pw-main",
            VNCProxyPassword = "pw-vnc",
            RDGatewayPassword = "pw-gateway"
        };
        _connection.Inheritance.TurnOffInheritanceCompletely();
        root.AddChild(_connection);
        _model.AddRootNode(root);
    }

    private DataTableSerializer Serializer(SaveFilter filter = null) => new(filter ?? new SaveFilter(), _provider, new SecureString());

    [Test]
    public void RowsRoundTripWithMasterKey()
    {
        DataTable table = Serializer().Serialize(_model);
        DataRow row = table.Rows.Find(_connection.ConstantID);

        foreach (string column in new[] { "Password", "VNCProxyPassword", "RDGatewayPassword" })
        {
            Assert.That((string)row[column], Does.StartWith("v3:"), column);
            Assert.That((string)row[column], Does.Not.Contain("pw-"), column);
        }

        ConnectionInfo loaded = new DataTableDeserializer(_provider, new SecureString())
            .Deserialize(table).GetRecursiveChildList().Single(c => c.Name == "sqlcon");
        Assert.That(loaded.Password, Is.EqualTo("pw-main"));
        Assert.That(loaded.VNCProxyPassword, Is.EqualTo("pw-vnc"));
        Assert.That(loaded.RDGatewayPassword, Is.EqualTo("pw-gateway"));
    }

    [Test]
    public void ChangedPasswordIsRewritten()
    {
        DataTable source = Serializer().Serialize(_model).Copy();
        source.AcceptChanges();
        _connection.VNCProxyPassword = "pw-vnc-new";

        DataTableSerializer second = Serializer();
        second.SetSourceDataTable(source);
        DataTable result = second.Serialize(_model);

        Assert.That(result.Rows.Find(_connection.ConstantID).RowState, Is.EqualTo(DataRowState.Modified));
        Assert.That(_provider.Key.Decrypt((string)result.Rows.Find(_connection.ConstantID)["VNCProxyPassword"]), Is.EqualTo("pw-vnc-new"));
    }

    [Test]
    public void SavePasswordFalseClearsAllThree()
    {
        SaveFilter filter = new() { SavePassword = false };

        DataRow row = Serializer(filter).Serialize(_model).Rows.Find(_connection.ConstantID);

        Assert.That(row["Password"], Is.EqualTo(""));
        Assert.That(row["VNCProxyPassword"], Is.EqualTo(""));
        Assert.That(row["RDGatewayPassword"], Is.EqualTo(""));
    }

    [Test]
    public void LegacyCellsStillDeserialize()
    {
        var legacy = new LegacyRijndaelCryptographyProvider();
        SecureString defaultKey = new RootNodeInfo(RootNodeType.Connection).DefaultPassword.ConvertToSecureString();
        DataTable table = new DataTableSerializer(new SaveFilter(), legacy, defaultKey).Serialize(_model);

        ConnectionInfo loaded = new DataTableDeserializer(legacy, defaultKey)
            .Deserialize(table).GetRecursiveChildList().Single(c => c.Name == "sqlcon");

        Assert.That(loaded.Password, Is.EqualTo("pw-main"));
    }

    [Test]
    public void EnvelopeIsWhatTheRootTableStores()
    {
        string stored = SqlMasterKeyMetadata.ProtectedValue(_provider);

        Assert.That(MasterKeyEnvelope.IsEnvelope(stored), Is.True);
        Assert.That(SqlMasterKeyMetadata.TryReadEnvelope(stored, out MasterKeyEnvelope envelope), Is.True);
        Assert.That(envelope.KeyId, Is.EqualTo(_provider.Envelope.KeyId));
        Assert.That(SqlMasterKeyMetadata.TryReadEnvelope("legacy-cipher", out _), Is.False);
    }
}
