using System;
using System.Collections.Generic;
using System.Linq;
using System.Runtime.Versioning;
using System.Security;
using mRemoteNG.Config.DatabaseConnectors;
using mRemoteNG.Config.DataProviders;
using mRemoteNG.Config.Serializers;
using mRemoteNG.Config.Serializers.ConnectionSerializers.Sql;
using mRemoteNG.Config.Serializers.Versioning;
using mRemoteNG.Container;
using mRemoteNG.Security;
using mRemoteNG.Security.Authentication;
using mRemoteNG.Security.MasterKeys;
using mRemoteNG.Resources.Language;
using mRemoteNG.Security.SymmetricEncryption;
using mRemoteNG.Tools;
using mRemoteNG.Tree;
using mRemoteNG.Tree.Root;

namespace mRemoteNG.Config.Connections
{
    [SupportedOSPlatform("windows")]
    public class SqlConnectionsLoader(
        IDeserializer<string, IEnumerable<LocalConnectionPropertiesModel>> localConnectionPropertiesDeserializer,
        IDataProvider<string> dataProvider) : IConnectionsLoader
    {
        private readonly IDeserializer<string, IEnumerable<LocalConnectionPropertiesModel>> _localConnectionPropertiesDeserializer = localConnectionPropertiesDeserializer.ThrowIfNull(nameof(localConnectionPropertiesDeserializer));

        private readonly IDataProvider<string> _dataProvider = dataProvider.ThrowIfNull(nameof(dataProvider));

        private Func<Optional<SecureString>> AuthenticationRequestor { get; set; } = () => MiscTools.PasswordDialog("", false);

        /// <summary>Unlocks a database saved under a master key; replaceable for tests.</summary>
        public IMasterKeyResolver MasterKeyResolver { get; set; } = new InteractiveMasterKeyResolver();

        public ConnectionTreeModel Load()
        {
            IDatabaseConnector connector = DatabaseConnectorFactory.DatabaseConnectorFromSettings();
            SqlDataProvider dataProvider = new(connector);
            SqlDatabaseMetaDataRetriever metaDataRetriever = new();
            SqlDatabaseVersionVerifier databaseVersionVerifier = new(connector);
            LegacyRijndaelCryptographyProvider cryptoProvider = new();
            SqlConnectionListMetaData metaData = metaDataRetriever.GetDatabaseMetaData(connector) ?? HandleFirstRun(metaDataRetriever, connector);

            // Without this the caller sees a bare NullReferenceException from GetDecryptionKey.
            if (metaData == null)
                throw new InvalidOperationException("Could not read the connection list metadata from the database");

            if (SqlMasterKeyMetadata.TryReadEnvelope(metaData.Protected, out MasterKeyEnvelope envelope))
                return LoadWithMasterKey(envelope, metaData, databaseVersionVerifier, dataProvider);

            Optional<SecureString> decryptionKey = GetDecryptionKey(metaData);

            if (!decryptionKey.Any())
                throw new Exception("Could not load SQL connections");

            databaseVersionVerifier.VerifyDatabaseVersion(metaData.ConfVersion);
            System.Data.DataTable dataTable = dataProvider.Load();
            DataTableDeserializer deserializer = new(cryptoProvider, decryptionKey.First());
            ConnectionTreeModel connectionTree = deserializer.Deserialize(dataTable);
            RootNodeInfo legacyRoot = connectionTree.RootNodes.OfType<RootNodeInfo>().First();
            // Kept so a strong old password can become the master password (MasterPasswordEnforcer).
            string legacyPassword = decryptionKey.First().ConvertToUnsecureString();
            if (legacyPassword != legacyRoot.DefaultPassword)
                legacyRoot.PasswordString = legacyPassword;
            ApplyLocalConnectionProperties(legacyRoot);
            return connectionTree;
        }

        private ConnectionTreeModel LoadWithMasterKey(MasterKeyEnvelope envelope, SqlConnectionListMetaData metaData,
                                                      SqlDatabaseVersionVerifier databaseVersionVerifier, SqlDataProvider dataProvider)
        {
            MasterKey key = MasterKeyResolver.Unlock(envelope, Language.SQLServer.TrimEnd(':'));
            if (key == null)
                throw new Exception("Could not load SQL connections");

            MasterKeyCryptographyProvider provider = new(key, envelope);
            databaseVersionVerifier.VerifyDatabaseVersion(metaData.ConfVersion);
            System.Data.DataTable dataTable = dataProvider.Load();
            ConnectionTreeModel connectionTree = new DataTableDeserializer(provider, new SecureString()).Deserialize(dataTable);
            RootNodeInfo root = connectionTree.RootNodes.OfType<RootNodeInfo>().First();
            root.MasterKeyProvider = provider;
            root.Password = true;
            ApplyLocalConnectionProperties(root);
            return connectionTree;
        }

        private Optional<SecureString> GetDecryptionKey(SqlConnectionListMetaData metaData)
        {
            LegacyRijndaelCryptographyProvider cryptographyProvider = new();
            string cipherText = metaData.Protected;
            PasswordAuthenticator authenticator = new(cryptographyProvider, cipherText, AuthenticationRequestor);
            bool authenticated = authenticator.Authenticate(new RootNodeInfo(RootNodeType.Connection).DefaultPassword.ConvertToSecureString());

            return authenticated ? authenticator.LastAuthenticatedPassword : Optional<SecureString>.Empty;
        }

        private void ApplyLocalConnectionProperties(ContainerInfo rootNode)
        {
            string localPropertiesXml = _dataProvider.Load();
            IEnumerable<LocalConnectionPropertiesModel> localConnectionProperties = _localConnectionPropertiesDeserializer.Deserialize(localPropertiesXml);

            rootNode
                .GetRecursiveChildList()
                .Join(localConnectionProperties,
                      con => con.ConstantID,
                      locals => locals.ConnectionId,
                      (con, locals) => new {Connection = con, LocalProperties = locals})
                .ForEach(x =>
                {
                    x.Connection.PleaseConnect = x.LocalProperties.Connected;
                    x.Connection.Favorite = x.LocalProperties.Favorite;
                    if (x.Connection is ContainerInfo container)
                        container.IsExpanded = x.LocalProperties.Expanded;
                });
        }

        private SqlConnectionListMetaData HandleFirstRun(SqlDatabaseMetaDataRetriever metaDataRetriever, IDatabaseConnector connector)
        {
	        metaDataRetriever.WriteDatabaseMetaData(new RootNodeInfo(RootNodeType.Connection), connector);
	        return metaDataRetriever.GetDatabaseMetaData(connector);
		}
    }
}