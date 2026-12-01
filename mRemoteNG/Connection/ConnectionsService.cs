using System;
using System.IO;
using System.Threading;
using System.Windows.Forms;
using mRemoteNG.App;
using mRemoteNG.App.Info;
using mRemoteNG.Config;
using mRemoteNG.Config.Connections;
using mRemoteNG.Config.Connections.Multiuser;
using mRemoteNG.Config.DataProviders;
using mRemoteNG.Config.Putty;
using mRemoteNG.Connection.Protocol;
using mRemoteNG.Messages;
using mRemoteNG.Security;
using mRemoteNG.Tools;
using mRemoteNG.Tree;
using mRemoteNG.Tree.Root;
using mRemoteNG.UI;
using mRemoteNG.Resources.Language;
using System.Runtime.Versioning;
using mRemoteNG.Config.Serializers.ConnectionSerializers.Sql;
using mRemoteNG.Properties;
using mRemoteNG.Config.UserProfiles;
using mRemoteNG.Config.Serializers.ConnectionSerializers.Xml;
using mRemoteNG.Security.Factories;
using mRemoteNG.Security.MasterKeys;
using System.Linq;

namespace mRemoteNG.Connection
{
    [SupportedOSPlatform("windows")]
    public class ConnectionsService(PuttySessionsManager puttySessionsManager)
    {
        private static readonly object SaveLock = new();
        private readonly PuttySessionsManager _puttySessionsManager = puttySessionsManager ?? throw new ArgumentNullException(nameof(puttySessionsManager));
        private readonly IDataProvider<string> _localConnectionPropertiesDataProvider = new FileDataProvider(Path.Combine(SettingsFileInfo.SettingsPath, SettingsFileInfo.LocalConnectionProperties));
        private readonly LocalConnectionPropertiesXmlSerializer _localConnectionPropertiesSerializer = new LocalConnectionPropertiesXmlSerializer();
        private bool _batchingSaves = false;
        private bool _saveRequested = false;
        private bool _saveAsyncRequested = false;

        public bool IsConnectionsFileLoaded { get; set; }
        public bool UsingDatabase { get; private set; }
        public string ConnectionFileName { get; private set; }
        public IConnectionProfileDataProvider ProfileDataProvider { get; set; }
        public RemoteConnectionsSyncronizer RemoteConnectionsSyncronizer { get; set; }
        public DateTime LastSqlUpdate { get; set; }
		public DateTime LastFileUpdate { get; set; }

        public ConnectionTreeModel ConnectionTreeModel { get; private set; }

        private MasterPasswordEnforcer? _masterPasswordEnforcer;
        private MasterKeyCryptographyProvider? _keyForNextLoad;

        /// <summary>Shown when connections cannot be opened (file name, message, show cancel); replaceable for tests.</summary>
        public Action<string, string, bool> LoadFailedDialog { get; set; } = DialogFactory.ShowLoadConnectionsFailedDialog;
        private IMasterKeyResolver? _masterKeyResolver;

        /// <summary>Unlocks files and databases in format 3.0 (remembered key or prompt); replaceable for tests.</summary>
        public IMasterKeyResolver MasterKeyResolver
        {
            get => _masterKeyResolver ??= new InteractiveMasterKeyResolver();
            set => _masterKeyResolver = value;
        }

        /// <summary>Sets or asks for the master password; replaceable for tests.</summary>
        public MasterPasswordEnforcer MasterPasswordEnforcer
        {
            get => _masterPasswordEnforcer ??= new MasterPasswordEnforcer();
            set => _masterPasswordEnforcer = value;
        }

        /// <returns>False when the file was not created (no master password set, or it failed).</returns>
        public bool NewConnectionsFile(string filename)
        {
            try
            {
                filename.ThrowIfNullOrEmpty(nameof(filename));
                ConnectionTreeModel newConnectionsModel = new();
                RootNodeInfo rootNode = new(RootNodeType.Connection);
                newConnectionsModel.AddRootNode(rootNode);
                if (!MasterPasswordEnforcer.EnsureMasterKey(rootNode, Path.GetFileName(filename)))
                {
                    Runtime.MessageCollector.AddMessage(MessageClass.WarningMsg, Language.MasterPasswordNotSet);
                    return false;
                }
                if (!SaveConnections(newConnectionsModel, false, new SaveFilter(), filename, true))
                    return false;
                _keyForNextLoad = rootNode.MasterKeyProvider;
                try
                {
                    LoadConnections(false, false, filename);
                }
                finally
                {
                    _keyForNextLoad = null;
                }
                return true;
            }
            catch (Exception ex)
            {
                Runtime.MessageCollector.AddExceptionMessage(Language.CouldNotCreateNewConnectionsFile, ex);
                return false;
            }
        }

        public ConnectionInfo CreateQuickConnect(string connectionString, ProtocolType protocol)
        {
            try
            {
                UriBuilder uriBuilder = new()
                {
                    Scheme = "dummyscheme"
                };

                if (connectionString.Contains("@"))
                {
                    string[] x = connectionString.Split('@');
                    uriBuilder.UserName = x[0];
                    connectionString = x[1];
                }
                if (connectionString.Contains(":"))
                {
                    string[] x = connectionString.Split(':');
                    connectionString = x[0];
                    uriBuilder.Port = Convert.ToInt32(x[1]);
                }

                uriBuilder.Host = connectionString;

                ConnectionInfo newConnectionInfo = new();
                newConnectionInfo.CopyFrom(DefaultConnectionInfo.Instance);

                newConnectionInfo.Name = Properties.OptionsTabsPanelsPage.Default.IdentifyQuickConnectTabs
                    ? string.Format(Language.Quick, uriBuilder.Host)
                    : uriBuilder.Host;

                newConnectionInfo.Protocol = protocol;
                newConnectionInfo.Hostname = uriBuilder.Host;
                newConnectionInfo.Username = uriBuilder.UserName;

                if (uriBuilder.Port == -1)
                {
                    newConnectionInfo.SetDefaultPort();
                }
                else
                {
                    newConnectionInfo.Port = uriBuilder.Port;
                }

                if (string.IsNullOrEmpty(newConnectionInfo.Panel))
                    newConnectionInfo.Panel = Language.General;

                newConnectionInfo.IsQuickConnect = true;

                return newConnectionInfo;
            }
            catch (Exception ex)
            {
                Runtime.MessageCollector.AddExceptionMessage(Language.QuickConnectFailed, ex);
                return null;
            }
        }

        /// <summary>
        /// Load connections from a source. <see cref="connectionFileName"/> is ignored if
        /// <see cref="useDatabase"/> is true.
        /// </summary>
        /// <param name="useDatabase"></param>
        /// <param name="import"></param>
        /// <param name="connectionFileName"></param>
        public void LoadConnections(bool useDatabase, bool import, string connectionFileName)
        {
            ConnectionTreeModel oldConnectionTreeModel = ConnectionTreeModel;
            bool oldIsUsingDatabaseValue = UsingDatabase;

            IConnectionsLoader connectionLoader;
            if (ProfileDataProvider is not null)
                connectionLoader = new ProfileConnectionsLoader(ProfileDataProvider);
            else if (useDatabase)
                connectionLoader = new SqlConnectionsLoader(_localConnectionPropertiesSerializer, _localConnectionPropertiesDataProvider)
                {
                    MasterKeyResolver = new OpenKeyFirstResolver(MasterKeyResolver,
                        () => UsingDatabase ? ConnectionTreeModel?.RootNodes.OfType<RootNodeInfo>().FirstOrDefault()?.MasterKeyProvider : null)
                };
            else
                connectionLoader = new XmlConnectionsLoader(connectionFileName)
                {
                    // A file just created under a new master password opens without asking for it again.
                    MasterKeyResolver = new OpenKeyFirstResolver(MasterKeyResolver, () => _keyForNextLoad)
                };

            ConnectionTreeModel newConnectionTreeModel = connectionLoader.Load();

            if (useDatabase)
                LastSqlUpdate = DateTime.Now.ToUniversalTime();

            if (newConnectionTreeModel == null)
            {
                LoadFailedDialog(connectionFileName, "Decrypting connection file failed", IsConnectionsFileLoaded);
                return;
            }

            // A file from an older version is only opened once it has a master password: there is
            // no state in which connections are open but cannot be saved.
            if (!import && !MoveToMasterKey(newConnectionTreeModel, useDatabase, connectionFileName))
            {
                LoadFailedDialog(connectionFileName, Language.MasterPasswordRequiredToOpen, IsConnectionsFileLoaded);
                return;
            }

            IsConnectionsFileLoaded = true;
            ConnectionFileName = connectionFileName;
            Properties.OptionsConnectionsPage.Default.ConnectionFilePath = connectionFileName;

            UsingDatabase = useDatabase;

            if (!import)
            {
                _puttySessionsManager.AddSessions();
                if (OptionsAdvancedPage.Default.ShowPuttySessionsInTree)
                    newConnectionTreeModel.RootNodes.AddRange(_puttySessionsManager.RootPuttySessionsNodes);
            }

            ConnectionTreeModel = newConnectionTreeModel;
            UpdateCustomConsPathSetting(connectionFileName);
            RaiseConnectionsLoadedEvent(oldConnectionTreeModel, newConnectionTreeModel, oldIsUsingDatabaseValue, useDatabase, connectionFileName);
            Runtime.MessageCollector.AddMessage(MessageClass.DebugMsg, $"Connections loaded using {connectionLoader.GetType().Name}");
        }

        /// <summary>
        /// Connections loaded from an older format (public default key, a legacy password or DPAPI)
        /// get a master password and are saved again at once in format 3.0; their backups are
        /// re-encrypted as far as they can be opened without asking.
        /// </summary>
        /// <returns>False when the user did not set a master password: the connections must not be opened.</returns>
        private bool MoveToMasterKey(ConnectionTreeModel model, bool useDatabase, string connectionFileName)
        {
            RootNodeInfo? root = model.RootNodes.OfType<RootNodeInfo>().FirstOrDefault();
            if (root == null || root.MasterKeyProvider != null)
                return true;

            string legacyPassword = MasterPasswordEnforcer.LegacyCustomPassword(root);
            string displayName = useDatabase ? Language.SQLServer.TrimEnd(':') : Path.GetFileName(connectionFileName);
            if (!MasterPasswordEnforcer.EnsureMasterKey(root, displayName))
                return false;

            bool saved;
            lock (SaveLock)
                saved = SaveConnections(model, useDatabase, new SaveFilter(), connectionFileName, forceSave: true);

            // Only once the file itself is safe under the new key are its backups rewritten.
            if (!saved || useDatabase || ProfileDataProvider is not null || string.IsNullOrEmpty(connectionFileName))
                return true;

            foreach (string backup in LegacyBackupReEncryptor.ReEncrypt(connectionFileName, root.MasterKeyProvider!, legacyPassword))
                Runtime.MessageCollector.AddMessage(MessageClass.WarningMsg, string.Format(Language.BackupNotReEncrypted, backup));
            return true;
        }

        /// <summary>
        /// Asks for a new master password for the open connections and saves them under it.
        /// </summary>
        public bool ChangeMasterPassword()
        {
            RootNodeInfo? root = ConnectionTreeModel?.RootNodes.OfType<RootNodeInfo>().FirstOrDefault();
            if (root == null)
                return false;

            string displayName = UsingDatabase ? Language.SQLServer.TrimEnd(':') : Path.GetFileName(ConnectionFileName);
            MasterKeyCryptographyProvider? previous = root.MasterKeyProvider;
            if (!MasterPasswordEnforcer.ChangeMasterPassword(root, displayName))
                return false;

            bool saved;
            lock (SaveLock)
                saved = SaveConnections(ConnectionTreeModel, UsingDatabase, new SaveFilter(), ConnectionFileName, forceSave: true);
            if (!saved)
            {
                // Nothing changed on disk: keep working with the old master password.
                root.MasterKeyProvider?.Key.Dispose();
                root.MasterKeyProvider = previous;
                return false;
            }

            if (previous != null)
            {
                MasterPasswordEnforcer.Forget(previous.Envelope);
                if (!UsingDatabase && ProfileDataProvider is null && !string.IsNullOrEmpty(ConnectionFileName))
                {
                    // Backups made under the old password would still open with it.
                    foreach (string backup in LegacyBackupReEncryptor.ReEncrypt(ConnectionFileName, root.MasterKeyProvider!, null, previous))
                        Runtime.MessageCollector.AddMessage(MessageClass.WarningMsg, string.Format(Language.BackupNotReEncrypted, backup));
                }
                previous.Key.Dispose();
            }

            Runtime.MessageCollector.AddMessage(MessageClass.InformationMsg, Language.MasterPasswordChanged);
            return true;
        }

        /// <summary>
        /// When turned on, calls to <see cref="SaveConnections()"/> or
        /// <see cref="SaveConnectionsAsync"/> will not immediately execute.
        /// Instead, they will be deferred until <see cref="EndBatchingSaves"/>
        /// is called.
        /// </summary>
        public void BeginBatchingSaves()
        {
            _batchingSaves = true;
        }

        /// <summary>
        /// Immediately executes a single <see cref="SaveConnections()"/> or
        /// <see cref="SaveConnectionsAsync"/> if one has been requested
        /// since calling <see cref="BeginBatchingSaves"/>.
        /// </summary>
        public void EndBatchingSaves()
        {
            _batchingSaves = false;

            if (_saveAsyncRequested)
                SaveConnectionsAsync();
            else if (_saveRequested)
                SaveConnections();
        }

		/// <summary>
		/// All calls to <see cref="SaveConnections()"/> or <see cref="SaveConnectionsAsync"/>
		/// will be deferred until the returned <see cref="DisposableAction"/> is disposed.
		/// Once disposed, this will immediately executes a single <see cref="SaveConnections()"/>
		/// or <see cref="SaveConnectionsAsync"/> if one has been requested.
		/// Place this call in a 'using' block to represent a batched saving context.
		/// </summary>
		/// <returns></returns>
		public DisposableAction BatchedSavingContext()
        {
			return new DisposableAction(BeginBatchingSaves, EndBatchingSaves);
        }

        /// <summary>
        /// Saves the currently loaded <see cref="ConnectionTreeModel"/> with
        /// no <see cref="SaveFilter"/>.
        /// </summary>
        public bool SaveConnections()
        {
            return SaveConnections(ConnectionTreeModel, UsingDatabase, new SaveFilter(), ConnectionFileName);
        }

        /// <summary>
        /// Saves the given <see cref="ConnectionTreeModel"/>.
        /// If <see cref="useDatabase"/> is true, <see cref="connectionFileName"/> is ignored
        /// </summary>
        /// <param name="connectionTreeModel"></param>
        /// <param name="useDatabase"></param>
        /// <param name="saveFilter"></param>
        /// <param name="connectionFileName"></param>
        /// <param name="forceSave">Bypasses safety checks that prevent saving if a connection file isn't loaded.</param>
        /// <param name="propertyNameTrigger">
        /// Optional. The name of the property that triggered
        /// this save.
        /// </param>
        /// <returns>True when the connections were written (or the save was queued in a batch).</returns>
        public bool SaveConnections(ConnectionTreeModel connectionTreeModel, bool useDatabase, SaveFilter saveFilter, string connectionFileName, bool forceSave = false, string propertyNameTrigger = "")
        {
            if (connectionTreeModel == null)
                return false;

            if (!forceSave && !IsConnectionsFileLoaded)
                return false;

            if (_batchingSaves)
            {
                _saveRequested = true;
                return true;
            }

            try
            {
                Runtime.MessageCollector.AddMessage(MessageClass.InformationMsg, "Saving connections...");
                RemoteConnectionsSyncronizer?.Disable();

                bool previouslyUsingDatabase = UsingDatabase;

                ISaver<ConnectionTreeModel> saver;
                if (ProfileDataProvider is not null)
                    saver = new ProfileConnectionsSaver(ProfileDataProvider, saveFilter);
                else if (useDatabase)
                    saver = new SqlConnectionsSaver(saveFilter, _localConnectionPropertiesSerializer, _localConnectionPropertiesDataProvider);
                else
                    saver = new XmlConnectionsSaver(connectionFileName, saveFilter);

                saver.Save(connectionTreeModel, propertyNameTrigger);

                if (UsingDatabase)
                    LastSqlUpdate = DateTime.Now.ToUniversalTime();

                UsingDatabase = useDatabase;
                ConnectionFileName = connectionFileName;
                RaiseConnectionsSavedEvent(connectionTreeModel, previouslyUsingDatabase, UsingDatabase, connectionFileName);
                Runtime.MessageCollector.AddMessage(MessageClass.InformationMsg, "Successfully saved connections");
                return true;
            }
            catch (Exception ex)
            {
                Runtime.MessageCollector?.AddExceptionMessage(string.Format(Language.ConnectionsFileCouldNotSaveAs, connectionFileName), ex, logOnly: false);
                return false;
            }
            finally
            {
                RemoteConnectionsSyncronizer?.Enable();
            }
        }

        /// <summary>
        /// Save the currently loaded connections asynchronously
        /// </summary>
        /// <param name="propertyNameTrigger">
        /// Optional. The name of the property that triggered
        /// this save.
        /// </param>
        public void SaveConnectionsAsync(string propertyNameTrigger = "")
        {
            if (_batchingSaves)
            {
                _saveAsyncRequested = true;
                return;
            }

            Thread t = new(() =>
            {
                lock (SaveLock)
                {
                    SaveConnections(ConnectionTreeModel, UsingDatabase, new SaveFilter(), ConnectionFileName, propertyNameTrigger: propertyNameTrigger);
                }
            });
            t.SetApartmentState(ApartmentState.STA);
            t.Start();
        }

        public string GetStartupConnectionFileName()
        {
            /*
            if (Properties.OptionsBackupPage.Default.LoadConsFromCustomLocation == true && Properties.OptionsBackupPage.Default.BackupLocation != "")
            {
                return Properties.OptionsBackupPage.Default.BackupLocation;
            } else {
                return GetDefaultStartupConnectionFileName();
            }
            */
            if (Properties.OptionsConnectionsPage.Default.ConnectionFilePath != "")
            {
                return Properties.OptionsConnectionsPage.Default.ConnectionFilePath;
            }
            else
            {
                return GetDefaultStartupConnectionFileName();
            }
        }

        public string GetDefaultStartupConnectionFileName()
        {
            return Runtime.IsPortableEdition ? GetDefaultStartupConnectionFileNamePortableEdition() : GetDefaultStartupConnectionFileNameNormalEdition();
        }

        private void UpdateCustomConsPathSetting(string filename)
        {
            if (filename == GetDefaultStartupConnectionFileName())
            {
                Properties.OptionsBackupPage.Default.LoadConsFromCustomLocation = false;
            }
            else
            {
                Properties.OptionsBackupPage.Default.LoadConsFromCustomLocation = true;
                Properties.OptionsBackupPage.Default.BackupLocation = filename;
            }
        }

        private string GetDefaultStartupConnectionFileNameNormalEdition()
        {
            string appDataPath = Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.LocalApplicationData), Application.ProductName, ConnectionsFileInfo.DefaultConnectionsFile);
            return File.Exists(appDataPath) ? appDataPath : GetDefaultStartupConnectionFileNamePortableEdition();
        }

        private string GetDefaultStartupConnectionFileNamePortableEdition()
        {
            return Path.Combine(ConnectionsFileInfo.DefaultConnectionsPath, ConnectionsFileInfo.DefaultConnectionsFile);
        }

        #region Events

        public event EventHandler<ConnectionsLoadedEventArgs> ConnectionsLoaded;
        public event EventHandler<ConnectionsSavedEventArgs> ConnectionsSaved;

        private void RaiseConnectionsLoadedEvent(Optional<ConnectionTreeModel> previousTreeModel, ConnectionTreeModel newTreeModel, bool previousSourceWasDatabase, bool newSourceIsDatabase, string newSourcePath)
        {
            ConnectionsLoaded?.Invoke(this, new ConnectionsLoadedEventArgs(previousTreeModel, newTreeModel, previousSourceWasDatabase, newSourceIsDatabase, newSourcePath));
        }

        private void RaiseConnectionsSavedEvent(ConnectionTreeModel modelThatWasSaved, bool previouslyUsingDatabase, bool usingDatabase, string connectionFileName)
        {
            ConnectionsSaved?.Invoke(this, new ConnectionsSavedEventArgs(modelThatWasSaved, previouslyUsingDatabase, usingDatabase, connectionFileName));
        }

        #endregion
    }
}