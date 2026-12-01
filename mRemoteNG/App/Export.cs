using System;
using System.Linq;
using System.Runtime.Versioning;
using System.Windows.Forms;
using mRemoteNG.Config.Connections;
using mRemoteNG.Config.DataProviders;
using mRemoteNG.Config.Serializers;
using mRemoteNG.Config.Serializers.ConnectionSerializers.Csv;
using mRemoteNG.Config.Serializers.ConnectionSerializers.Xml;
using mRemoteNG.Connection;
using mRemoteNG.Container;
using mRemoteNG.Security;
using mRemoteNG.Security.Factories;
using mRemoteNG.Tree;
using mRemoteNG.Tree.Root;
using mRemoteNG.UI.Forms;
using mRemoteNG.Messages;
using mRemoteNG.Resources.Language;


namespace mRemoteNG.App
{
    [SupportedOSPlatform("windows")]
    public static class Export
    {
        public static void ExportToFile(ConnectionInfo selectedNode, ConnectionTreeModel connectionTreeModel)
        {
            try
            {
                SaveFilter saveFilter = new SaveFilter().RestrictForExport();

                using (FrmExport exportForm = new())
                {
                    if (selectedNode?.GetTreeNodeType() == TreeNodeType.Container)
                        // node type is Container, so the cast is guaranteed to succeed
                        exportForm.SelectedFolder = (ContainerInfo)selectedNode;
                    else if (selectedNode?.GetTreeNodeType() == TreeNodeType.Connection)
                    {
                        if (selectedNode.Parent.GetTreeNodeType() == TreeNodeType.Container)
                            exportForm.SelectedFolder = selectedNode.Parent;
                        exportForm.SelectedConnection = selectedNode;
                    }

                    if (exportForm.ShowDialog(FrmMain.Default) != DialogResult.OK)
                        return;

                    ConnectionInfo? exportTarget;
                    switch (exportForm.Scope)
                    {
                        case FrmExport.ExportScope.SelectedFolder:
                            exportTarget = exportForm.SelectedFolder;
                            break;
                        case FrmExport.ExportScope.SelectedConnection:
                            exportTarget = exportForm.SelectedConnection;
                            break;
                        default:
                            exportTarget = connectionTreeModel.RootNodes.First(node => node is RootNodeInfo);
                            break;
                    }

                    if (exportTarget == null)
                        return;

                    saveFilter.SaveUsername = exportForm.IncludeUsername;
                    saveFilter.SavePassword = exportForm.IncludePassword;
                    saveFilter.SaveDomain = exportForm.IncludeDomain;
                    saveFilter.SaveInheritance = exportForm.IncludeInheritance;
                    saveFilter.SaveCredentialId = exportForm.IncludeAssignedCredential;

                    SaveExportFile(exportForm.FileName, exportForm.SaveFormat, saveFilter, exportTarget);
                }
            }
            catch (Exception ex)
            {
                Runtime.MessageCollector.AddExceptionMessage("App.Export.ExportToFile() failed.", ex);
            }
        }

        /// <summary>Why the target cannot be exported in this format, or null when it can.</summary>
        internal static string? ExportProblem(ConnectionInfo exportTarget, SaveFormat saveFormat)
        {
            bool isPutty = exportTarget is PuttySessionInfo
                           || exportTarget is RootPuttySessionsNodeInfo
                           || exportTarget.GetRootParent() is RootPuttySessionsNodeInfo;
            return isPutty ? Language.ExportPuttySessionsNotPossible : null;
        }

        private static void SaveExportFile(string fileName,
                                           SaveFormat saveFormat,
                                           SaveFilter saveFilter,
                                           ConnectionInfo exportTarget)
        {
            try
            {
                string? problem = ExportProblem(exportTarget, saveFormat);
                if (problem != null)
                {
                    Runtime.MessageCollector.AddMessage(MessageClass.WarningMsg, problem);
                    return;
                }

                ISerializer<ConnectionInfo, string> serializer;
                switch (saveFormat)
                {
                    case SaveFormat.mRXML:
                        // Exported under the master key of the open file, like the file itself.
                        RootNodeInfo? rootNode = exportTarget.GetRootParent() as RootNodeInfo
                                                 ?? exportTarget as RootNodeInfo;
                        if (rootNode == null)
                            throw new Security.MasterKeys.MasterPasswordRequiredException();
                        Security.MasterKeys.MasterKeyCryptographyProvider cryptographyProvider = new ConnectionsFileCryptoProviderFactory().Build(rootNode);
                        XmlConnectionNodeSerializer30 connectionNodeSerializer = new(
                                                                                         cryptographyProvider,
                                                                                         new System.Security.SecureString(),
                                                                                         saveFilter);
                        serializer = new XmlConnectionsSerializer(cryptographyProvider, connectionNodeSerializer)
                        {
                            UseFullEncryption = true
                        };
                        break;
                    case SaveFormat.mRCSV:
                        serializer =
                            new CsvConnectionsSerializerMremotengFormat(saveFilter, Runtime.CredentialProviderCatalog);
                        break;
                    default:
                        throw new ArgumentOutOfRangeException(nameof(saveFormat), saveFormat, null);
                }

                string serializedData = serializer.Serialize(exportTarget);
                FileDataProvider fileDataProvider = new(fileName);
                fileDataProvider.Save(serializedData);
            }
            catch (Exception ex)
            {
                // Shown, not only logged: the user is waiting for the file.
                Runtime.MessageCollector.AddMessage(MessageClass.ErrorMsg, string.Format(Language.ExportFailed, fileName, ex.Message));
                Runtime.MessageCollector.AddExceptionStackTrace($"Export.SaveExportFile(\"{fileName}\") failed.", ex);
            }
            finally
            {
                Runtime.ConnectionsService.RemoteConnectionsSyncronizer?.Enable();
            }
        }
    }
}