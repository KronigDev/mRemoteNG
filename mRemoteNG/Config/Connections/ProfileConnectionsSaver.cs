using System;
using System.Linq;
using System.Runtime.Versioning;
using mRemoteNG.Config.Serializers.ConnectionSerializers.Xml;
using mRemoteNG.Config.UserProfiles;
using mRemoteNG.Security;
using mRemoteNG.Security.Factories;
using mRemoteNG.Tree;
using mRemoteNG.Tree.Root;

namespace mRemoteNG.Config.Connections
{
    [SupportedOSPlatform("windows")]
    internal sealed class ProfileConnectionsSaver(
        IConnectionProfileDataProvider dataProvider,
        SaveFilter saveFilter) : ISaver<ConnectionTreeModel>
    {
        public void Save(ConnectionTreeModel connectionTreeModel, string propertyNameTrigger = "")
        {
            XmlConnectionSerializerFactory serializerFactory = new();
            RootNodeInfo rootNode = connectionTreeModel.RootNodes.OfType<RootNodeInfo>().First();
            string xml = serializerFactory.Build(
                new ConnectionsFileCryptoProviderFactory().Build(rootNode),
                connectionTreeModel,
                saveFilter)
                .Serialize(rootNode);

            // Refuse to overwrite the profile store with an empty document. The profile
            // store has no rolling backup, so an empty write destroys the connections
            // outright. An empty result indicates a serialization failure.
            if (string.IsNullOrWhiteSpace(xml))
                throw new InvalidOperationException("Connection serialization produced no output; refusing to overwrite the profile connection store");

            dataProvider.Save(xml);
        }
    }
}
