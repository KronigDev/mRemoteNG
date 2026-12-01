using mRemoteNG.App;
using mRemoteNG.Config.Connections;
using mRemoteNG.Connection;
using mRemoteNG.Container;
using mRemoteNG.Tree.Root;
using NUnit.Framework;

namespace mRemoteNGTests.App
{
    public class ExportPuttyTests
    {
        [TestCase(SaveFormat.mRXML)]
        [TestCase(SaveFormat.mRCSV)]
        public void PuttySessionsCannotBeExported(SaveFormat format)
        {
            RootPuttySessionsNodeInfo puttyRoot = new();
            PuttySessionInfo session = new() { Name = "putty" };
            puttyRoot.AddChild(session);

            Assert.That(Export.ExportProblem(puttyRoot, format), Is.Not.Null.And.Contains("PuTTY"));
            Assert.That(Export.ExportProblem(session, format), Is.Not.Null);
        }

        [Test]
        public void OrdinaryConnectionsCanBeExported()
        {
            RootNodeInfo root = new(RootNodeType.Connection);
            ContainerInfo folder = new();
            root.AddChild(folder);
            ConnectionInfo connection = new();
            folder.AddChild(connection);

            Assert.That(Export.ExportProblem(root, SaveFormat.mRXML), Is.Null);
            Assert.That(Export.ExportProblem(folder, SaveFormat.mRCSV), Is.Null);
            Assert.That(Export.ExportProblem(connection, SaveFormat.mRXML), Is.Null);
        }
    }
}
