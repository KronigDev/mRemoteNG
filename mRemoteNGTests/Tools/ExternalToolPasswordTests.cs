using System;
using System.Diagnostics;
using System.IO;
using System.Linq;
using mRemoteNG.Connection;
using mRemoteNG.Tools;
using NUnit.Framework;

namespace mRemoteNGTests.Tools
{
    public class ExternalToolPasswordTests
    {
        private static readonly string Cmd = Path.Combine(Environment.SystemDirectory, "cmd.exe");
        private static readonly ConnectionInfo Connection = new() { Hostname = "srv", Username = "user", Password = "tool-secret" };

        [TestCase("%PASSWORD%", true)]
        [TestCase("-p %password%", true)]
        [TestCase("-p %Password% -h %HOSTNAME%", true)]
        [TestCase("-h %HOSTNAME%", false)]
        [TestCase("", false)]
        [TestCase(null, false)]
        public void UsesPasswordVariableDetectsCaseInsensitive(string arguments, bool expected)
        {
            Assert.That(ExternalToolArgumentParser.UsesPasswordVariable(arguments), Is.EqualTo(expected));
        }

        [Test]
        public void EnvironmentOptionSetsVariable()
        {
            ExternalTool tool = new("tool", Cmd, "/c echo %HOSTNAME%") { PasswordInEnvironment = true };

            ProcessStartInfo startInfo = tool.BuildStartInfo(Connection);

            Assert.That(startInfo.Environment["MRNG_PASSWORD"], Is.EqualTo("tool-secret"));
            Assert.That(string.Join(" ", startInfo.ArgumentList), Does.Not.Contain("tool-secret"));
        }

        [Test]
        public void NoVariableWithoutTheOption()
        {
            ExternalTool tool = new("tool", Cmd, "/c echo %HOSTNAME%");

            ProcessStartInfo startInfo = tool.BuildStartInfo(Connection);

            Assert.That(startInfo.Environment.ContainsKey("MRNG_PASSWORD"), Is.False);
        }

        [Test]
        public void IntegratedToolAlsoGetsTheVariable()
        {
            ExternalTool tool = new("tool", Cmd, "/c echo %HOSTNAME%") { PasswordInEnvironment = true, TryIntegrate = true };

            ProcessStartInfo startInfo = mRemoteNG.Connection.Protocol.IntegratedProgram.BuildStartInfo(tool, Connection);

            Assert.That(startInfo.Environment["MRNG_PASSWORD"], Is.EqualTo("tool-secret"));
            Assert.That(startInfo.Arguments, Does.Contain("srv"));
            Assert.That(startInfo.UseShellExecute, Is.False);
        }

        [Test]
        public void ArgumentsStillWorkAsBefore()
        {
            ExternalTool tool = new("tool", Cmd, "/c echo %HOSTNAME%");

            Assert.That(tool.BuildStartInfo(Connection).ArgumentList.Last(), Is.EqualTo("srv"));
        }
    }
}
