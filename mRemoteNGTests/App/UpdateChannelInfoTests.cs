using System;
using System.Runtime.InteropServices;
using mRemoteNG.App.Info;
using NUnit.Framework;

namespace mRemoteNGTests.App
{
    [NonParallelizable]
    public class UpdateChannelInfoTests
    {
        private const string ForkReleases = "https://github.com/KronigDev/mRemoteNG/releases/latest/download/";

        [Test]
        public void DefaultAddressIsTheLatestReleaseOfThisFork()
        {
            Assert.That(UpdateChannelInfo.DefaultUpdateAddress, Is.EqualTo(ForkReleases));
            var attribute = (System.Configuration.DefaultSettingValueAttribute)System.Attribute.GetCustomAttribute(
                typeof(mRemoteNG.Properties.OptionsUpdatesPage).GetProperty(nameof(mRemoteNG.Properties.OptionsUpdatesPage.UpdateAddress)),
                typeof(System.Configuration.DefaultSettingValueAttribute));
            Assert.That(attribute.Value, Is.EqualTo(ForkReleases));
        }

        [TestCase("https://mremoteng.org/")]
        [TestCase("http://mremoteng.org")]
        [TestCase("")]
        public void UpstreamOrEmptyAddressIsReplacedByTheFork(string stored)
        {
            Assert.That(UpdateChannelInfo.EffectiveUpdateAddress(stored), Is.EqualTo(ForkReleases));
        }

        [Test]
        public void CustomAddressIsKept()
        {
            Assert.That(UpdateChannelInfo.EffectiveUpdateAddress("https://updates.example.com/mrng/"), Is.EqualTo("https://updates.example.com/mrng/"));
        }

        [TestCase(UpdateChannelInfo.STABLE, false, Architecture.X64, "update.txt")]
        [TestCase(UpdateChannelInfo.STABLE, true, Architecture.X64, "update-portable.txt")]
        [TestCase(UpdateChannelInfo.NIGHTLY, false, Architecture.X64, "nightly-update.txt")]
        [TestCase(UpdateChannelInfo.STABLE, true, Architecture.Arm64, "update-portable-arm64.txt")]
        [TestCase(UpdateChannelInfo.STABLE, false, Architecture.Arm64, "update-arm64.txt")]
        public void ChannelFileNames(string channel, bool portable, Architecture architecture, string expected)
        {
            Assert.That(UpdateChannelInfo.GetChannelFileName(channel, portable, architecture), Is.EqualTo(expected));
        }

        [Test]
        public void FileWrittenByTheReleaseWorkflowIsUnderstood()
        {
            // Same layout as the "Create update files" step of Build_mR-NB.yml.
            string file = string.Join(Environment.NewLine,
                "Version: 1.78.2.3812",
                "dURL: https://github.com/KronigDev/mRemoteNG/releases/download/v1.78.2.3812-r10/mRemoteNG-20261201-v1.78.2-Release-3812-x64-Installer.msi",
                "clURL: https://raw.githubusercontent.com/KronigDev/mRemoteNG/v1.78.2.3812-r10/CHANGELOG.md",
                "Checksum: " + new string('A', 128),
                "CertificateThumbprint: 0123456789ABCDEF0123456789ABCDEF01234567");

            var info = mRemoteNG.App.Update.UpdateInfo.FromString(file);

            Assert.That(info.IsValid, Is.True);
            Assert.That(info.Version, Is.EqualTo(new System.Version(1, 78, 2, 3812)));
            Assert.That(info.DownloadAddress.AbsoluteUri, Does.EndWith("-x64-Installer.msi"));
            Assert.That(info.FileName, Is.EqualTo("mRemoteNG-20261201-v1.78.2-Release-3812-x64-Installer.msi"));
            Assert.That(info.Checksum, Is.EqualTo(new string('A', 128)));
        }

        [Test]
        public void InstalledEditionIgnoresAnUpdateWithoutCertificate()
        {
            string file = string.Join(Environment.NewLine,
                "Version: 1.78.2.3812",
                "dURL: https://github.com/KronigDev/mRemoteNG/releases/download/t/x.msi",
                "clURL: https://raw.githubusercontent.com/KronigDev/mRemoteNG/t/CHANGELOG.md",
                "Checksum: " + new string('A', 128));

            Assert.That(mRemoteNG.App.Update.UpdateInfo.FromString(file).IsValid, Is.False);
        }
    }
}
