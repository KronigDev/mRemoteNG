using System;
using System.Runtime.InteropServices;
using System.Runtime.Versioning;
using mRemoteNG.Properties;

// ReSharper disable InconsistentNaming

namespace mRemoteNG.App.Info
{
    [SupportedOSPlatform("windows")]
    public static class UpdateChannelInfo
    {
        public const string STABLE = "Stable";
        public const string PREVIEW = "Preview";
        public const string NIGHTLY = "Nightly";

        public const string STABLE_PORTABLE = "update-portable.txt";
        public const string PREVIEW_PORTABLE = "preview-update-portable.txt";
        public const string NIGHTLY_PORTABLE = "nightly-update-portable.txt";

        public const string STABLE_MSI = "update.txt";
        public const string PREVIEW_MSI = "preview-update.txt";
        public const string NIGHTLY_MSI = "nightly-update.txt";

        /// <summary>
        /// The update files are assets of the latest release of this fork. The upstream address
        /// (mremoteng.org) would offer the official version, which replaces this fork and cannot open
        /// its connection files.
        /// </summary>
        public const string DefaultUpdateAddress = "https://github.com/KronigDev/mRemoteNG/releases/latest/download/";

        public static Uri GetUpdateChannelInfo()
        {
            string channel = IsValidChannel(Properties.OptionsUpdatesPage.Default.UpdateChannel) ? Properties.OptionsUpdatesPage.Default.UpdateChannel : STABLE;
            return GetUpdateTxtUri(channel);
        }

        /// <summary>The address in the options, except the upstream one (saved by an earlier version) or none.</summary>
        public static string EffectiveUpdateAddress(string storedAddress)
        {
            if (string.IsNullOrWhiteSpace(storedAddress)
                || storedAddress.IndexOf("mremoteng.org", StringComparison.OrdinalIgnoreCase) >= 0)
                return DefaultUpdateAddress;
            return storedAddress;
        }

        /// <summary>
        /// The update file for this channel and edition. ARM64 gets its own files, so it is never
        /// offered the x64 package.
        /// </summary>
        public static string GetChannelFileName(string channel, bool portable, Architecture architecture)
        {
            string fileName = portable ? GetChannelFileNamePortableEdition(channel) : GetChannelFileNameNormalEdition(channel);
            return architecture == Architecture.Arm64
                ? fileName.Replace(".txt", "-arm64.txt")
                : fileName;
        }

        private static string GetChannelFileNameNormalEdition(string channel)
        {
            switch (channel)
            {
                case STABLE:
                    return STABLE_MSI;
                case PREVIEW:
                    return PREVIEW_MSI;
                case NIGHTLY:
                    return NIGHTLY_MSI;
                default:
                    return STABLE_MSI;
            }
        }

        private static string GetChannelFileNamePortableEdition(string channel)
        {
            switch (channel)
            {
                case STABLE:
                    return STABLE_PORTABLE;
                case PREVIEW:
                    return PREVIEW_PORTABLE;
                case NIGHTLY:
                    return NIGHTLY_PORTABLE;
                default:
                    return STABLE_PORTABLE;
            }
        }

        private static Uri GetUpdateTxtUri(string channel)
        {
            string address = EffectiveUpdateAddress(Properties.OptionsUpdatesPage.Default.UpdateAddress);
            if (!address.EndsWith("/", StringComparison.Ordinal))
                address += "/";
            return new Uri(new Uri(address),
                           new Uri(GetChannelFileName(channel, Runtime.IsPortableEdition, RuntimeInformation.ProcessArchitecture), UriKind.Relative));
        }

        private static bool IsValidChannel(string s)
        {
            return s.Equals(STABLE) || s.Equals(PREVIEW) || s.Equals(NIGHTLY);
        }
    }
}
