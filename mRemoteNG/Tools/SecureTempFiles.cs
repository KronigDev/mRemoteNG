using System;
using System.IO;
using System.Runtime.Versioning;
using System.Security.AccessControl;
using System.Security.Principal;

namespace mRemoteNG.Tools
{
    /// <summary>
    /// Temporary files that hold secrets (PuTTY private keys from a password manager). They are kept
    /// in <c>%LOCALAPPDATA%\mRemoteNG\Temp</c>, a folder that only the current Windows user can open
    /// (no inherited permissions), are created with the same permissions, and anything left behind by
    /// a crash is removed at the next start.
    /// </summary>
    [SupportedOSPlatform("windows")]
    public static class SecureTempFiles
    {
        public static string DirectoryPath { get; internal set; } =
            Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.LocalApplicationData), "mRemoteNG", "Temp");

        public static string CreateFile(string extension, byte[] content)
        {
            DirectoryInfo directory = EnsureDirectory();
            for (int attempt = 0; attempt < 5; attempt++)
            {
                string path = Path.Combine(directory.FullName, Guid.NewGuid().ToString("N") + extension);
                try
                {
                    using FileStream stream = new FileInfo(path).Create(FileMode.CreateNew, FileSystemRights.FullControl,
                        FileShare.None, 4096, FileOptions.None, FileSecurity());
                    stream.Write(content, 0, content.Length);
                    return path;
                }
                catch (IOException) when (File.Exists(path))
                {
                    // Name taken; try another.
                }
            }

            throw new IOException("Could not create a temporary file for a secret.");
        }

        /// <returns>How many leftover files were removed.</returns>
        public static int DeleteLeftovers()
        {
            if (!Directory.Exists(DirectoryPath)) return 0;
            int count = 0;
            foreach (string file in Directory.GetFiles(DirectoryPath))
            {
                try
                {
                    File.Delete(file);
                    count++;
                }
                catch (Exception ex) when (ex is IOException or UnauthorizedAccessException)
                {
                    // Still in use by a running PuTTY; removed next time.
                }
            }

            return count;
        }

        private static DirectoryInfo EnsureDirectory()
        {
            DirectoryInfo directory = new(DirectoryPath);
            DirectorySecurity security = new();
            security.SetOwner(CurrentUser);
            security.SetAccessRuleProtection(isProtected: true, preserveInheritance: false);
            security.AddAccessRule(new FileSystemAccessRule(CurrentUser, FileSystemRights.FullControl,
                InheritanceFlags.ContainerInherit | InheritanceFlags.ObjectInherit, PropagationFlags.None, AccessControlType.Allow));

            if (directory.Exists)
                directory.SetAccessControl(security);
            else
                directory.Create(security);
            return directory;
        }

        private static FileSecurity FileSecurity()
        {
            FileSecurity security = new();
            security.SetOwner(CurrentUser);
            security.SetAccessRuleProtection(isProtected: true, preserveInheritance: false);
            security.AddAccessRule(new FileSystemAccessRule(CurrentUser, FileSystemRights.FullControl, AccessControlType.Allow));
            return security;
        }

        private static SecurityIdentifier CurrentUser => WindowsIdentity.GetCurrent().User;
    }
}
