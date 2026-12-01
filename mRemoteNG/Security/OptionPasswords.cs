using System;
using System.Configuration;
using System.Runtime.Versioning;
using System.Security.Cryptography;
using System.Text;
using mRemoteNG.App;
using mRemoteNG.Messages;
using mRemoteNG.Security.SymmetricEncryption;

namespace mRemoteNG.Security
{
    /// <summary>
    /// The passwords kept in the options: the SQL server's, the update proxy's, the default
    /// credentials' and the default connection's. They used to be encrypted with
    /// <see cref="LegacyRijndaelCryptographyProvider"/> under the public default key (or not at all),
    /// so anyone who could read user.config could read them. They are now always protected with
    /// DPAPI for the current Windows user – portable builds too: on another PC such a value reads as
    /// no password and has to be entered again, which is safer than a key everyone knows. The old
    /// form is only read, to move values saved by an earlier version.
    /// </summary>
    [SupportedOSPlatform("windows")]
    public static class OptionPasswords
    {
        private const string DpapiPrefix = "dpapi:";

        /// <summary>Ties a protected value to this use, so DPAPI data made for anything else does not open here.</summary>
        private static readonly byte[] Entropy = Encoding.UTF8.GetBytes("mRemoteNG option password");

        public static string Protect(string plainText) => Protect(plainText, Runtime.IsPortableEdition);

        /// <param name="portable">Ignored: portable builds are protected the same way.</param>
        internal static string Protect(string plainText, bool portable)
        {
            if (string.IsNullOrEmpty(plainText)) return "";

            try
            {
                byte[] protectedBytes = ProtectedData.Protect(Encoding.UTF8.GetBytes(plainText), Entropy, DataProtectionScope.CurrentUser);
                return DpapiPrefix + Convert.ToBase64String(protectedBytes);
            }
            catch (CryptographicException)
            {
                // DPAPI is not available in every logon session (a key-based SSH session, for one).
                // Rather than keep the password in a form anyone can read, it is not kept.
                Runtime.MessageCollector?.AddMessage(MessageClass.WarningMsg,
                    "A password could not be protected for this Windows user and was not saved. Enter it again in a normal logon session.");
                return "";
            }
        }

        /// <summary>A value that may be stored in clear by an earlier version, protected; protected or empty values as they are.</summary>
        public static string ReprotectPlain(string stored)
        {
            if (string.IsNullOrEmpty(stored) || IsProtected(stored)) return stored;
            string moved = Protect(stored, portable: false);
            return IsProtected(moved) ? moved : stored;
        }

        /// <summary>The clear text of a value that is protected, or kept in clear by an earlier version.</summary>
        public static string UnprotectOrPlain(string stored)
        {
            if (string.IsNullOrEmpty(stored)) return "";
            return IsProtected(stored) ? Unprotect(stored) : stored;
        }

        private const string PolicyPrefix = "dpapi-machine:";
        private static readonly byte[] PolicyEntropy = Encoding.UTF8.GetBytes("mRemoteNG policy password");

        /// <summary>
        /// A password an administrator set in the registry: <c>dpapi-machine:</c> + Base64 of DPAPI
        /// (LocalMachine, entropy "mRemoteNG policy password"), or the old form, which is read with a
        /// warning because anyone can decrypt it.
        /// </summary>
        /// <exception cref="EncryptionException">The value is in neither form.</exception>
        public static string UnprotectPolicyValue(string stored)
        {
            if (string.IsNullOrEmpty(stored)) return "";
            if (stored.StartsWith(PolicyPrefix, StringComparison.Ordinal))
            {
                try
                {
                    byte[] protectedBytes = Convert.FromBase64String(stored.Substring(PolicyPrefix.Length));
                    return Encoding.UTF8.GetString(ProtectedData.Unprotect(protectedBytes, PolicyEntropy, DataProtectionScope.LocalMachine));
                }
                catch (Exception ex) when (ex is CryptographicException or FormatException)
                {
                    throw new EncryptionException("The password set by policy could not be decrypted on this machine.");
                }
            }

            string clear = new LegacyRijndaelCryptographyProvider().Decrypt(stored, Runtime.EncryptionKey);
            Runtime.MessageCollector?.AddMessage(MessageClass.WarningMsg,
                "A password set by policy in the registry uses the old form that anyone can decrypt. Store it as dpapi-machine:<value> instead (see the documentation).", true);
            return clear;
        }

        /// <summary>A password in the form a registry policy value should have on this computer.</summary>
        public static string ProtectPolicyValue(string plainText)
        {
            if (string.IsNullOrEmpty(plainText)) return "";
            byte[] protectedBytes = ProtectedData.Protect(Encoding.UTF8.GetBytes(plainText), PolicyEntropy, DataProtectionScope.LocalMachine);
            return PolicyPrefix + Convert.ToBase64String(protectedBytes);
        }

        /// <summary>A policy password as it is kept in the options: protected for the current user.</summary>
        public static string ProtectPolicyValueForSettings(string registryValue) =>
            Protect(UnprotectPolicyValue(registryValue), portable: false);

        /// <summary>
        /// The password in clear. A value protected for another user or on another machine reads
        /// as no password at all; a value in the old form that cannot be decrypted throws, as before.
        /// </summary>
        public static string Unprotect(string stored)
        {
            if (string.IsNullOrEmpty(stored)) return "";
            if (!IsProtected(stored)) return new LegacyRijndaelCryptographyProvider().Decrypt(stored, Runtime.EncryptionKey);

            try
            {
                byte[] protectedBytes = Convert.FromBase64String(stored.Substring(DpapiPrefix.Length));
                return Encoding.UTF8.GetString(ProtectedData.Unprotect(protectedBytes, Entropy, DataProtectionScope.CurrentUser));
            }
            catch (Exception ex) when (ex is CryptographicException or FormatException)
            {
                ReportUnreadableOnce(stored);
                return "";
            }
        }

        private static readonly System.Collections.Generic.HashSet<string> ReportedUnreadable = new(StringComparer.Ordinal);

        /// <summary>
        /// A password protected for another Windows user or another PC (a portable copy) reads as
        /// empty; the user is told once, so the empty field is not a mystery.
        /// </summary>
        private static void ReportUnreadableOnce(string stored)
        {
            lock (ReportedUnreadable)
            {
                if (!ReportedUnreadable.Add(stored)) return;
            }

            Runtime.MessageCollector?.AddMessage(MessageClass.WarningMsg,
                "A saved password was protected for another Windows user or another PC and cannot be read here. Enter it again in the options.");
        }

        /// <summary>True when the value is protected but cannot be read by this user on this PC.</summary>
        internal static bool IsUnreadable(string stored)
        {
            if (string.IsNullOrEmpty(stored) || !IsProtected(stored)) return false;
            try
            {
                ProtectedData.Unprotect(Convert.FromBase64String(stored.Substring(DpapiPrefix.Length)), Entropy, DataProtectionScope.CurrentUser);
                return false;
            }
            catch (Exception ex) when (ex is CryptographicException or FormatException)
            {
                return true;
            }
        }

        /// <summary>
        /// What to store for a password field: an empty field over a value that could not be read here
        /// (protected on another PC) keeps that value, instead of wiping it for the other PC.
        /// </summary>
        public static string ProtectKeepingUnreadable(string plainText, string previouslyStored) =>
            string.IsNullOrEmpty(plainText) && IsUnreadable(previouslyStored)
                ? previouslyStored
                : Protect(plainText);

        internal static bool IsProtected(string stored) => stored.StartsWith(DpapiPrefix, StringComparison.Ordinal);

        /// <summary>
        /// Moves the passwords an earlier version saved in the old form over to DPAPI, and saves
        /// them. Where DPAPI is not available they stay in the old form, and the move is tried again
        /// at the next start. A value the registry sets is put back later in the start, in the old
        /// form the registry holds it in. Never throws: any other failure is reported, and the
        /// passwords stay readable.
        /// </summary>
        public static void ProtectStoredPasswords(MessageCollector messageCollector)
        {
            try
            {
                string sql = Reprotect(Properties.OptionsDBsPage.Default.SQLPass);
                SaveIfChanged(Properties.OptionsDBsPage.Default, nameof(Properties.OptionsDBsPage.SQLPass), sql);

                string proxy = Reprotect(Properties.OptionsUpdatesPage.Default.UpdateProxyAuthPass);
                SaveIfChanged(Properties.OptionsUpdatesPage.Default, nameof(Properties.OptionsUpdatesPage.UpdateProxyAuthPass), proxy);

                string credentials = Reprotect(Properties.OptionsCredentialsPage.Default.DefaultPassword);
                SaveIfChanged(Properties.OptionsCredentialsPage.Default, nameof(Properties.OptionsCredentialsPage.DefaultPassword), credentials);

                // Default connection passwords were kept in clear.
                foreach (string name in new[] { nameof(Properties.Settings.ConDefaultPassword), nameof(Properties.Settings.ConDefaultVNCProxyPassword),
                                                nameof(Properties.Settings.ConDefaultRDGatewayPassword), nameof(Properties.Settings.ConDefaultRDGatewayAccessToken) })
                {
                    SaveIfChanged(Properties.Settings.Default, name, ReprotectPlain((string)Properties.Settings.Default[name]));
                }
            }
            catch (Exception ex)
            {
                messageCollector.AddExceptionMessage("Protecting the passwords kept in the options failed", ex);
            }
        }

        /// <summary>The DPAPI form of a value in the old form; anything else as it is.</summary>
        internal static string Reprotect(string stored)
        {
            if (string.IsNullOrEmpty(stored) || IsProtected(stored)) return stored;

            try
            {
                // Where DPAPI is not available the value stays as it is, rather than saved anew in the old form.
                string moved = Protect(Unprotect(stored), portable: false);
                return IsProtected(moved) ? moved : stored;
            }
            catch (EncryptionException)
            {
                // Not readable as the old form either: left for whoever reads it to report.
                return stored;
            }
        }

        private static void SaveIfChanged(ApplicationSettingsBase settings, string name, string value)
        {
            if ((string)settings[name] == value) return;
            settings[name] = value;
            settings.Save();
        }
    }
}
