using System;

namespace mRemoteNG.Security.MasterKeys
{
    public sealed record MasterPasswordAnswer(string Password, bool Remember);

    /// <summary>Gets the master key for a file: from this PC's memory or by asking the user.</summary>
    public interface IMasterKeyResolver
    {
        /// <returns>The key, or null when the user cancelled or gave a wrong password three times.</returns>
        MasterKey Unlock(MasterKeyEnvelope envelope, string displayName);

        /// <returns>A new envelope and key for a new master password, or null when the user cancelled.</returns>
        (MasterKeyEnvelope Envelope, MasterKey Key)? CreateNew(string displayName);
    }

    public class MasterPasswordRequiredException : Exception
    {
        public MasterPasswordRequiredException()
            : base("A master password must be set before connections can be saved.")
        {
        }

        public MasterPasswordRequiredException(string message) : base(message)
        {
        }
    }
}
