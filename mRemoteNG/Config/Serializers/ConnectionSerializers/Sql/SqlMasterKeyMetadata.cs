using mRemoteNG.Security.MasterKeys;

namespace mRemoteNG.Config.Serializers.ConnectionSerializers.Sql
{
    /// <summary>
    /// tblRoot.Protected holds the master key envelope of a database saved by this version; older
    /// versions put an encrypted marker there instead.
    /// </summary>
    public static class SqlMasterKeyMetadata
    {
        public static string ProtectedValue(MasterKeyCryptographyProvider provider) => provider.Envelope.ToString();

        public static bool TryReadEnvelope(string protectedValue, out MasterKeyEnvelope envelope) =>
            MasterKeyEnvelope.TryParse(protectedValue, out envelope);
    }
}
