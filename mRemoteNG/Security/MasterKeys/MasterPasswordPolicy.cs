using System;
using mRemoteNG.Resources.Language;
using mRemoteNG.Security.PasswordCreation;

namespace mRemoteNG.Security.MasterKeys
{
    /// <summary>What a new master password must meet: at least 12 characters and a zxcvbn score of 3 or more.</summary>
    public static class MasterPasswordPolicy
    {
        public const int MinimumLength = 12;
        public const int MinimumScore = 3;

        /// <returns>null when the password is acceptable, otherwise the reason it is not.</returns>
        public static string Validate(string password)
        {
            if (string.IsNullOrEmpty(password) || password.Length < MinimumLength)
                return Language.MasterPasswordTooShort;

            string[] userInputs = { Environment.UserName, Environment.MachineName, "mRemoteNG" };
            // The meter does not rate very long passwords; their beginning is rated instead, so a long
            // run of one character is not accepted unrated.
            string rated = password.Length > PasswordStrengthMeter.MaximumPasswordLength
                ? password.Substring(0, PasswordStrengthMeter.MaximumPasswordLength)
                : password;
            PasswordStrengthResult result = PasswordStrengthMeter.Evaluate(rated, userInputs);
            bool strongEnough = result.Strength is PasswordStrength.Good or PasswordStrength.Strong;
            return strongEnough ? null : Language.MasterPasswordTooWeak;
        }
    }
}
