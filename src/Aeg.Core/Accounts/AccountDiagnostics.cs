using System.Text.RegularExpressions;

namespace Aeg.Core.Accounts;

public static class AccountDiagnostics
{
    public static string Message(Exception ex) => Regex.Replace(
        Regex.Replace(ex.Message, @"https?://[^\s""']+|\b(?:\d{1,3}\.){3}\d{1,3}\b", "[redacted]"), @"[\r\n]+", " ");
}
