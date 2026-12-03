using Aeg.Core.Accounts;
using Aeg.Core.WebUi;

namespace Aeg.Tests;

internal static partial class Program
{
    private static void TestLogin()
    {
        var dir = Path.Combine(Path.GetTempPath(), "aeg-login-" + Guid.NewGuid().ToString("N"));
        Directory.CreateDirectory(dir);
        var db = Path.Combine(dir, "cookies.sqlite");
        var wal = db + "-wal";
        try
        {
            Check("login missing", AccountLogin.Detect(dir, false) == false);
            File.WriteAllText(db, "sessionKey claude.ai");
            Check("login both", AccountLogin.Detect(dir, false) == true);
            Check("login private", AccountLogin.Detect(dir, true) == false);
            File.WriteAllText(db, "sessionKey");
            Check("login session only", AccountLogin.Detect(dir, false) == false);
            File.WriteAllText(db, "claude.ai");
            Check("login domain only", AccountLogin.Detect(dir, false) == false);
            File.WriteAllText(wal, "sessionKey claude.ai");
            Check("login wal", AccountLogin.Detect(dir, false) == true);
            File.Delete(wal);
            File.WriteAllText(db, new string('x', 65532) + "sessionKey claude.ai");
            Check("login chunk boundary", AccountLogin.Detect(dir, false) == true);
            using (var held = new FileStream(db, FileMode.Open, FileAccess.ReadWrite, FileShare.None))
                Check("login locked", AccountLogin.Detect(dir, false) is null);
            var checker = new KycChecker(detectLogin: _ => false);
            var result = checker.CheckAsync(new(dir, Path.Combine(dir, "result.json"), "test")).GetAwaiter().GetResult();
            Check("login kyc execution", result.Status == "unknown" && result.Raw == "未登录");
            var view = new MainKyc(true, null, false, null).WithLogin(false, false);
            Check("login kyc view", !view.Available && view.Reason == "请先登录 Claude" && view.LoggedIn == false);
            var privacy = new MainKyc(false, KycSession.PrivacyReason(true), false, null).WithLogin(false, true);
            Check("login kyc privacy reason", privacy.Reason == KycSession.PrivacyReason(true));
            Check("login command empty", CommandSchema.ValidateArgs(UiCommandKind.OpenAccountLogin, new Dictionary<string, string>(), out _));
            Check("login command extra", !CommandSchema.ValidateArgs(UiCommandKind.OpenAccountLogin, new Dictionary<string, string> { ["id"] = "x" }, out _));
        }
        finally { Directory.Delete(dir, true); }
    }
}
