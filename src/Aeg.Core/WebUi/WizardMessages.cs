using System.Text.Json;

namespace Aeg.Core.WebUi;

public static class WizardMessages
{
    public static string Wizard(long generation, object view) =>
        JsonSerializer.Serialize(new { type = "wizard", generation, view }, UiJson.Options);

    public static string Reply(UiReply reply, Accounts.AccountLineTest? test = null) => test is null
        ? JsonSerializer.Serialize(new { type = "reply", reply }, UiJson.Options)
        : JsonSerializer.Serialize(new { type = "reply", reply = new {
            reply.RequestId, reply.Ok, reply.ReasonCode, reply.Message,
            test.LatencyMs, test.Country, test.CountryName, test.Asn, test.Org, test.Error
        } }, UiJson.Options);

    public static string Reply(UiReply reply, Accounts.AccountLinesTestResult batch) =>
        JsonSerializer.Serialize(new { type = "reply", reply = new {
            reply.RequestId, reply.Ok, reply.ReasonCode, reply.Message, batch.Lines
        } }, UiJson.Options);

    public static string Reply(UiReply reply, Accounts.AccountSwitchPreparation preparation) =>
        JsonSerializer.Serialize(new { type = "reply", reply = new UiPrepareSwitchReply(
            reply.RequestId, preparation.Ok, preparation.TimeZone, preparation.Message)
        }, UiJson.Options);
}

public interface IWizardBackend
{
    long Generation { get; }
    void Start(Action<string> post);
    void Handle(UiCommand command, Action<string> post);
}
