using System.Text.Json;

namespace Aeg.Core.WebUi;

public static class MainMessages
{
    public static string Main(long generation, object view) =>
        JsonSerializer.Serialize(new { type = "main", generation, view }, UiJson.Options);

    public static string Usage(object usage) =>
        JsonSerializer.Serialize(new { type = "usage", usage }, UiJson.Options);
}
