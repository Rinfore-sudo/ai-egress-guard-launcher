using System.Text.RegularExpressions;

namespace Aeg.Core.Usage;

/// <summary>USD per million tokens. Cache writes are 1.25x (5 minutes) and 2x (1 hour) the input price.</summary>
public sealed record ModelPrice(decimal Input, decimal Output, decimal CacheReadMultiplier, bool GeoMultiplier = true,
    decimal? FastInput = null, decimal? FastOutput = null, int LongPromptOver = 0, decimal? LongInput = null, decimal? LongOutput = null);

/// <summary>
/// What a recorded Claude Code message would cost at the published first-party API prices. This is
/// an estimate for comparison: a subscription is not billed per token, and the figure Claude Code
/// shows for a session is computed by Claude Code itself and may differ.
/// Source: https://platform.claude.com/docs/en/about-claude/pricing (read 2026-11-17). Update the
/// table and <see cref="AsOf"/> together.
/// </summary>
public static class ModelPricing
{
    public const string AsOf = "2026-11-17";

    private static readonly (string Id, ModelPrice Price)[] Table =
    {
        ("claude-fable-5-2", new(8m, 40m, 0.025m, FastInput: 16m, FastOutput: 80m)),
        ("claude-mythos-5-2", new(8m, 40m, 0.025m, FastInput: 16m, FastOutput: 80m)),
        ("claude-fable-5-1", new(10m, 50m, 0.025m)),
        ("claude-mythos-5-1", new(10m, 50m, 0.025m)),
        ("claude-fable-5", new(10m, 50m, 0.1m)),
        ("claude-mythos-5", new(10m, 50m, 0.1m)),
        ("claude-opus-5-5", new(4m, 20m, 0.05m, FastInput: 8m, FastOutput: 40m)),
        ("claude-opus-5", new(5m, 25m, 0.1m, FastInput: 10m, FastOutput: 50m)),
        ("claude-opus-4-8", new(5m, 25m, 0.1m, FastInput: 10m, FastOutput: 50m)),
        ("claude-opus-4-7", new(5m, 25m, 0.1m)),
        ("claude-opus-4-6", new(5m, 25m, 0.1m)),
        ("claude-opus-4-5", new(5m, 25m, 0.1m, GeoMultiplier: false)),
        ("claude-opus-4-1", new(15m, 75m, 0.1m, GeoMultiplier: false)),
        ("claude-opus-4", new(15m, 75m, 0.1m, GeoMultiplier: false)),
        ("claude-sonnet-5-5", new(2m, 10m, 0.05m)),
        ("claude-sonnet-5", new(2m, 10m, 0.1m)),
        ("claude-sonnet-4-6", new(3m, 15m, 0.1m)),
        ("claude-sonnet-4-5", new(3m, 15m, 0.1m, GeoMultiplier: false)),
        ("claude-sonnet-4", new(3m, 15m, 0.1m, GeoMultiplier: false)),
        ("claude-haiku-5-5", new(0.10m, 0.50m, 0.1m, LongPromptOver: 100_000, LongInput: 0.50m, LongOutput: 2.50m)),
        ("claude-haiku-4-5", new(1m, 5m, 0.1m, GeoMultiplier: false))
    };

    // After the id only a release date (or nothing) may follow: "claude-opus-5-6" must not be priced as Opus 5.
    private static readonly Regex Suffix = new(@"\A(-\d{8}|-latest)?\z", RegexOptions.CultureInvariant);

    /// <summary>Null for a model that is not in the table: its usage is shown without a price rather than with a guess.</summary>
    public static ModelPrice? Find(string? model)
    {
        if (string.IsNullOrWhiteSpace(model)) return null;
        var id = model.Trim().ToLowerInvariant();
        var bracket = id.IndexOf('[');          // "claude-sonnet-4-5[1m]"
        if (bracket > 0) id = id[..bracket];
        foreach (var (prefix, price) in Table)
            if (id.StartsWith(prefix, StringComparison.Ordinal) && Suffix.IsMatch(id[prefix.Length..])) return price;
        return null;
    }

    /// <summary>USD for one message, or null when the model has no published price here.</summary>
    public static decimal? Cost(string? model, long input, long output, long cacheWrite5m, long cacheWrite1h, long cacheRead,
        string? speed = null, string? inferenceGeo = null)
    {
        if (Find(model) is not { } price) return null;
        var inRate = price.Input; var outRate = price.Output;
        if (string.Equals(speed, "fast", StringComparison.OrdinalIgnoreCase) && price.FastInput is { } fastIn && price.FastOutput is { } fastOut)
        {
            inRate = fastIn; outRate = fastOut;
        }
        else if (price.LongPromptOver > 0 && input + cacheWrite5m + cacheWrite1h + cacheRead > price.LongPromptOver
                 && price.LongInput is { } longIn && price.LongOutput is { } longOut)
        {
            inRate = longIn; outRate = longOut;
        }
        var usd = (input * inRate + cacheWrite5m * inRate * 1.25m + cacheWrite1h * inRate * 2m
                   + cacheRead * inRate * price.CacheReadMultiplier + output * outRate) / 1_000_000m;
        if (price.GeoMultiplier && string.Equals(inferenceGeo, "us", StringComparison.OrdinalIgnoreCase)) usd *= 1.1m;
        return usd;
    }
}
