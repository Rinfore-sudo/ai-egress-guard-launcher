using System.Collections;
using System.Runtime.InteropServices;
using System.Text.Json;
using Aeg.Core.Win;

namespace Aeg.Core.Policy;

public sealed record NrptEffectiveRule(string Namespace, IReadOnlyList<string> Servers)
{
    public static IReadOnlyList<NrptEffectiveRule> Parse(JsonElement json)
    {
        if (json.ValueKind == JsonValueKind.Object && json.TryGetProperty("effective", out var wrapper)) json = wrapper;
        var items = json.ValueKind == JsonValueKind.Array ? json.EnumerateArray().ToArray() : new[] { json };
        var result = new List<NrptEffectiveRule>();
        foreach (var item in items.Where(x => x.ValueKind == JsonValueKind.Object))
        {
            static string Key(JsonElement obj, string key)
            {
                foreach (var property in obj.EnumerateObject())
                    if (property.Name.Equals(key, StringComparison.OrdinalIgnoreCase)) return property.Name;
                return key;
            }
            var names = WindowsFacts.StrArr(item, Key(item, "namespace"));
            var servers = WindowsFacts.StrArr(item, Key(item, "servers"));
            if (servers.Count == 0) servers = WindowsFacts.StrArr(item, Key(item, "NameServers"));
            foreach (var ns in names) result.Add(new(NrptPolicy.Normalize(ns), servers));
        }
        return result;
    }
}

public interface INrptBackend
{
    PolicyResult Apply(IReadOnlyList<string> namespaces, string host);
    PolicyResult Remove();
    IReadOnlyList<NrptEffectiveRule> Read();
}

public sealed class NrptBackendFallback(INrptBackend native, INrptBackend powershell, Action<string, string> audit)
{
    public PolicyResult Execute(Func<INrptBackend, PolicyResult> operation)
    {
        string reason;
        try { var result = operation(native); if (result.Ok) return result; reason = "verification_failed: " + result.Detail; }
        catch (Exception ex) { reason = ex.GetType().Name + ": " + ex.HResult; }
        audit("write", reason);
        var fallback = operation(powershell);
        return fallback with { Detail = fallback.Detail + "（已改用 PowerShell 方式）" };
    }
    public IReadOnlyList<NrptEffectiveRule> Read()
    {
        try { return native.Read(); }
        catch (Exception ex) { audit("read", ex.GetType().Name + ": " + ex.HResult); return powershell.Read(); }
    }
}

public sealed record NrptStoredRule(string Id, string Comment, IReadOnlyList<string> Namespaces);
public interface INrptStore
{
    IReadOnlyList<NrptStoredRule> Rules();
    string Add(string ns, string host);
    void Delete(string id);
    void Flush();
    IReadOnlyList<NrptEffectiveRule> Effective();
}

public static class NrptRotation
{
    public static bool Covers(IReadOnlyList<NrptEffectiveRule> policies, string ns, string host)
    {
        if (!System.Net.IPAddress.TryParse(host, out var expectedIp)) return false;
        var expectedNs = NrptPolicy.Normalize(ns);
        var hits = policies.Where(p => NrptPolicy.Normalize(p.Namespace) == expectedNs).ToArray();
        // Windows 中更具体的子域名 NRPT 策略会覆盖父命名空间，必须一并核验其 DNS 服务器未分叉或置空。
        var covered = policies.Where(p =>
        {
            var normalized = NrptPolicy.Normalize(p.Namespace);
            return normalized == expectedNs || normalized.EndsWith("." + expectedNs, StringComparison.Ordinal);
        });
        return hits.Length > 0 && covered.All(p => p.Servers.Count > 0 && p.Servers.All(s =>
            System.Net.IPAddress.TryParse(s, out var addr) && addr.Equals(expectedIp)));
    }
    public static PolicyResult Apply(INrptStore store, IReadOnlyList<string> namespaces, string host)
    {
        var desired = namespaces.Distinct(StringComparer.OrdinalIgnoreCase).ToArray();
        var old = store.Rules().Where(r => r.Comment == NrptPolicy.CommentTag && r.Namespaces.Count > 0
            && r.Namespaces.All(n => desired.Any(d => NrptPolicy.Normalize(d) == NrptPolicy.Normalize(n)))).ToArray();
        var created = new List<string>();
        bool verified = false, keepOnFailure = false;
        try
        {
            foreach (var ns in desired) created.Add(store.Add(ns, host));
            store.Flush();
            var effective = store.Effective();
            if (desired.Any(ns => !Covers(effective, ns, host)))
            {
                // W46: our own old rules that send these names to another local resolver (Verge mode 127.0.0.1,
                // the bundled core 127.0.0.2) stay in effect over the new ones, so the new ones can only be
                // verified once those are gone. After that the new rules stay even on failure: they point at our
                // own resolver, which refuses Claude's names.
                // Only when the names are in effect but sent elsewhere; nothing in effect at all is a real failure.
                var shadowed = desired.All(ns => effective.Any(p => NrptPolicy.Normalize(p.Namespace) == NrptPolicy.Normalize(ns)));
                if (old.Length == 0 || !shadowed) return new(false, "NRPT 写入后有效策略核验失败", []);
                keepOnFailure = true;
                foreach (var rule in old.Where(r => !created.Contains(r.Id))) store.Delete(rule.Id);
                old = [];
                store.Flush();
                if (desired.Any(ns => !Covers(store.Effective(), ns, host))) return new(false, "NRPT 替换旧规则后有效策略核验失败", []);
            }
            verified = true;
            foreach (var rule in old.Where(r => !created.Contains(r.Id))) store.Delete(rule.Id);
            store.Flush();
            var cleaned = store.Effective();
            if (desired.Any(ns => !Covers(cleaned, ns, host))) return new(false, "NRPT 清理后有效策略核验失败", []);
            return new(true, $"已通过 WMI COM 定向 {desired.Length} 个命名空间并核验生效", desired);
        }
        finally
        {
            // Keep every old rule until verification. Roll back only our own new IDs.
            if (!verified && !keepOnFailure)
            {
                foreach (var id in created) store.Delete(id);
                store.Flush();
            }
        }
    }
}

public sealed class ComNrptBackend : INrptBackend
{
    public PolicyResult Apply(IReadOnlyList<string> namespaces, string host)
    {
        if (!NrptPolicy.CanWrite) return new(false, "需要通过 aeg.exe 管理员进程写入 NRPT 规则", []);
        using var store = new WmiNrptStore();
        return NrptRotation.Apply(store, namespaces, host);
    }
    public PolicyResult Remove()
    {
        if (!NrptPolicy.CanWrite) return new(false, "需要通过 aeg.exe 管理员进程写入 NRPT 规则", []);
        using var store = new WmiNrptStore();
        foreach (var rule in store.Rules().Where(r => r.Comment == NrptPolicy.CommentTag)) store.Delete(rule.Id);
        store.Flush();
        return new(!store.Rules().Any(r => r.Comment == NrptPolicy.CommentTag), "已通过 WMI COM 移除 NRPT 规则", []);
    }
    public IReadOnlyList<NrptEffectiveRule> Read() { using var store = new WmiNrptStore(); return store.Effective(); }
}

// No System.Management package: use Windows' automation COM API and the cmdlets' own provider.
internal sealed class WmiNrptStore : INrptStore, IDisposable
{
    private readonly object locator;
    private readonly object service;
    private readonly string ruleClass;
    private readonly string policyClass;
    private static void Release(object? value) { if (value is not null && Marshal.IsComObject(value)) Marshal.FinalReleaseComObject(value); }
    internal static bool IsMissingWmiClassHResult(int hresult)
        => hresult == unchecked((int)0x80041002) || hresult == unchecked((int)0x80041010);

    public WmiNrptStore()
    {
        locator = Activator.CreateInstance(Type.GetTypeFromProgID("WbemScripting.SWbemLocator", true)!)!;
        try
        {
            service = ((dynamic)locator).ConnectServer(".", @"root\Microsoft\Windows\DNS");
            // Windows 10/11 的 Add/Get/Remove 静态方法定义在 PS_* 类上，MSFT_* 在部分系统仅返回 NotFound (0x80041002)。
            ruleClass = ResolveClass("PS_DnsClientNrptRule", "MSFT_DnsClientNrptRule");
            policyClass = ResolveClass("PS_DnsClientNrptPolicy", "MSFT_DnsClientNrptPolicy");
        }
        catch { if (service is not null) Release(service); Release(locator); throw; }
    }
    private string ResolveClass(string preferred, string compatible)
    {
        object? cls = null;
        try { cls = ((dynamic)service).Get(preferred); return preferred; }
        catch (COMException ex) when (IsMissingWmiClassHResult(ex.HResult)) { cls = ((dynamic)service).Get(compatible); return compatible; }
        finally { Release(cls); }
    }
    private object Call(string cls, string method, params (string Name, object Value)[] values)
    {
        object? definition = null, methods = null, info = null, parameters = null, input = null, properties = null;
        try
        {
            definition = ((dynamic)service).Get(cls);
            methods = ((dynamic)definition).Methods_;
            info = ((dynamic)methods).Item(method);
            parameters = ((dynamic)info).InParameters;
            if (parameters is not null)
            {
                input = ((dynamic)parameters).SpawnInstance_();
                properties = ((dynamic)input).Properties_;
                foreach (var (name, value) in values)
                {
                    object prop = ((dynamic)properties).Item(name);
                    try { ((dynamic)prop).Value = value; } finally { Release(prop); }
                }
            }
            object output = ((dynamic)service).ExecMethod(cls, method, input);
            try
            {
                if (Convert.ToUInt32(Value(output, "ReturnValue") ?? 0) != 0) throw new InvalidOperationException("NRPT WMI provider returned an error");
                return output;
            }
            catch { Release(output); throw; }
        }
        finally { Release(properties); Release(input); Release(parameters); Release(info); Release(methods); Release(definition); }
    }
    private static object? Value(object item, string key)
    {
        object? props = null, prop = null;
        try { props = ((dynamic)item).Properties_; prop = ((dynamic)props).Item(key); return ((dynamic)prop).Value; }
        finally { Release(prop); Release(props); }
    }
    private static string[] Strings(object? value) => value is string s ? [s] : value is IEnumerable items ? items.Cast<object>().Select(Convert.ToString).Select(s => s ?? "").ToArray() : [];
    private List<T> ReadObjects<T>(string cls, Func<object, T> convert, bool effective = false)
    {
        object? output = null, objects = null;
        try
        {
            if (cls.StartsWith("PS_", StringComparison.Ordinal))
            {
                output = effective ? Call(cls, "Get", ("Effective", true)) : Call(cls, "Get");
                objects = Value(output, "CmdletOutput");
            }
            else objects = ((dynamic)service).ExecQuery("SELECT * FROM " + cls);
            var result = new List<T>();
            if (objects is IEnumerable collection)
                foreach (var item in collection) try { result.Add(convert(item)); } finally { Release(item); }
            else if (objects is not null)
                result.Add(convert(objects));
            return result;
        }
        finally { Release(objects); Release(output); }
    }
    public IReadOnlyList<NrptStoredRule> Rules() => ReadObjects(ruleClass, r => new NrptStoredRule(Convert.ToString(Value(r, "Name")) ?? "", Convert.ToString(Value(r, "Comment")) ?? "", Strings(Value(r, "Namespace"))));
    public IReadOnlyList<NrptEffectiveRule> Effective() => ReadObjects(policyClass, r => new NrptEffectiveRule(Convert.ToString(Value(r, "Namespace")) ?? "", Strings(Value(r, "NameServers"))), true);
    public string Add(string ns, string host)
    {
        object output = Call(ruleClass, "Add", ("Namespace", new[] { ns }), ("NameServers", new[] { host }), ("Comment", NrptPolicy.CommentTag), ("PassThru", true));
        object? rule = null;
        try
        {
            rule = Value(output, "CmdletOutput");
            var id = rule is null ? "" : Convert.ToString(Value(rule, "Name")) ?? "";
            if (id.Length == 0) throw new InvalidOperationException("NRPT provider did not return the new rule ID");
            return id;
        }
        finally { Release(rule); Release(output); }
    }
    public void Delete(string id)
    {
        if (ruleClass.StartsWith("PS_", StringComparison.Ordinal))
        { object result = Call(ruleClass, "Remove", ("Name", id), ("Force", true)); Release(result); }
        else
        {
            object instance = ((dynamic)service).Get(ruleClass + ".Name='" + id.Replace("'", "\\'") + "'");
            try { ((dynamic)instance).Delete_(); } finally { Release(instance); }
        }
    }
    [DllImport("dnsapi.dll", SetLastError = true)]
    [return: MarshalAs(UnmanagedType.Bool)]
    private static extern bool DnsFlushResolverCache();
    public void Flush() { if (!DnsFlushResolverCache()) throw new System.ComponentModel.Win32Exception(Marshal.GetLastWin32Error()); }
    public void Dispose() { Release(service); Release(locator); }
}
