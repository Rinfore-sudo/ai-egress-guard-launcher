using System.Runtime.InteropServices;
using System.Security.Cryptography.X509Certificates;

namespace Aeg.Core.Win;

/// <summary>
/// 原生 Win32 Authenticode（WinVerifyTrust）与 Windows 安全目录查询：
/// 为嵌入式数字签名提供毫秒级进程内校验，消除 PowerShell Get-AuthenticodeSignature 冷启动开销；
/// 对于目录签名等特殊情形返回 FallbackNeeded，确保不漏判亦不误杀。
/// </summary>
internal static class Authenticode
{
    internal enum OutcomeKind { Valid, Invalid, FallbackNeeded }

    internal sealed class VerifyResult : IDisposable
    {
        public OutcomeKind Kind { get; }
        public X509Certificate2? Certificate { get; }
        public string Detail { get; }

        public VerifyResult(OutcomeKind kind, string detail, X509Certificate2? certificate = null)
        {
            Kind = kind;
            Detail = detail;
            Certificate = certificate;
        }

        public void Dispose() => Certificate?.Dispose();
    }

    private static readonly Guid ActionGenericVerifyV2 = new("00AAC56B-CD44-11d0-8CC2-00C04FC295EE");
    private const uint WtdUiNone = 2;
    private const uint WtdRevokeWholeChain = 1;
    private const uint WtdChoiceFile = 1;
    private const uint WtdStateActionVerify = 1;
    private const uint WtdStateActionClose = 2;
    private const uint WtdRevocationCheckChain = 0x00000040;
    private const uint WtdCacheOnlyUrlRetrieval = 0x00001000;

    private const int TrustENoSignature = unchecked((int)0x800B0100);
    private const int TrustEProviderUnknown = unchecked((int)0x800B0001);
    private const int CertERevocationFailure = unchecked((int)0x800B010E);
    private const int CryptENoRevocationCheck = unchecked((int)0x80092012);
    private const int CryptERevocationOffline = unchecked((int)0x80092013);

    [StructLayout(LayoutKind.Sequential, CharSet = CharSet.Unicode)]
    private struct WinTrustFileInfo
    {
        public uint cbStruct;
        public IntPtr pcwszFilePath;
        public IntPtr hFile;
        public IntPtr pgKnownSubject;
    }

    [StructLayout(LayoutKind.Sequential, CharSet = CharSet.Unicode)]
    private struct WinTrustData
    {
        public uint cbStruct;
        public IntPtr pPolicyCallbackData;
        public IntPtr pSIPClientData;
        public uint dwUIChoice;
        public uint fdwRevocationChecks;
        public uint dwUnionChoice;
        public IntPtr pFile;
        public uint dwStateAction;
        public IntPtr hWVTStateData;
        public IntPtr pwszURLReference;
        public uint dwProvFlags;
        public uint dwUIContext;
        public IntPtr pSignatureSettings;
    }

    [DllImport("wintrust.dll", ExactSpelling = true, SetLastError = true, CharSet = CharSet.Unicode)]
    private static extern int WinVerifyTrust(IntPtr hwnd, [MarshalAs(UnmanagedType.LPStruct)] Guid pgActionID, ref WinTrustData pWVTData);

    [DllImport("wintrust.dll", SetLastError = true)]
    private static extern bool CryptCATAdminAcquireContext2(out IntPtr phCatAdmin, IntPtr pgSubsystem, [MarshalAs(UnmanagedType.LPWStr)] string pwszHashAlgorithm, IntPtr pStrongHashPolicy, uint dwFlags);

    [DllImport("wintrust.dll", SetLastError = true)]
    private static extern bool CryptCATAdminReleaseContext(IntPtr hCatAdmin, uint dwFlags);

    [DllImport("wintrust.dll", SetLastError = true)]
    private static extern bool CryptCATAdminCalcHashFromFileHandle2(IntPtr hCatAdmin, IntPtr hFile, ref int pcbHash, byte[]? pbHash, uint dwFlags);

    [DllImport("wintrust.dll", SetLastError = true)]
    private static extern IntPtr CryptCATAdminEnumCatalogFromHash(IntPtr hCatAdmin, byte[] pbHash, int cbHash, uint dwFlags, IntPtr phPrevCatInfo);

    [DllImport("wintrust.dll", SetLastError = true)]
    private static extern bool CryptCATAdminReleaseCatalogContext(IntPtr hCatAdmin, IntPtr hCatInfo, uint dwFlags);

    public static VerifyResult VerifyEmbedded(string path)
    {
        if (string.IsNullOrWhiteSpace(path) || !File.Exists(path))
            return new VerifyResult(OutcomeKind.Invalid, "文件不存在");

        IntPtr filePathPtr = IntPtr.Zero;
        IntPtr pFile = IntPtr.Zero;
        var data = new WinTrustData();
        var verifyInvoked = false;
        try
        {
            filePathPtr = Marshal.StringToCoTaskMemUni(path);
            var fileInfo = new WinTrustFileInfo
            {
                cbStruct = (uint)Marshal.SizeOf<WinTrustFileInfo>(),
                pcwszFilePath = filePathPtr
            };
            pFile = Marshal.AllocHGlobal(Marshal.SizeOf<WinTrustFileInfo>());
            Marshal.StructureToPtr(fileInfo, pFile, false);

            data = new WinTrustData
            {
                cbStruct = (uint)Marshal.SizeOf<WinTrustData>(),
                dwUIChoice = WtdUiNone,
                fdwRevocationChecks = WtdRevokeWholeChain,
                dwUnionChoice = WtdChoiceFile,
                pFile = pFile,
                dwStateAction = WtdStateActionVerify,
                dwProvFlags = WtdRevocationCheckChain | WtdCacheOnlyUrlRetrieval
            };

            verifyInvoked = true;
            var hr = WinVerifyTrust(IntPtr.Zero, ActionGenericVerifyV2, ref data);
            if (hr == 0)
            {
                try
                {
#pragma warning disable SYSLIB0057 // NET8 X509CertificateLoader 未上线，沿用 CreateFromSignedFile 读取已验签证书
                    using var baseCert = X509Certificate.CreateFromSignedFile(path);
#pragma warning restore SYSLIB0057
                    return new VerifyResult(OutcomeKind.Valid, "SIGNED", new X509Certificate2(baseCert));
                }
                catch
                {
                    return new VerifyResult(OutcomeKind.FallbackNeeded, "CERT_READ_FAILED");
                }
            }

            if (hr == TrustENoSignature)
                return IsCatalogSigned(path)
                    ? new VerifyResult(OutcomeKind.FallbackNeeded, "CATALOG_SIGNED")
                    : new VerifyResult(OutcomeKind.Invalid, "UNSIGNED");

            if (hr is CertERevocationFailure or CryptENoRevocationCheck or CryptERevocationOffline
                or TrustEProviderUnknown)
                return new VerifyResult(OutcomeKind.FallbackNeeded, $"FALLBACK:0x{hr:X8}");

            return new VerifyResult(OutcomeKind.Invalid, $"INVALID:0x{hr:X8}");
        }
        catch (Exception ex) when (ex is DllNotFoundException or EntryPointNotFoundException or UnauthorizedAccessException or IOException)
        {
            return new VerifyResult(OutcomeKind.FallbackNeeded, ex.GetType().Name);
        }
        finally
        {
            if (verifyInvoked)
            {
                try
                {
                    data.dwStateAction = WtdStateActionClose;
                    WinVerifyTrust(IntPtr.Zero, ActionGenericVerifyV2, ref data);
                }
                catch { }
            }
            if (pFile != IntPtr.Zero) Marshal.FreeHGlobal(pFile);
            if (filePathPtr != IntPtr.Zero) Marshal.FreeCoTaskMem(filePathPtr);
        }
    }

    private static bool IsCatalogSigned(string path)
    {
        if (!CryptCATAdminAcquireContext2(out var admin, IntPtr.Zero, "SHA256", IntPtr.Zero, 0))
            return false;
        try
        {
            using var fs = File.OpenRead(path);
            var handle = fs.SafeFileHandle.DangerousGetHandle();
            var len = 0;
            CryptCATAdminCalcHashFromFileHandle2(admin, handle, ref len, null, 0);
            if (len <= 0) return false;
            var hash = new byte[len];
            if (!CryptCATAdminCalcHashFromFileHandle2(admin, handle, ref len, hash, 0))
                return false;
            var catInfo = CryptCATAdminEnumCatalogFromHash(admin, hash, len, 0, IntPtr.Zero);
            if (catInfo == IntPtr.Zero) return false;
            CryptCATAdminReleaseCatalogContext(admin, catInfo, 0);
            return true;
        }
        catch
        {
            return false;
        }
        finally
        {
            CryptCATAdminReleaseContext(admin, 0);
        }
    }
}
