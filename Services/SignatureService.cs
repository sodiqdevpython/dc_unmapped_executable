using System;
using System.Collections.Concurrent;
using System.IO;
using System.Runtime.InteropServices;
using System.Security.Cryptography.X509Certificates;

namespace dc_unmapped_executable.Services
{
    public enum SignatureStatus
    {
        Unknown,        // Tekshirib bo'lmadi (fayl yo'q, huquq yo'q)
        NotSigned,      // Imzolanmagan
        Invalid,        // Imzolangan, lekin yaroqsiz (buzilgan, muddati o'tgan)
        Valid,          // Imzolangan va yaroqli
        ValidMicrosoft, // Microsoft tomonidan imzolangan (eng ishonchli)
        ValidTrusted    // Boshqa ishonchli vendor (Google, Adobe, ...)
    }

    public class SignatureInfo
    {
        public SignatureStatus Status { get; set; }
        public string SignerName { get; set; }      // "Microsoft Corporation"
        public string Issuer { get; set; }          // Chiqaruvchi CA
        public DateTime? ValidFrom { get; set; }
        public DateTime? ValidTo { get; set; }

        public bool IsTrusted =>
            Status == SignatureStatus.Valid ||
            Status == SignatureStatus.ValidMicrosoft ||
            Status == SignatureStatus.ValidTrusted;

        public bool IsHighTrust =>
            Status == SignatureStatus.ValidMicrosoft ||
            Status == SignatureStatus.ValidTrusted;
    }

    /// <summary>
    /// Fayl digital signature'ini tekshiradi.
    /// Natijalar cache qilinadi — bir xil faylni qayta-qayta tekshirmaslik uchun.
    /// </summary>
    public static class SignatureService
    {
        private static readonly ConcurrentDictionary<string, SignatureInfo> _cache
            = new ConcurrentDictionary<string, SignatureInfo>(StringComparer.OrdinalIgnoreCase);

        // WinVerifyTrust orqali chuqur tekshiruv uchun
        private static readonly Guid WINTRUST_ACTION_GENERIC_VERIFY_V2 =
            new Guid("{00AAC56B-CD44-11d0-8CC2-00C04FC295EE}");

        /// <summary>
        /// Bu fayl imzolanganmi va kim tomonidan?
        /// </summary>
        public static SignatureInfo Check(string filePath)
        {
            if (string.IsNullOrEmpty(filePath))
                return new SignatureInfo { Status = SignatureStatus.Unknown };

            // Cache'dan qarash
            if (_cache.TryGetValue(filePath, out var cached))
                return cached;

            var info = new SignatureInfo { Status = SignatureStatus.Unknown };

            try
            {
                if (!File.Exists(filePath))
                {
                    info.Status = SignatureStatus.Unknown;
                    _cache[filePath] = info;
                    return info;
                }

                // 1-bosqich: Sertifikatni olish
                X509Certificate cert;
                try
                {
                    cert = X509Certificate.CreateFromSignedFile(filePath);
                }
                catch
                {
                    // Imzo yo'q yoki o'qib bo'lmadi
                    info.Status = SignatureStatus.NotSigned;
                    _cache[filePath] = info;
                    return info;
                }

                // 2-bosqich: Sertifikat ma'lumotlarini olish
                var cert2 = new X509Certificate2(cert);
                info.SignerName = ExtractCN(cert2.Subject);
                info.Issuer = ExtractCN(cert2.Issuer);
                info.ValidFrom = cert2.NotBefore;
                info.ValidTo = cert2.NotAfter;

                // 3-bosqich: Muddati o'tganmi?
                if (DateTime.Now > cert2.NotAfter || DateTime.Now < cert2.NotBefore)
                {
                    info.Status = SignatureStatus.Invalid;
                    _cache[filePath] = info;
                    return info;
                }

                // 4-bosqich: WinVerifyTrust — cryptographic validation
                //           (sertifikat faylga mos keladimi, buzilmaganmi)
                bool cryptoValid = VerifyWithWinTrust(filePath);

                if (!cryptoValid)
                {
                    info.Status = SignatureStatus.Invalid;
                    _cache[filePath] = info;
                    return info;
                }

                // 5-bosqich: Kim imzolagan? Microsoft? Boshqa ishonchli vendor?
                info.Status = ClassifySigner(info.SignerName);
            }
            catch (Exception)
            {
                info.Status = SignatureStatus.Unknown;
            }

            _cache[filePath] = info;
            return info;
        }

        /// <summary>
        /// Signer nomiga qarab trust darajasini aniqlash.
        /// </summary>
        private static SignatureStatus ClassifySigner(string signer)
        {
            if (string.IsNullOrEmpty(signer))
                return SignatureStatus.Valid;

            string lower = signer.ToLowerInvariant();

            // Microsoft
            if (lower.Contains("microsoft"))
                return SignatureStatus.ValidMicrosoft;

            // Keng tarqalgan ishonchli vendorlar
            string[] trusted = new[]
            {
                "google llc", "google inc",
                "mozilla corporation",
                "adobe", "apple inc",
                "oracle", "sun microsystems",
                "jetbrains", "github",
                "nvidia", "intel corporation", "amd",
                "valve", "discord inc",
                "spotify", "slack technologies",
                "zoom video", "telegram",
                "dropbox", "notion labs",
                "vmware", "citrix",
                "realtek", "logitech",
                "openvpn", "wireguard"
            };

            foreach (var t in trusted)
            {
                if (lower.Contains(t))
                    return SignatureStatus.ValidTrusted;
            }

            return SignatureStatus.Valid;
        }

        /// <summary>
        /// "CN=Microsoft Corporation, O=..." dan "Microsoft Corporation" ajratib olish.
        /// </summary>
        private static string ExtractCN(string distinguishedName)
        {
            if (string.IsNullOrEmpty(distinguishedName))
                return "";

            int cnIdx = distinguishedName.IndexOf("CN=", StringComparison.OrdinalIgnoreCase);
            if (cnIdx < 0) return distinguishedName;

            int start = cnIdx + 3;
            int end = distinguishedName.IndexOf(',', start);
            if (end < 0) end = distinguishedName.Length;

            return distinguishedName.Substring(start, end - start).Trim();
        }

        // ============ WinVerifyTrust P/Invoke ============

        [DllImport("wintrust.dll", ExactSpelling = true, CharSet = CharSet.Unicode)]
        private static extern int WinVerifyTrust(
            IntPtr hwnd, [In, MarshalAs(UnmanagedType.LPStruct)] Guid pgActionID,
            IntPtr pWVTData);

        private static bool VerifyWithWinTrust(string filePath)
        {
            WINTRUST_FILE_INFO fileInfo = new WINTRUST_FILE_INFO
            {
                cbStruct = (uint)Marshal.SizeOf(typeof(WINTRUST_FILE_INFO)),
                pcwszFilePath = filePath,
                hFile = IntPtr.Zero,
                pgKnownSubject = IntPtr.Zero
            };

            IntPtr pFileInfo = Marshal.AllocHGlobal(Marshal.SizeOf(typeof(WINTRUST_FILE_INFO)));
            Marshal.StructureToPtr(fileInfo, pFileInfo, false);

            WINTRUST_DATA trustData = new WINTRUST_DATA
            {
                cbStruct = (uint)Marshal.SizeOf(typeof(WINTRUST_DATA)),
                pPolicyCallbackData = IntPtr.Zero,
                pSIPClientData = IntPtr.Zero,
                dwUIChoice = 2,           // WTD_UI_NONE
                fdwRevocationChecks = 0,  // WTD_REVOKE_NONE
                dwUnionChoice = 1,        // WTD_CHOICE_FILE
                pFile = pFileInfo,
                dwStateAction = 0,
                hWVTStateData = IntPtr.Zero,
                pwszURLReference = null,
                dwProvFlags = 0x00000040, // WTD_CACHE_ONLY_URL_RETRIEVAL
                dwUIContext = 0
            };

            IntPtr pTrustData = Marshal.AllocHGlobal(Marshal.SizeOf(typeof(WINTRUST_DATA)));
            Marshal.StructureToPtr(trustData, pTrustData, false);

            try
            {
                Guid action = WINTRUST_ACTION_GENERIC_VERIFY_V2;
                int result = WinVerifyTrust(IntPtr.Zero, action, pTrustData);
                return result == 0;  // 0 = TRUST_E_OK
            }
            finally
            {
                Marshal.FreeHGlobal(pFileInfo);
                Marshal.FreeHGlobal(pTrustData);
            }
        }

        [StructLayout(LayoutKind.Sequential, CharSet = CharSet.Unicode)]
        private struct WINTRUST_FILE_INFO
        {
            public uint cbStruct;
            [MarshalAs(UnmanagedType.LPWStr)]
            public string pcwszFilePath;
            public IntPtr hFile;
            public IntPtr pgKnownSubject;
        }

        [StructLayout(LayoutKind.Sequential, CharSet = CharSet.Unicode)]
        private struct WINTRUST_DATA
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
            [MarshalAs(UnmanagedType.LPWStr)]
            public string pwszURLReference;
            public uint dwProvFlags;
            public uint dwUIContext;
        }
    }
}