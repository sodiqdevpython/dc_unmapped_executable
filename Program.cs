using dc_unmapped_executable.Models;
using dc_unmapped_executable.Services;
using System;

namespace dc_unmapped_executable
{
    class Program
    {
        private static int _threatCount = 0;

        static void Main(string[] args)
        {
            Console.WriteLine("╔══════════════════════════════════════════════════╗");
            Console.WriteLine("║   Unmapped Executable Detector                   ║");
            Console.WriteLine("║   ETW-based real-time detection                  ║");
            Console.WriteLine("╚══════════════════════════════════════════════════╝");
            Console.WriteLine();
            Console.WriteLine("[!] Administrator huquqi talab qilinadi");
            Console.WriteLine();

            var detector = new UnmappedExecDetector();

            detector.OnThreatDetected += PrintAlert;
            detector.OnError += (msg) =>
            {
                var prev = Console.ForegroundColor;
                Console.ForegroundColor = ConsoleColor.DarkGray;
                Console.WriteLine("[err] " + msg);
                Console.ForegroundColor = prev;
            };
            detector.OnInfo += (msg) => Console.WriteLine("[info] " + msg);

            detector.Start();

            Console.WriteLine();
            Console.WriteLine("Monitoring... chiqish uchun Enter bosing.");
            Console.WriteLine();

            Console.ReadLine();

            detector.Stop();

            Console.WriteLine();
            Console.WriteLine("Jami aniqlangan threat: " + _threatCount);
            Console.WriteLine("To'xtatildi.");
        }

        private static void PrintAlert(UnmappedExecAlert a)
        {
            _threatCount++;

            var prev = Console.ForegroundColor;
            Console.ForegroundColor = a.Confidence >= 90
                ? ConsoleColor.Red
                : (a.Confidence >= 80 ? ConsoleColor.Yellow : ConsoleColor.DarkYellow);

            Console.WriteLine();
            Console.WriteLine("╔══════════════════════════════════════════════════");
            Console.WriteLine("║  THREAT #{0}   Confidence: {1}%", _threatCount, a.Confidence);
            Console.WriteLine("╠══════════════════════════════════════════════════");
            Console.WriteLine("║  Process:       {0} (PID={1})", a.ProcessName, a.ProcessId);
            Console.WriteLine("║  Path:          {0}", a.ProcessPath);

            // ===== YANGI: Signature ma'lumoti =====
            if (a.ProcessSignature != null)
            {
                Console.WriteLine("║  Signature:     {0}", FormatSignature(a.ProcessSignature));
                if (!string.IsNullOrEmpty(a.ProcessSignature.SignerName))
                    Console.WriteLine("║  Signer:        {0}", a.ProcessSignature.SignerName);
            }

            Console.WriteLine("║  Thread ID:     {0}", a.ThreadId);
            Console.WriteLine("║  Start Addr:    0x{0:X}", a.ThreadStartAddress);
            Console.WriteLine("║  Region Base:   0x{0:X}  ({1} bytes)", a.RegionBase, a.RegionSize);
            Console.WriteLine("║  Region Type:   {0} / {1}", a.RegionType, a.RegionProtect);
            Console.WriteLine("║  Mapped File:   {0}", a.MappedFile ?? "<UNMAPPED>");
            Console.WriteLine("║  Reason:        {0}", a.Reason);
            Console.WriteLine("║  Evidence:");
            Console.WriteLine("║    RWX alloc:        {0}", Check(a.EvidenceRwxAlloc));
            Console.WriteLine("║    Protect change:   {0}", Check(a.EvidenceProtectChange));
            Console.WriteLine("║    Thread start:     {0}", Check(a.EvidenceThreadStart));
            Console.WriteLine("║    Unmapped:         {0}", Check(a.EvidenceUnmapped));
            Console.WriteLine("║  Time:          {0:HH:mm:ss.fff}", a.DetectedTime);
            Console.WriteLine("╚══════════════════════════════════════════════════");

            Console.ForegroundColor = prev;
        }

        private static string FormatSignature(SignatureInfo sig)
        {
            switch (sig.Status)
            {
                case SignatureStatus.ValidMicrosoft: return "[MS] Microsoft imzolangan (yuqori trust)";
                case SignatureStatus.ValidTrusted: return "[OK] Ishonchli vendor";
                case SignatureStatus.Valid: return "[?] Imzolangan (noma'lum vendor)";
                case SignatureStatus.Invalid: return "[!] Imzo YAROQSIZ (buzilgan/muddati o'tgan)";
                case SignatureStatus.NotSigned: return "[X] Imzolanmagan";
                default: return "[?] Noma'lum";
            }
        }

        private static string Check(bool val)
        {
            return val ? "✓" : "✗";
        }
    }
}