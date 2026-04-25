using dc_unmapped_executable.Models;
using dc_unmapped_executable.Native;
using MyEventTracer;
using System;
using System.Collections.Concurrent;
using System.Diagnostics;
using System.Runtime.InteropServices;
using System.Text;
using System.Threading;

namespace dc_unmapped_executable.Services
{
    /// <summary>
    /// Unmapped Executable detection engine.
    /// 
    /// Strategiya:
    /// 1. VirtualMemory eventlaridan RWX allocation va RW→RX protection change'larni kuzatish
    /// 2. Thread start event kelganda — start address o'sha regionda bo'lsa, alert
    /// 3. Qo'shimcha validatsiya uchun VirtualQueryEx bilan region turini tekshirish
    /// </summary>
    public class UnmappedExecDetector
    {
        public event Action<UnmappedExecAlert> OnThreatDetected;
        public event Action<string> OnError;
        public event Action<string> OnInfo;

        private readonly ProcessPathResolver _pathResolver = new ProcessPathResolver();
        private readonly RegionTracker _regionTracker = new RegionTracker();

        private Timer _cleanupTimer;
        private bool _isRunning;
        private readonly int _selfPid;

        public UnmappedExecDetector()
        {
            _selfPid = Process.GetCurrentProcess().Id;
        }

        public void Start()
        {
            if (_isRunning) return;

            EventTracer.ClearOldSessions();
            var tracer = EventTracer.Instance;

            tracer.ProcessMonitor += OnProcessEvent;
            tracer.ThreadMonitor += OnThreadEvent;
            tracer.VirtualMemoryMonitor += OnVirtualMemoryEvent;
            tracer.ImageLoadMonitor += OnImageLoadEvent;
            tracer.ErrorOccurred += (err) => OnError?.Invoke(err);

            tracer.Start(TraceModule.Process);
            tracer.Start(TraceModule.Thread);
            tracer.Start(TraceModule.VirtualMemory);
            tracer.Start(TraceModule.ImageLoad);

            // Har 30 soniyada eski yozuvlarni tozalash
            _cleanupTimer = new Timer(
                (s) => _regionTracker.CleanupStale(),
                null,
                TimeSpan.FromSeconds(30),
                TimeSpan.FromSeconds(30));

            _isRunning = true;
            OnInfo?.Invoke("Detector ishga tushdi: Process, Thread, VirtualMemory, ImageLoad modullari faol");
        }

        public void Stop()
        {
            if (!_isRunning) return;

            var tracer = EventTracer.Instance;
            tracer.ProcessMonitor -= OnProcessEvent;
            tracer.ThreadMonitor -= OnThreadEvent;
            tracer.VirtualMemoryMonitor -= OnVirtualMemoryEvent;
            tracer.ImageLoadMonitor -= OnImageLoadEvent;

            _cleanupTimer?.Dispose();
            _cleanupTimer = null;

            _isRunning = false;
        }

        // =============================================================
        //  EVENT HANDLERLAR
        // =============================================================

        private void OnProcessEvent(ProcessTraceData data)
        {
            if (data.IsStart)
            {
                _pathResolver.SetPath(data.ProcessId, data.ImageFileName);
            }
            else
            {
                // Process tugadi — ma'lumotlarni tozalaymiz
                _pathResolver.RemoveProcess(data.ProcessId);
                _regionTracker.RemoveProcess(data.ProcessId);
            }
        }

        private void OnImageLoadEvent(ImageLoadTraceData data)
        {
            // Asosiy EXE yuklanganda process path'ni yangilash
            if (data.IsLoad &&
                !string.IsNullOrEmpty(data.FileName) &&
                data.FileName.EndsWith(".exe", StringComparison.OrdinalIgnoreCase))
            {
                _pathResolver.SetPath(data.ProcessId, data.FileName);
            }
        }

        private void OnVirtualMemoryEvent(VirtualMemoryTraceData data)
        {
            if (data.ProcessId <= 4) return;
            if (data.ProcessId == _selfPid) return;

            string op = data.OperationType?.ToUpperInvariant() ?? "";

            bool isAlloc = op.Contains("ALLOC");
            bool isProtect = op.Contains("PROTECT");

            if (!isAlloc && !isProtect) return;

            bool isExec = (data.Flags & (int)NativeMethods.PAGE_EXECUTE_MASK) != 0;
            bool isRw = (data.Flags & (int)NativeMethods.PAGE_READWRITE)
                          == (int)NativeMethods.PAGE_READWRITE;

            // Faqat executable yoki RW (keyinchalik execute bo'lishi mumkin) bo'lsa kuzatamiz
            if (!isExec && !isRw) return;

            _regionTracker.TrackOrUpdate(
                data.ProcessId, data.BaseAddress,
                data.RegionSize, data.Flags, isAlloc);
        }

        private void OnThreadEvent(ThreadTraceData data)
        {
            if (!data.IsStart) return;
            if (data.Win32StartAddr == 0) return;
            if (data.ProcessId <= 4) return;
            if (data.ProcessId == _selfPid) return;

            try
            {
                // 1. Bizning kuzatuvimizdagi regionlardan qidiraylik (tezkor yo'l)
                var tracked = _regionTracker.FindRegionByAddress(
                    data.ProcessId, data.Win32StartAddr);

                if (tracked != null)
                {
                    _regionTracker.MarkThreadExecution(tracked);
                    AnalyzeTrackedRegion(data, tracked);
                    return;
                }

                // 2. Kuzatuvda yo'q bo'lsa, VirtualQueryEx bilan tekshiramiz
                //    (ETW eventlari ba'zan kech kelishi yoki miss bo'lishi mumkin)
                AnalyzeViaVirtualQuery(data);
            }
            catch (Exception ex)
            {
                OnError?.Invoke("Thread analysis failed: " + ex.Message);
            }
        }

        // =============================================================
        //  ANALIZ LOGIKASI
        // =============================================================

        /// <summary>
        /// Kuzatuvdagi region uchun thread start tushdi — xulosa chiqaramiz.
        /// </summary>
        private void AnalyzeTrackedRegion(ThreadTraceData data, MemoryRegionRecord r)
        {
            if (r.WasAlertedAlready) return;

            int confidence = 0;
            string reason;

            // Eng xavfli — RW→RX sinkali texnika + thread start
            if (r.ProtectionChangedToExec)
            {
                confidence = 98;
                reason = "RW→RX protection change + thread started (stealth shellcode)";
            }
            // RWX allocation + thread start = klassik shellcode
            else if (r.WasAllocatedAsRwx)
            {
                confidence = 95;
                reason = "RWX allocation + thread started (classic shellcode)";
            }
            // Executable region'da thread start (boshqa yo'l bilan yaratilgan)
            else
            {
                confidence = 80;
                reason = "Thread started in tracked executable region";
            }

            r.WasAlertedAlready = true;

            RaiseAlert(data, r, confidence, reason,
                       evidenceRwx: r.WasAllocatedAsRwx,
                       evidenceProtect: r.ProtectionChangedToExec,
                       evidenceThread: true);
        }

        /// <summary>
        /// ETW kuzatuvida yo'q bo'lsa — xotirani bevosita so'raymiz.
        /// Bu eng ishonchli fallback.
        /// </summary>
        private void AnalyzeViaVirtualQuery(ThreadTraceData data)
        {
            IntPtr hProc = NativeMethods.OpenProcess(
                NativeMethods.PROCESS_QUERY_LIMITED_INFORMATION |
                NativeMethods.PROCESS_VM_READ,
                false, data.ProcessId);

            if (hProc == IntPtr.Zero) return;

            try
            {
                IntPtr addr = new IntPtr(unchecked((long)data.Win32StartAddr));
                NativeMethods.MEMORY_BASIC_INFORMATION mbi;

                uint mbiSize = (uint)Marshal.SizeOf(
                    typeof(NativeMethods.MEMORY_BASIC_INFORMATION));

                int result = NativeMethods.VirtualQueryEx(hProc, addr, out mbi, mbiSize);
                if (result == 0) return;

                // Executable emas — qiziqmaymiz
                if ((mbi.Protect & NativeMethods.PAGE_EXECUTE_MASK) == 0) return;

                // Mapped fayl nomini olish
                var sb = new StringBuilder(1024);
                uint len = NativeMethods.GetMappedFileName(
                    hProc, mbi.BaseAddress, sb, (uint)sb.Capacity);
                string mappedFile = (len > 0) ? sb.ToString() : null;

                // MEM_IMAGE + diskdagi fayl = qonuniy
                if (mbi.Type == NativeMethods.MEM_IMAGE && !string.IsNullOrEmpty(mappedFile))
                {
                    // Lekin RWX bo'lsa — hollowing xavfi
                    if ((mbi.Protect & NativeMethods.PAGE_EXECUTE_READWRITE)
                        == NativeMethods.PAGE_EXECUTE_READWRITE)
                    {
                        RaiseAlertFromMbi(data, mbi, mappedFile, 82,
                            "MEM_IMAGE + RWX (possible process hollowing)",
                            false, false, true);
                    }
                    return;
                }

                // MEM_PRIVATE / MEM_MAPPED + executable = shubhali
                int confidence;
                string reason;

                bool isRwx = (mbi.Protect & NativeMethods.PAGE_EXECUTE_READWRITE)
                             == NativeMethods.PAGE_EXECUTE_READWRITE;

                if (mbi.Type == NativeMethods.MEM_PRIVATE)
                {
                    confidence = isRwx ? 93 : 85;
                    reason = isRwx
                        ? "MEM_PRIVATE + RWX, thread started (shellcode)"
                        : "MEM_PRIVATE + RX, thread started (stealth shellcode)";
                }
                else if (mbi.Type == NativeMethods.MEM_MAPPED)
                {
                    confidence = 88;
                    reason = "MEM_MAPPED (non-IMAGE) + executable, thread started " +
                             "(manual module mapping)";
                }
                else
                {
                    confidence = 70;
                    reason = "Unknown region type + executable, thread started";
                }

                RaiseAlertFromMbi(data, mbi, mappedFile, confidence, reason,
                    evidenceRwx: isRwx,
                    evidenceProtect: false,
                    evidenceThread: true);
            }
            finally
            {
                NativeMethods.CloseHandle(hProc);
            }
        }

        // =============================================================
        //  ALERT YUBORISH
        // =============================================================

        private void RaiseAlert(
    ThreadTraceData data, MemoryRegionRecord r,
    int baseConfidence, string reason,
    bool evidenceRwx, bool evidenceProtect, bool evidenceThread)
        {
            string processPath = _pathResolver.GetPath(data.ProcessId);

            // ===== SIGNATURE TEKSHIRUVI =====
            var sig = SignatureService.Check(processPath);
            int confidence = AdjustConfidenceBySignature(baseConfidence, sig, r);

            // Signature ishonchli va confidence past bo'lsa — skip
            if (confidence < 70) return;

            // Eski JIT whitelist — endi keraksiz, chunki signature buni yaxshiroq qiladi
            // Lekin extra xavfsizlik uchun qoldiramiz
            if (IsKnownJitProcess(processPath) && confidence < 90) return;

            var alert = new UnmappedExecAlert
            {
                ProcessId = data.ProcessId,
                ProcessName = data.ProcessName,
                ProcessPath = processPath,
                ThreadId = data.ThreadId,
                ThreadStartAddress = data.Win32StartAddr,
                RegionBase = r.BaseAddress,
                RegionSize = r.RegionSize,
                RegionProtect = r.CurrentProtect,
                RegionType = "PRIVATE (tracked)",
                MappedFile = null,
                Reason = reason,
                Confidence = confidence,
                ProcessSignature = sig,
                EvidenceRwxAlloc = evidenceRwx,
                EvidenceProtectChange = evidenceProtect,
                EvidenceThreadStart = evidenceThread,
                EvidenceUnmapped = true,
                DetectedTime = DateTime.Now
            };

            OnThreatDetected?.Invoke(alert);
        }

        /// <summary>
        /// Signature statusiga qarab confidence score'ni moslash.
        /// </summary>
        private int AdjustConfidenceBySignature(
            int baseConfidence, SignatureInfo sig, MemoryRegionRecord r)
        {
            // Imzolanmagan yoki noma'lum — shubha oshadi
            if (sig.Status == SignatureStatus.NotSigned)
                return Math.Min(100, baseConfidence + 3);

            if (sig.Status == SignatureStatus.Unknown)
                return baseConfidence;

            // Yaroqsiz imzo — juda shubhali, o'zgartirilgan fayl
            if (sig.Status == SignatureStatus.Invalid)
                return Math.Min(100, baseConfidence + 5);

            // === Signature ishonchli bo'lsa, confidence'ni tushiramiz ===

            // Lekin stealth texnika (RW→RX) ishlatilgan bo'lsa — hatto
            // signed dasturlarda ham shubhali qoldiramiz
            bool isStealthPattern = r.ProtectionChangedToExec;

            if (sig.Status == SignatureStatus.ValidMicrosoft)
            {
                // Microsoft imzosi — juda yuqori trust
                if (isStealthPattern) return baseConfidence - 15;
                return baseConfidence - 35;
            }

            if (sig.Status == SignatureStatus.ValidTrusted)
            {
                // Keng tan olingan vendor
                if (isStealthPattern) return baseConfidence - 10;
                return baseConfidence - 25;
            }

            if (sig.Status == SignatureStatus.Valid)
            {
                // Imzolangan, lekin noma'lum vendor — kam trust
                if (isStealthPattern) return baseConfidence - 5;
                return baseConfidence - 15;
            }

            return baseConfidence;
        }

        private void RaiseAlertFromMbi(
            ThreadTraceData data,
            NativeMethods.MEMORY_BASIC_INFORMATION mbi,
            string mappedFile, int confidence, string reason,
            bool evidenceRwx, bool evidenceProtect, bool evidenceThread)
        {
            string processPath = _pathResolver.GetPath(data.ProcessId);

            if (IsKnownJitProcess(processPath) && confidence < 95)
                return;

            var alert = new UnmappedExecAlert
            {
                ProcessId = data.ProcessId,
                ProcessName = data.ProcessName,
                ProcessPath = processPath,
                ThreadId = data.ThreadId,
                ThreadStartAddress = data.Win32StartAddr,
                RegionBase = (ulong)mbi.BaseAddress.ToInt64(),
                RegionSize = mbi.RegionSize.ToInt64(),
                RegionProtect = ProtectToString(mbi.Protect),
                RegionType = TypeToString(mbi.Type),
                MappedFile = mappedFile,
                Reason = reason,
                Confidence = confidence,
                EvidenceRwxAlloc = evidenceRwx,
                EvidenceProtectChange = evidenceProtect,
                EvidenceThreadStart = evidenceThread,
                EvidenceUnmapped = string.IsNullOrEmpty(mappedFile),
                DetectedTime = DateTime.Now
            };

            OnThreatDetected?.Invoke(alert);
        }

        // =============================================================
        //  HELPER'LAR
        // =============================================================

        private static bool IsKnownJitProcess(string path)
        {
            if (string.IsNullOrEmpty(path)) return false;
            path = path.ToLowerInvariant();

            return path.Contains("\\chrome.exe") ||
                   path.Contains("\\msedge.exe") ||
                   path.Contains("\\firefox.exe") ||
                   path.Contains("\\brave.exe") ||
                   path.Contains("\\opera.exe") ||
                   path.Contains("\\java.exe") ||
                   path.Contains("\\javaw.exe") ||
                   path.Contains("\\javaws.exe") ||
                   path.Contains("\\devenv.exe") ||
                   path.Contains("\\code.exe") ||
                   path.Contains("\\rider64.exe") ||
                   path.Contains("\\idea64.exe") ||
                   path.Contains("\\pycharm64.exe") ||
                   path.Contains("\\webstorm64.exe");
        }

        private static string ProtectToString(uint p)
        {
            if ((p & NativeMethods.PAGE_EXECUTE_READWRITE) ==
                NativeMethods.PAGE_EXECUTE_READWRITE) return "RWX";
            if ((p & NativeMethods.PAGE_EXECUTE_READ) ==
                NativeMethods.PAGE_EXECUTE_READ) return "RX";
            if ((p & NativeMethods.PAGE_EXECUTE) ==
                NativeMethods.PAGE_EXECUTE) return "X";
            if ((p & NativeMethods.PAGE_READWRITE) ==
                NativeMethods.PAGE_READWRITE) return "RW";
            return "0x" + p.ToString("X");
        }

        private static string TypeToString(uint t)
        {
            switch (t)
            {
                case NativeMethods.MEM_PRIVATE: return "PRIVATE";
                case NativeMethods.MEM_MAPPED: return "MAPPED";
                case NativeMethods.MEM_IMAGE: return "IMAGE";
                default: return "0x" + t.ToString("X");
            }
        }
    }
}