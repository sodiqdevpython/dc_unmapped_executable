using dc_unmapped_executable.Models;
using System;
using System.Collections.Concurrent;
using System.Collections.Generic;
using System.Linq;

namespace dc_unmapped_executable.Services
{
    /// <summary>
    /// Processlar uchun shubhali xotira regionlarini kuzatadi.
    /// VirtualAlloc → VirtualProtect → ThreadStart zanjirini yig'adi.
    /// </summary>
    public class RegionTracker
    {
        // Key format: "PID:BaseAddress"
        private readonly ConcurrentDictionary<string, MemoryRegionRecord> _regions
            = new ConcurrentDictionary<string, MemoryRegionRecord>();

        private readonly ConcurrentQueue<string> _insertOrder
            = new ConcurrentQueue<string>();

        private const int MaxRegions = 20000;
        private const double TtlSeconds = 120.0;

        private static string MakeKey(int pid, ulong baseAddr)
        {
            return pid.ToString() + ":" + baseAddr.ToString("X");
        }

        /// <summary>
        /// VirtualAlloc yoki VirtualProtect event kelganda chaqiriladi.
        /// Agar region yangi bo'lsa — yaratadi, eski bo'lsa — yangilaydi.
        /// </summary>
        public MemoryRegionRecord TrackOrUpdate(
            int pid, ulong baseAddr, long size,
            int flags, bool isAlloc)
        {
            string key = MakeKey(pid, baseAddr);

            var record = _regions.GetOrAdd(key, _ =>
            {
                _insertOrder.Enqueue(key);
                TrimIfNeeded();

                return new MemoryRegionRecord
                {
                    ProcessId = pid,
                    BaseAddress = baseAddr,
                    RegionSize = size,
                    InitialFlags = flags,
                    InitialProtect = ProtectToString(flags),
                    AllocatedTime = DateTime.Now
                };
            });

            record.CurrentFlags = flags;
            record.CurrentProtect = ProtectToString(flags);

            bool isExec = (flags & (int)Native.NativeMethods.PAGE_EXECUTE_MASK) != 0;
            bool isRwx = (flags & (int)Native.NativeMethods.PAGE_EXECUTE_READWRITE)
                         == (int)Native.NativeMethods.PAGE_EXECUTE_READWRITE;

            if (isAlloc && isRwx)
                record.WasAllocatedAsRwx = true;

            // VirtualProtect event — RW dan RX/RWX ga o'tish klassik stealth
            if (!isAlloc && isExec)
            {
                bool wasNonExec =
                    (record.InitialFlags & (int)Native.NativeMethods.PAGE_EXECUTE_MASK) == 0;

                if (wasNonExec)
                {
                    record.ProtectionChangedToExec = true;
                    record.LastProtectChangeTime = DateTime.Now;
                }
            }

            // Region hajmi katta bo'lsa, yangilash
            if (size > record.RegionSize)
                record.RegionSize = size;

            return record;
        }

        /// <summary>
        /// Thread startAddr qaysi kuzatilgan regionga tushishini aniqlaydi.
        /// </summary>
        public MemoryRegionRecord FindRegionByAddress(int pid, ulong address)
        {
            // Toza lookup — aynan shu adresdan boshlangan regionmi?
            string exactKey = MakeKey(pid, address);
            if (_regions.TryGetValue(exactKey, out var exact))
                return exact;

            // Yoki ichiga tushadimi?
            foreach (var kv in _regions)
            {
                var r = kv.Value;
                if (r.ProcessId != pid) continue;

                ulong start = r.BaseAddress;
                ulong end = start + (ulong)r.RegionSize;

                if (address >= start && address < end)
                    return r;
            }

            return null;
        }

        public void MarkThreadExecution(MemoryRegionRecord record)
        {
            record.HasThreadExecution = true;
            record.ThreadStartCount++;
        }

        public List<MemoryRegionRecord> GetRegionsForProcess(int pid)
        {
            return _regions.Values
                .Where(r => r.ProcessId == pid)
                .ToList();
        }

        public void RemoveProcess(int pid)
        {
            var keysToRemove = _regions.Keys
                .Where(k => k.StartsWith(pid.ToString() + ":"))
                .ToList();

            foreach (var k in keysToRemove)
                _regions.TryRemove(k, out _);
        }

        public void CleanupStale()
        {
            var cutoff = DateTime.Now.AddSeconds(-TtlSeconds);
            var stale = _regions
                .Where(kv => kv.Value.AllocatedTime < cutoff &&
                             !kv.Value.HasThreadExecution)
                .Select(kv => kv.Key)
                .ToList();

            foreach (var k in stale)
                _regions.TryRemove(k, out _);
        }

        private void TrimIfNeeded()
        {
            while (_regions.Count > MaxRegions)
            {
                if (_insertOrder.TryDequeue(out string oldKey))
                    _regions.TryRemove(oldKey, out _);
                else break;
            }
        }

        private static string ProtectToString(int flags)
        {
            uint f = (uint)flags;

            if ((f & Native.NativeMethods.PAGE_EXECUTE_READWRITE)
                == Native.NativeMethods.PAGE_EXECUTE_READWRITE) return "RWX";
            if ((f & Native.NativeMethods.PAGE_EXECUTE_WRITECOPY)
                == Native.NativeMethods.PAGE_EXECUTE_WRITECOPY) return "RWX(WC)";
            if ((f & Native.NativeMethods.PAGE_EXECUTE_READ)
                == Native.NativeMethods.PAGE_EXECUTE_READ) return "RX";
            if ((f & Native.NativeMethods.PAGE_EXECUTE)
                == Native.NativeMethods.PAGE_EXECUTE) return "X";
            if ((f & Native.NativeMethods.PAGE_READWRITE)
                == Native.NativeMethods.PAGE_READWRITE) return "RW";
            if ((f & Native.NativeMethods.PAGE_READONLY)
                == Native.NativeMethods.PAGE_READONLY) return "R";

            return "0x" + flags.ToString("X");
        }
    }
}