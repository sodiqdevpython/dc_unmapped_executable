using System;

namespace dc_unmapped_executable.Models
{
    /// <summary>
    /// Kuzatilayotgan shubhali xotira regioni haqida yozuv.
    /// VirtualAlloc dan boshlanib, VirtualProtect va Thread start eventlari bilan boyitiladi.
    /// </summary>
    public class MemoryRegionRecord
    {
        public int ProcessId { get; set; }
        public ulong BaseAddress { get; set; }
        public long RegionSize { get; set; }

        // Boshlang'ich allocation paytidagi huquqlar
        public int InitialFlags { get; set; }
        public string InitialProtect { get; set; }   // "RWX", "RW", "RX"

        // Hozirgi huquqlar (VirtualProtect dan keyin o'zgarishi mumkin)
        public int CurrentFlags { get; set; }
        public string CurrentProtect { get; set; }

        public DateTime AllocatedTime { get; set; }
        public DateTime? LastProtectChangeTime { get; set; }

        // Signal flaglari
        public bool WasAllocatedAsRwx { get; set; }
        public bool ProtectionChangedToExec { get; set; }  // RW → RX klassik stealth
        public bool HasThreadExecution { get; set; }       // Thread shu regionda ishga tushganmi
        public bool WasAlertedAlready { get; set; }        // Qayta alert yubormaslik

        public int ThreadStartCount { get; set; }          // Nechta thread ishga tushdi
    }
}