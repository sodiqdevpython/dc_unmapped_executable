using dc_unmapped_executable.Services;
using System;

namespace dc_unmapped_executable.Models
{
    public class UnmappedExecAlert
    {
        public int ProcessId { get; set; }
        public string ProcessName { get; set; }
        public string ProcessPath { get; set; }

        public ulong RegionBase { get; set; }
        public long RegionSize { get; set; }
        public string RegionProtect { get; set; }
        public string RegionType { get; set; }       // PRIVATE / MAPPED / IMAGE
        public string MappedFile { get; set; }       // null = UNMAPPED

        public int ThreadId { get; set; }
        public ulong ThreadStartAddress { get; set; }

        public string Reason { get; set; }
        public int Confidence { get; set; }          // 0-100

        public SignatureInfo ProcessSignature { get; set; }

        // Evidence
        public bool EvidenceRwxAlloc { get; set; }
        public bool EvidenceProtectChange { get; set; }
        public bool EvidenceThreadStart { get; set; }
        public bool EvidenceUnmapped { get; set; }

        public DateTime DetectedTime { get; set; }
    }
}