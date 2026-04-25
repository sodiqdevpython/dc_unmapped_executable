using System;
using System.Collections.Concurrent;
using System.Diagnostics;

namespace dc_unmapped_executable.Services
{
    /// <summary>
    /// Process path larni cache qiladi.
    /// ETW eventlarida har safar process nomini izlab yurish tezligini tushiradi.
    /// </summary>
    public class ProcessPathResolver
    {
        private readonly ConcurrentDictionary<int, string> _paths
            = new ConcurrentDictionary<int, string>();

        private readonly ConcurrentQueue<int> _insertOrder
            = new ConcurrentQueue<int>();

        private const int MaxCacheSize = 10000;

        public ProcessPathResolver()
        {
            // Dastur ishga tushganda mavjud processlarni yig'ib qo'yamiz
            PrimeCache();
        }

        public void PrimeCache()
        {
            foreach (var proc in Process.GetProcesses())
            {
                try
                {
                    if (proc.MainModule != null)
                        SetPath(proc.Id, proc.MainModule.FileName);
                }
                catch { /* System/protected process */ }
                finally { proc.Dispose(); }
            }
        }

        public void SetPath(int pid, string path)
        {
            if (pid <= 0 || string.IsNullOrEmpty(path)) return;

            bool isNew = !_paths.ContainsKey(pid);
            _paths[pid] = path;

            if (isNew)
            {
                _insertOrder.Enqueue(pid);
                TrimCache();
            }
        }

        public string GetPath(int pid)
        {
            if (_paths.TryGetValue(pid, out string path))
                return path;

            // Cache'da yo'q — jonli olishga urinamiz
            try
            {
                using (var p = Process.GetProcessById(pid))
                {
                    if (p.MainModule != null)
                    {
                        string newPath = p.MainModule.FileName;
                        SetPath(pid, newPath);
                        return newPath;
                    }
                }
            }
            catch { }

            return $"<pid:{pid}>";
        }

        public void RemoveProcess(int pid)
        {
            _paths.TryRemove(pid, out _);
        }

        private void TrimCache()
        {
            while (_paths.Count > MaxCacheSize)
            {
                if (_insertOrder.TryDequeue(out int old))
                    _paths.TryRemove(old, out _);
                else break;
            }
        }
    }
}