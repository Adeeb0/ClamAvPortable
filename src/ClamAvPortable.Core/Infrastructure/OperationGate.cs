namespace ClamAvPortable.Core.Infrastructure;

/// <summary>Only one of scan / database-update / engine-update may run at a time (they share the database dir and engine files).</summary>
public sealed class OperationGate
{
    private readonly object _l = new(); private string? _current;
    public string? Current { get { lock (_l) return _current; } }
    public IDisposable? TryEnter(string name)
    {
        lock (_l) { if (_current is not null) return null; _current = name; }
        return new Releaser(this);
    }
    private sealed class Releaser(OperationGate g) : IDisposable
    {
        private int _done;
        public void Dispose() { if (Interlocked.Exchange(ref _done, 1) == 0) lock (g._l) g._current = null; }
    }
}
