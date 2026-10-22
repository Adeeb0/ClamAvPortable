using System.Diagnostics;
using System.Text;

namespace ClamAvPortable.Core.Engine;

public sealed record ProcessLaunch(string FileName, IReadOnlyList<string> Arguments, string? WorkingDirectory = null);
public sealed record ProcessResult(int ExitCode, bool Cancelled, bool TimedOut);

public static class ProcessRunner
{
    /// <summary>
    /// UseShellExecute=false + ArgumentList (no shell, no manual quoting). stdout and stderr are both drained
    /// concurrently so a full pipe can never deadlock the child. Cancellation kills the whole process tree.
    /// </summary>
    public static async Task<ProcessResult> RunAsync(ProcessLaunch l, Action<string>? onOut, Action<string>? onErr,
        CancellationToken ct, TimeSpan? timeout = null)
    {
        var psi = new ProcessStartInfo(l.FileName)
        {
            UseShellExecute = false,
            RedirectStandardOutput = true,
            RedirectStandardError = true,
            RedirectStandardInput = false,
            CreateNoWindow = true,
            StandardOutputEncoding = Encoding.UTF8,
            StandardErrorEncoding = Encoding.UTF8,
        };
        if (l.WorkingDirectory is not null) psi.WorkingDirectory = l.WorkingDirectory;
        foreach (var a in l.Arguments) psi.ArgumentList.Add(a);

        using var p = new Process { StartInfo = psi };
        p.OutputDataReceived += (_, e) => { if (e.Data is not null) onOut?.Invoke(e.Data.TrimEnd('\r')); };
        p.ErrorDataReceived += (_, e) => { if (e.Data is not null) onErr?.Invoke(e.Data.TrimEnd('\r')); };
        p.Start();
        p.BeginOutputReadLine();
        p.BeginErrorReadLine();

        using var tcts = new CancellationTokenSource();
        if (timeout is { } t) tcts.CancelAfter(t);
        using var linked = CancellationTokenSource.CreateLinkedTokenSource(ct, tcts.Token);
        try
        {
            await p.WaitForExitAsync(linked.Token).ConfigureAwait(false);
            p.WaitForExit(); // flush async readers
            return new ProcessResult(p.ExitCode, false, false);
        }
        catch (OperationCanceledException)
        {
            try { p.Kill(entireProcessTree: true); } catch (InvalidOperationException) { }
            try { await p.WaitForExitAsync(CancellationToken.None).WaitAsync(TimeSpan.FromSeconds(10)).ConfigureAwait(false); }
            catch (TimeoutException) { }
            return new ProcessResult(-1, ct.IsCancellationRequested, tcts.IsCancellationRequested && !ct.IsCancellationRequested);
        }
    }
}
