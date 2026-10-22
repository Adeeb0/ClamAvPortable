namespace ClamAvPortable.Core.Engine;

public enum ScanOutcome { Clean, InfectedFound, OperationalError, Cancelled, TimedOut }

public static class ExitCodes
{
    /// <summary>clamscan: 0 = no virus found, 1 = virus(es) found, 2 = error(s) occurred. Anything else is treated as an error.</summary>
    public static ScanOutcome InterpretClamScan(int exit, bool cancelled = false, bool timedOut = false) =>
        cancelled ? ScanOutcome.Cancelled :
        timedOut ? ScanOutcome.TimedOut :
        exit switch { 0 => ScanOutcome.Clean, 1 => ScanOutcome.InfectedFound, _ => ScanOutcome.OperationalError };
}
