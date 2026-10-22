namespace ClamAvPortable.Tests;

public static class T
{
    private static readonly List<(string name, Func<Task> body, bool integration)> Tests = new();
    public static void Add(string name, Action body, bool integration = false) => Tests.Add((name, () => { body(); return Task.CompletedTask; }, integration));
    public static void Add(string name, Func<Task> body, bool integration = false) => Tests.Add((name, body, integration));

    public static void True(bool cond, string msg = "expected true") { if (!cond) throw new Exception("ASSERT: " + msg); }
    public static void Eq<X>(X expected, X actual, string? what = null)
    { if (!EqualityComparer<X>.Default.Equals(expected, actual)) throw new Exception($"ASSERT {what}: expected <{expected}> but was <{actual}>"); }
    public static void Throws<E>(Action a) where E : Exception
    { try { a(); } catch (E) { return; } throw new Exception("ASSERT: expected " + typeof(E).Name); }

    public static async Task<int> RunAll(bool engineAvailable)
    {
        int pass = 0, fail = 0, skip = 0;
        foreach (var (name, body, integ) in Tests)
        {
            if (integ && !engineAvailable) { skip++; Console.WriteLine($"SKIP  {name}  (no engine configured)"); continue; }
            try { await body(); pass++; Console.WriteLine($"PASS  {name}"); }
            catch (Exception ex) { fail++; Console.WriteLine($"FAIL  {name}\n      {ex.Message.Split('\n')[0]}"); }
        }
        Console.WriteLine($"\nRESULT: {pass} passed, {fail} failed, {skip} skipped (of {Tests.Count})");
        return fail == 0 ? 0 : 1;
    }
}
