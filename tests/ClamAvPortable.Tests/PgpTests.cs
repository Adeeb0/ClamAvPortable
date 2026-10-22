using ClamAvPortable.Core.Updates;

namespace ClamAvPortable.Tests;

public static class PgpTests
{
    static string Fx(string n) => Path.Combine(Environment.GetEnvironmentVariable("PGP_FIXTURE_DIR") ?? throw new Exception("PGP_FIXTURE_DIR not set"), n);

    public static void Register()
    {
        T.Add("pgp: valid RSA/SHA-256 detached signature (gpg-made) verifies", () =>
        {
            var keys = PgpSignatureVerifier.ParsePublicKeys(File.ReadAllText(Fx("key.asc"))); T.True(keys.Count >= 1, "key parsed");
            using var f = File.OpenRead(Fx("file.bin")); var r = PgpSignatureVerifier.VerifyDetached(f, File.ReadAllText(Fx("file.sha256.sig")), keys);
            T.True(r.Valid, r.Reason);
        });
        T.Add("pgp: valid RSA/SHA-1 detached signature (the digest ClamAV's .sig files use) verifies", () =>
        {
            var keys = PgpSignatureVerifier.ParsePublicKeys(File.ReadAllText(Fx("key.asc")));
            using var f = File.OpenRead(Fx("file.bin")); var r = PgpSignatureVerifier.VerifyDetached(f, File.ReadAllText(Fx("file.sha1.sig")), keys);
            T.True(r.Valid, r.Reason);
        });
        T.Add("pgp: tampered file is rejected", () =>
        {
            var keys = PgpSignatureVerifier.ParsePublicKeys(File.ReadAllText(Fx("key.asc")));
            using var f = File.OpenRead(Fx("tampered.bin")); T.True(!PgpSignatureVerifier.VerifyDetached(f, File.ReadAllText(Fx("file.sha256.sig")), keys).Valid);
        });
        T.Add("pgp: signature from a different (unpinned) key is rejected", () =>
        {
            var other = PgpSignatureVerifier.ParsePublicKeys(File.ReadAllText(Fx("other-key.asc")));
            using var f = File.OpenRead(Fx("file.bin")); var r = PgpSignatureVerifier.VerifyDetached(f, File.ReadAllText(Fx("file.sha256.sig")), other);
            T.True(!r.Valid, "must not verify against wrong key");
        });
        T.Add("pgp: FAIL CLOSED when no pinned key is configured", () =>
        {
            using var f = File.OpenRead(Fx("file.bin")); var r = PgpSignatureVerifier.VerifyDetached(f, File.ReadAllText(Fx("file.sha256.sig")), Array.Empty<PgpPublicKey>());
            T.True(!r.Valid && r.Reason.Contains("pinned"));
        });
        T.Add("pgp: real ClamAV 1.5.4 .sig parses; issuer key id extracted; refused without pinned official key", () =>
        {
            var sig = Environment.GetEnvironmentVariable("CLAMAV_SIG_FILE") ?? throw new Exception("CLAMAV_SIG_FILE not set");
            var other = PgpSignatureVerifier.ParsePublicKeys(File.ReadAllText(Fx("other-key.asc")));
            using var f = File.OpenRead(Fx("file.bin")); var r = PgpSignatureVerifier.VerifyDetached(f, File.ReadAllText(sig), other);
            T.True(!r.Valid); T.Eq("707F0DB480836771", r.IssuerKeyId, "issuer id from real signature");
        });
    }
}
