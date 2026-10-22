using System.Numerics;
using System.Security.Cryptography;

namespace ClamAvPortable.Core.Updates;

public sealed record PgpPublicKey(byte[] Modulus, byte[] Exponent, string Fingerprint, string KeyId);
public sealed record PgpVerifyResult(bool Valid, string Reason, string? IssuerKeyId = null);

/// <summary>
/// Minimal OpenPGP v4 detached-signature verifier (RSA, SHA-1/256/384/512) — enough for ClamAV's release .sig files.
/// FAIL CLOSED: callers must pass a key whose fingerprint they pinned from an official source out-of-band.
/// </summary>
public static class PgpSignatureVerifier
{
    private record Pkt(int Tag, byte[] Body);

    private static byte[] Dearmor(string armored)
    {
        var lines = armored.Replace("\r", "").Split('\n');
        int i = Array.FindIndex(lines, l => l.StartsWith("-----BEGIN PGP", StringComparison.Ordinal));
        if (i < 0) throw new FormatException("Not an ASCII-armored PGP block.");
        i++; while (i < lines.Length && lines[i].Trim().Length > 0) i++;           // skip armor headers
        var b64 = new System.Text.StringBuilder();
        for (i++; i < lines.Length && !lines[i].StartsWith("=") && !lines[i].StartsWith("-----END", StringComparison.Ordinal); i++) b64.Append(lines[i].Trim());
        return Convert.FromBase64String(b64.ToString());
    }

    private static List<Pkt> Packets(byte[] d)
    {
        var res = new List<Pkt>(); int i = 0;
        while (i < d.Length)
        {
            int b0 = d[i++]; if ((b0 & 0x80) == 0) throw new FormatException("Bad packet header.");
            int tag, len;
            if ((b0 & 0x40) != 0)
            {
                tag = b0 & 0x3f; int l = d[i++];
                if (l < 192) len = l;
                else if (l < 224) len = ((l - 192) << 8) + d[i++] + 192;
                else if (l == 255) { len = (d[i] << 24) | (d[i + 1] << 16) | (d[i + 2] << 8) | d[i + 3]; i += 4; }
                else throw new FormatException("Partial-length packets unsupported.");
            }
            else
            {
                tag = (b0 >> 2) & 0xf; int lt = b0 & 3;
                if (lt == 0) len = d[i++]; else if (lt == 1) { len = (d[i] << 8) | d[i + 1]; i += 2; }
                else if (lt == 2) { len = (d[i] << 24) | (d[i + 1] << 16) | (d[i + 2] << 8) | d[i + 3]; i += 4; }
                else throw new FormatException("Indeterminate-length packets unsupported.");
            }
            if (len < 0 || i + len > d.Length) throw new FormatException("Truncated packet.");
            res.Add(new Pkt(tag, d[i..(i + len)])); i += len;
        }
        return res;
    }

    private static byte[] Mpi(byte[] b, ref int p)
    {
        int bits = (b[p] << 8) | b[p + 1]; int n = (bits + 7) / 8; p += 2;
        var v = b[p..(p + n)]; p += n; return v;
    }

    /// <summary>All RSA public keys (primary + subkeys) in an armored key block, with v4 fingerprints.</summary>
    public static IReadOnlyList<PgpPublicKey> ParsePublicKeys(string armored)
    {
        var keys = new List<PgpPublicKey>();
        foreach (var pk in Packets(Dearmor(armored)).Where(p => p.Tag is 6 or 14))
        {
            var b = pk.Body; if (b[0] != 4 || b[5] != 1) continue;               // v4, RSA only
            int p = 6; var n = Mpi(b, ref p); var e = Mpi(b, ref p);
            var hashInput = new byte[3 + b.Length]; hashInput[0] = 0x99; hashInput[1] = (byte)(b.Length >> 8); hashInput[2] = (byte)b.Length;
            b.CopyTo(hashInput, 3);
            var fp = Convert.ToHexString(SHA1.HashData(hashInput));
            keys.Add(new(n, e, fp, fp[^16..]));
        }
        return keys;
    }

    public static PgpVerifyResult VerifyDetached(Stream data, string armoredSig, IReadOnlyList<PgpPublicKey> trusted)
    {
        if (trusted.Count == 0) return new(false, "No pinned public key available; refusing to trust the download.");
        try
        {
            var sigPkt = Packets(Dearmor(armoredSig)).FirstOrDefault(p => p.Tag == 2);
            if (sigPkt is null) return new(false, "No signature packet found.");
            var b = sigPkt.Body;
            if (b[0] != 4) return new(false, "Only v4 signatures are supported.");
            int sigType = b[1], pkAlgo = b[2], hAlgo = b[3];
            if (sigType != 0x00) return new(false, "Not a binary-document signature.");
            if (pkAlgo != 1) return new(false, "Only RSA signatures are supported.");
            int hashedLen = (b[4] << 8) | b[5];
            var hashedPart = b[..(6 + hashedLen)];
            int p = 6 + hashedLen; int unhashedLen = (b[p] << 8) | b[p + 1]; p += 2;
            string? issuer = FindIssuer(b[6..(6 + hashedLen)]) ?? FindIssuer(b[p..(p + unhashedLen)]);
            p += unhashedLen + 2;                                                // skip 2-byte hash prefix
            var sig = Mpi(b, ref p);

            var (name, hasher) = hAlgo switch
            {
                2 => (HashAlgorithmName.SHA1, (IncrementalHash)IncrementalHash.CreateHash(HashAlgorithmName.SHA1)),
                8 => (HashAlgorithmName.SHA256, IncrementalHash.CreateHash(HashAlgorithmName.SHA256)),
                9 => (HashAlgorithmName.SHA384, IncrementalHash.CreateHash(HashAlgorithmName.SHA384)),
                10 => (HashAlgorithmName.SHA512, IncrementalHash.CreateHash(HashAlgorithmName.SHA512)),
                _ => throw new NotSupportedException($"Hash algorithm {hAlgo} unsupported."),
            };
            using (hasher)
            {
                var buf = new byte[81920]; int n;
                while ((n = data.Read(buf, 0, buf.Length)) > 0) hasher.AppendData(buf, 0, n);
                hasher.AppendData(hashedPart);
                int tl = hashedPart.Length;
                hasher.AppendData(new byte[] { 4, 0xFF, (byte)(tl >> 24), (byte)(tl >> 16), (byte)(tl >> 8), (byte)tl });
                var digest = hasher.GetHashAndReset();

                var candidates = issuer is null ? trusted : trusted.Where(k => k.KeyId.Equals(issuer, StringComparison.OrdinalIgnoreCase)).ToList();
                if (candidates.Count == 0) return new(false, $"Signature was made by key {issuer}, which is not pinned.", issuer);
                foreach (var k in candidates)
                {
                    using var rsa = RSA.Create();
                    rsa.ImportParameters(new RSAParameters { Modulus = Trim(k.Modulus), Exponent = Trim(k.Exponent) });
                    var s = new byte[rsa.KeySize / 8]; var raw = Trim(sig);
                    if (raw.Length > s.Length) continue;
                    raw.CopyTo(s, s.Length - raw.Length);
                    if (rsa.VerifyHash(digest, s, name, RSASignaturePadding.Pkcs1)) return new(true, "Signature valid.", k.KeyId);
                }
                return new(false, "Signature does not match the file (tampered or wrong key).", issuer);
            }
        }
        catch (Exception ex) when (ex is FormatException or IndexOutOfRangeException or ArgumentException or NotSupportedException or CryptographicException)
        { return new(false, "Could not verify: " + ex.Message); }
    }

    private static byte[] Trim(byte[] v) { int i = 0; while (i < v.Length - 1 && v[i] == 0) i++; return v[i..]; }

    private static string? FindIssuer(byte[] sub)
    {
        int i = 0;
        while (i < sub.Length)
        {
            int l = sub[i++]; if (l >= 192 && l < 255) l = ((l - 192) << 8) + sub[i++] + 192; else if (l == 255) { l = (sub[i] << 24) | (sub[i + 1] << 16) | (sub[i + 2] << 8) | sub[i + 3]; i += 4; }
            if (l < 1 || i + l > sub.Length) return null;
            int type = sub[i] & 0x7f;
            if (type == 16 && l == 9) return Convert.ToHexString(sub[(i + 1)..(i + 9)]);
            if (type == 33 && l == 22) return Convert.ToHexString(sub[(i + 2)..(i + 22)])[^16..];
            i += l;
        }
        return null;
    }
}
