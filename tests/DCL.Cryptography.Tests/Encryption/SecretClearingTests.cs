#pragma warning disable xUnit1051 // The library's public token parameter is optional; these tests do not need cooperative test cancellation.
using DCL.Cryptography.Encryption;
using static DCL.Cryptography.Tests.Encryption.EncryptionTestSupport;

namespace DCL.Cryptography.Tests.Encryption;

/// <summary>
/// M07 follow-up (mutants L05 to L11, C73, C74, N09): every buffer that held key material is zero when it is given up. The seam reports a boolean per
/// named buffer; no key byte is exposed. Limits: compiler-made copies (registers, spills), GC copies of caller arrays and paging are not observable here.
/// </summary>
public sealed class SecretClearingTests
{
    private static readonly string[] DclSteps = ["K_T.early", "K_T", "RoundKeys", "IV", "Pipeline"];

    private static (ContainerContext Context, List<(string Name, bool Cleared)> Seen) Watch(IInnerLayer? layer = null)
    {
        var seen = new List<(string, bool)>();
        return (new ContainerContext { Layer = layer, SecretObserver = (name, cleared) => seen.Add((name, cleared)) }, seen);
    }

    private static void AssertCleared(List<(string Name, bool Cleared)> seen, params string[] expected)
    {
        Assert.Equal(expected, seen.Select(s => s.Name));
        Assert.All(seen, s => Assert.True(s.Cleared, s.Name + " still held data when it was released"));
        seen.Clear();
    }

    [Fact]
    public void Every_key_buffer_is_cleared_on_encrypt_decrypt_and_verify()
    {
        var (context, seen) = Watch();
        var two = ContainerCore.Encrypt(context, MasterKey, Rule(40), Dcl2, null, CancellationToken.None);
        AssertCleared(seen, [.. DclSteps, "K_A"]);
        _ = ContainerCore.Decrypt(context, MasterKey, two, DecryptionPolicy.Default, CancellationToken.None);
        AssertCleared(seen, ["K_A", .. DclSteps]); // K_A is gone before any DCL key exists
        Assert.True(ContainerCore.Verify(context, MasterKey, two, DecryptionPolicy.Default));
        AssertCleared(seen, "K_A");

        var one = ContainerCore.Encrypt(context, MasterKey, Rule(40), EncryptionOptions.Default, null, CancellationToken.None);
        AssertCleared(seen, "K_A");
        _ = ContainerCore.Decrypt(context, MasterKey, one, DecryptionPolicy.Default, CancellationToken.None);
        AssertCleared(seen, "K_A");
    }

    [Fact]
    public void Every_key_buffer_is_cleared_on_authentication_padding_and_cancellation_failures()
    {
        var (context, seen) = Watch();
        var two = DclContainer.Encrypt(MasterKey, Rule(40), Dcl2);
        Assert.Throws<DecryptionFailedException>(() => ContainerCore.Decrypt(context, MasterKey, Flip(two, two.Length - 1, 1), DecryptionPolicy.Default, CancellationToken.None));
        AssertCleared(seen, "K_A");

        // Fixed salt: a random one gives valid padding by chance in about 1 of 256 runs.
        var badPadding = ContainerCore.Encrypt(new ContainerContext { Layer = IdentityInnerLayer.Instance, FixedSalt = new byte[32], FixedNonce = new byte[12] }, MasterKey, new byte[32], Dcl2, null, CancellationToken.None);
        Assert.Throws<DecryptionFailedException>(() => ContainerCore.Decrypt(context, MasterKey, badPadding, DecryptionPolicy.Default, CancellationToken.None));
        AssertCleared(seen, ["K_A", .. DclSteps]);

        using var cts = new CancellationTokenSource();
        var cancelling = new ContainerContext { SecretObserver = context.SecretObserver, Trace = step => { if (step.StartsWith("Cbc", StringComparison.Ordinal)) { cts.Cancel(); } } };
        Assert.ThrowsAny<OperationCanceledException>(() => ContainerCore.Decrypt(cancelling, MasterKey, two, DecryptionPolicy.Default, cts.Token));
        AssertCleared(seen, ["K_A", .. DclSteps]);
    }

    [Fact]
    public void The_authenticated_payload_is_released_before_the_result_is_allocated()
    {
        var points = new List<string>();
        var context = new ContainerContext { BufferObserver = (point, _) => points.Add(point) };
        _ = ContainerCore.Decrypt(context, MasterKey, DclContainer.Encrypt(MasterKey, Rule(40), Dcl2), DecryptionPolicy.Default, CancellationToken.None);
        Assert.Equal(["Decrypt.Release.payload", "Decrypt.AllocateResult", "Decrypt.Release.work"], points);
    }
}
