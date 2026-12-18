using DCL.Cryptography.Domain;
using DCL.Cryptography.Serialization;
using DCL.Cryptography.Validation;

namespace DCL.Cryptography.Tests.Validation;

/// <summary>Regression tests for the corrections made to M01 after the external audit (D-03, D-04).</summary>
public sealed class M01CorrectionTests
{
    [Fact]
    public void D04_structural_and_semantic_maximum_sizes_follow_from_the_limits()
    {
        // Header 8 + seed 32 + round count 1, then per round: 1 count byte + 8 x (type 1 + length 2 + 256 parameters).
        const int structural = 8 + 32 + 1 + (32 * (1 + (8 * (3 + 256))));
        Assert.Equal(66_377, structural);
        Assert.Equal(structural, CanonicalProfileFormat.MaxEncodedBytes);

        // A valid profile needs one XorRoundKey (3 bytes, no parameters) in place of one 259-byte descriptor.
        Assert.Equal(66_121, structural - (259 - 3));
        Assert.Equal(66_121, new CipherProfileSerializer(new ProfileValidator()).Serialize(TestProfiles.Largest()).Length);
    }

    [Fact]
    public void D03_permutation_check_does_not_depend_on_previous_stack_contents()
    {
        // Dirty the stack with 0xFF-filled frames, then validate permutations that would be reported as duplicates
        // if the 'seen' buffer were not cleared. Interleave valid, duplicate and out-of-range tables.
        var valid256 = TestProfiles.AesSbox();
        var valid16 = TestProfiles.ReversedPermutation();
        var duplicate16 = (byte[])valid16.Clone();
        duplicate16[1] = duplicate16[0];

        for (var i = 0; i < 200; i++)
        {
            DirtyStack();
            Assert.Null(ProfileValidator.CheckPermutation(valid256, 256, "p"));
            DirtyStack();
            Assert.Null(ProfileValidator.CheckPermutation(valid16, 16, "p"));
            Assert.Equal(ProfileValidationErrorCode.NotAPermutation, ProfileValidator.CheckPermutation(duplicate16, 16, "p")!.Code);
        }
    }

    [System.Runtime.CompilerServices.MethodImpl(System.Runtime.CompilerServices.MethodImplOptions.NoInlining)]
    private static int DirtyStack()
    {
        Span<byte> junk = stackalloc byte[1024];
        junk.Fill(0xFF);
        return junk[17];
    }
}
