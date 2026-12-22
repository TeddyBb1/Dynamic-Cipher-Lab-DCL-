using System.Runtime.CompilerServices;
using DCL.Cryptography.Analysis;

namespace DCL.Cryptography.Tests.Analysis;

/// <summary>
/// Finding D-08 (portability and correctness): <c>stackalloc</c> memory is not guaranteed to be zero (for example under <c>[SkipLocalsInit]</c>), so a
/// <c>Span&lt;bool&gt;</c> that is read before it is written must be cleared explicitly. These tests make a dirty stack the normal case.
/// </summary>
public sealed class StackallocRegressionTests
{
    private static byte[] Identity() => Enumerable.Range(0, 256).Select(i => (byte)i).ToArray();

    [MethodImpl(MethodImplOptions.NoInlining)]
    private static int DirtyStack()
    {
        Span<byte> junk = stackalloc byte[4096];
        junk.Fill(0x01);
        return junk[17];
    }

    [Fact]
    public void IsBijective_is_correct_on_a_dirty_stack()
    {
        var identity = Identity();
        var duplicate = Identity();
        duplicate[5] = duplicate[6];
        for (var i = 0; i < 200; i++)
        {
            DirtyStack();
            Assert.True(SBoxAnalyzer.IsBijective(identity));
            DirtyStack();
            Assert.False(SBoxAnalyzer.IsBijective(duplicate));
        }
    }

    [Fact]
    public void CycleLengths_is_correct_on_a_dirty_stack()
    {
        var swap = Identity();
        (swap[0], swap[1]) = (swap[1], swap[0]);
        for (var i = 0; i < 200; i++)
        {
            DirtyStack();
            var lengths = SBoxAnalyzer.CycleLengths(swap);
            Assert.Equal(255, lengths.Length);
            Assert.Equal(2, lengths[^1]);
            Assert.Equal(256, lengths.Sum());
        }
    }

    [Fact]
    public void Every_bool_stackalloc_in_the_library_is_cleared_on_the_next_line()
    {
        var dir = new DirectoryInfo(AppContext.BaseDirectory);
        while (dir is not null && !Directory.Exists(Path.Combine(dir.FullName, "src", "DCL.Cryptography")))
        {
            dir = dir.Parent;
        }

        Assert.NotNull(dir);
        var found = 0;
        foreach (var file in Directory.EnumerateFiles(Path.Combine(dir.FullName, "src", "DCL.Cryptography"), "*.cs", SearchOption.AllDirectories))
        {
            if (file.Contains($"{Path.DirectorySeparatorChar}obj{Path.DirectorySeparatorChar}", StringComparison.Ordinal)
                || file.Contains($"{Path.DirectorySeparatorChar}bin{Path.DirectorySeparatorChar}", StringComparison.Ordinal))
            {
                continue;
            }

            var lines = File.ReadAllLines(file);
            for (var i = 0; i < lines.Length; i++)
            {
                if (lines[i].Contains("stackalloc bool", StringComparison.Ordinal))
                {
                    found++;
                    Assert.True(i + 1 < lines.Length && lines[i + 1].Contains(".Clear()", StringComparison.Ordinal), $"{file}:{i + 1} must clear its stackalloc bool buffer.");
                }
            }
        }

        Assert.Equal(6, found); // SBoxAnalyzer x2, ProfileValidator x1, BinaryLinearMap128 x2, ColumnCompletePermutation x1; a new site needs a review.
    }
}
