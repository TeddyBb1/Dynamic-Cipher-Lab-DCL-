using DCL.Cryptography.Analysis;
using DCL.Cryptography.Tests.Transformations;

namespace DCL.Cryptography.Tests.Analysis;

public sealed class DiffusionAnalyzerTests
{
    [Fact]
    public void There_are_exactly_69_square_submatrices_16_36_16_1()
    {
        var all = DiffusionAnalyzer.SquareSubmatrixIndices().ToList();
        Assert.Equal(69, all.Count);
        Assert.Equal(DiffusionAnalyzer.SquareSubmatrixCount, all.Count);
        Assert.Equal([16, 36, 16, 1], new[] { 1, 2, 3, 4 }.Select(k => all.Count(t => t.Rows.Length == k)).ToArray());
        Assert.Equal(69, all.Select(t => string.Join(',', t.Rows) + "|" + string.Join(',', t.Cols)).Distinct().Count());
        Assert.All(all, t => Assert.Equal(t.Rows.Length, t.Cols.Length));
    }

    [Fact]
    public void Identity_and_invertible_diagonal_matrices_have_branch_number_two_and_are_not_MDS()
    {
        byte[] diagonal = [7, 0, 0, 0, 0, 9, 0, 0, 0, 0, 200, 0, 0, 0, 0, 3];
        foreach (var m in new[] { M05Reference.Identity, diagonal })
        {
            Assert.False(DiffusionAnalyzer.IsMds(m));
            Assert.Equal(2, DiffusionAnalyzer.DifferentialBranchNumber(m).Value);
            Assert.Equal(2, DiffusionAnalyzer.LinearBranchNumber(m).Value);
            Assert.Equal(2, M05Reference.BruteBranch(m));
        }
    }

    [Fact]
    public void AES_MixColumns_and_its_inverse_are_MDS_with_branch_number_five()
    {
        byte[] inverse = [14, 11, 13, 9, 9, 14, 11, 13, 13, 9, 14, 11, 11, 13, 9, 14]; // FIPS-197 InvMixColumns
        foreach (var m in new[] { M05Reference.AesMixColumns, inverse })
        {
            Assert.True(DiffusionAnalyzer.IsMds(m));
            Assert.Equal(5, DiffusionAnalyzer.DifferentialBranchNumber(m).Value);
            Assert.Equal(5, DiffusionAnalyzer.LinearBranchNumber(m).Value);
            Assert.True(M05Reference.AllMinorsNonzero(m, out var count));
            Assert.Equal(69, count);
        }

        Assert.Equal(M05Reference.AesMixColumns, M05Reference.Invert(inverse)); // the two matrices really are inverses
    }

    [Fact]
    public void Known_invertible_non_MDS_matrices()
    {
        // Block diagonal with an MDS 2x2 block twice: B = 3. Upper triangular: contains zero entries so a 1x1 minor vanishes.
        byte[] blocks = [2, 3, 0, 0, 1, 2, 0, 0, 0, 0, 2, 3, 0, 0, 1, 2];
        byte[] triangular = [1, 1, 1, 1, 0, 1, 1, 1, 0, 0, 1, 1, 0, 0, 0, 1];
        Assert.Equal(3, DiffusionAnalyzer.DifferentialBranchNumber(blocks).Value);
        Assert.Equal(3, DiffusionAnalyzer.LinearBranchNumber(blocks).Value);
        foreach (var m in new[] { blocks, triangular })
        {
            Assert.False(DiffusionAnalyzer.IsMds(m));
            Assert.InRange(DiffusionAnalyzer.DifferentialBranchNumber(m).Value, 2, 4);
            Assert.Equal(M05Reference.BruteBranch(m), DiffusionAnalyzer.DifferentialBranchNumber(m).Value);
            Assert.Equal(M05Reference.BruteBranch(M05Reference.Transpose(m)), DiffusionAnalyzer.LinearBranchNumber(m).Value);
        }
    }

    [Fact]
    public void Singular_matrices_have_explicit_behaviour_rank_and_IsMds_work_branch_numbers_throw()
    {
        byte[] singular = [1, 2, 3, 4, 2, 4, 6, 8, 0, 1, 0, 0, 5, 5, 5, 5];
        Assert.Equal(3, DCL.Cryptography.Analysis.Gf256Matrix.Rank(singular, 4, 4));
        Assert.False(DiffusionAnalyzer.IsMds(singular));
        Assert.False(DiffusionAnalyzer.IsMds(new byte[16]));
        Assert.Throws<ArgumentException>(() => DiffusionAnalyzer.DifferentialBranchNumber(singular));
        Assert.Throws<ArgumentException>(() => DiffusionAnalyzer.LinearBranchNumber(singular));
        Assert.Throws<ArgumentException>(() => DiffusionAnalyzer.DifferentialBranchNumber(new byte[16]));
        Assert.Throws<ArgumentException>(() => DiffusionAnalyzer.IsMds(new byte[15]));
        Assert.Throws<ArgumentException>(() => DiffusionAnalyzer.DifferentialBranchNumber(new byte[17]));
    }

    [Fact]
    public void Independently_constructed_Cauchy_matrices_are_MDS_with_branch_number_five_including_zero_parameters()
    {
        var sets = new (byte[] X, byte[] Y)[]
        {
            ([0, 1, 2, 3], [4, 5, 6, 7]),
            ([1, 2, 3, 4], [0, 5, 6, 7]),
            ([250, 17, 99, 3], [0, 255, 128, 64]),
        };
        foreach (var (x, y) in sets)
        {
            var m = M05Reference.Cauchy(x, y);
            Assert.True(DiffusionAnalyzer.IsMds(m));
            Assert.Equal(5, DiffusionAnalyzer.DifferentialBranchNumber(m).Value);
            Assert.Equal(5, DiffusionAnalyzer.LinearBranchNumber(m).Value);
            Assert.True(M05Reference.AllMinorsNonzero(m, out _));
        }

        // Not distinct (x0 == x1): the matrix is singular, so it cannot be MDS.
        var bad = M05Reference.Cauchy([1, 1, 2, 3], [4, 5, 6, 7]);
        Assert.False(DiffusionAnalyzer.IsMds(bad));
    }

    [Fact]
    public void Witnesses_are_verified_with_independent_arithmetic()
    {
        for (var seed = 1; seed <= 150; seed++)
        {
            var m = Oracles.RandomInvertibleMatrix(seed);
            foreach (var (matrix, result) in new[] { (m, DiffusionAnalyzer.DifferentialBranchNumber(m)), (M05Reference.Transpose(m), DiffusionAnalyzer.LinearBranchNumber(m)) })
            {
                Assert.Contains(result.InputWitness, b => b != 0);
                Assert.Equal(M05Reference.MatVec(matrix, result.InputWitness), result.OutputWitness);
                Assert.Equal(result.Value, M05Reference.Weight(result.InputWitness) + M05Reference.Weight(result.OutputWitness));
                Assert.InRange(result.Value, 2, 5);
            }
        }
    }

    [Fact]
    public void Support_rank_minors_and_weight_enumeration_agree_and_MDS_is_equivalent_to_branch_number_five()
    {
        var mds = 0;
        for (var seed = 1; seed <= 250; seed++)
        {
            var m = Oracles.RandomInvertibleMatrix(seed);
            var b = DiffusionAnalyzer.DifferentialBranchNumber(m).Value;
            var l = DiffusionAnalyzer.LinearBranchNumber(m).Value;
            var isMds = DiffusionAnalyzer.IsMds(m);
            Assert.Equal(M05Reference.BruteBranch(m), b);
            Assert.Equal(M05Reference.BruteBranch(M05Reference.Transpose(m)), l);
            Assert.Equal(M05Reference.AllMinorsNonzero(m, out _), isMds);
            Assert.Equal(isMds, b == 5);
            Assert.Equal(isMds, l == 5);
            mds += isMds ? 1 : 0;
        }

        Assert.InRange(mds, 100, 249); // both classes occur (about 77% of random invertible matrices are MDS)
    }

    // Matrices found with the independent Python oracle (minors, support rank and weight enumeration agree there): differential 3, linear 4.
    public static IEnumerable<object[]> AsymmetricMatrices()
    {
        yield return [new byte[] { 133, 24, 110, 0, 194, 194, 144, 0, 98, 115, 201, 40, 104, 56, 107, 94 }];
        yield return [new byte[] { 44, 253, 47, 14, 231, 135, 226, 52, 215, 116, 131, 36, 106, 173, 245, 39 }];
    }

    [Theory]
    [MemberData(nameof(AsymmetricMatrices))]
    public void Differential_and_linear_branch_numbers_can_differ_and_the_linear_one_uses_the_transpose(byte[] m)
    {
        Assert.Equal(3, DiffusionAnalyzer.DifferentialBranchNumber(m).Value);
        Assert.Equal(4, DiffusionAnalyzer.LinearBranchNumber(m).Value);
        Assert.Equal(4, DiffusionAnalyzer.DifferentialBranchNumber(M05Reference.Transpose(m)).Value);
        Assert.Equal(3, M05Reference.BruteBranch(m));
        Assert.Equal(4, M05Reference.BruteBranch(M05Reference.Transpose(m)));
        Assert.False(DiffusionAnalyzer.IsMds(m));
    }

    [Fact]
    public void Matrices_whose_only_singular_minors_have_size_two_or_three_are_not_MDS()
    {
        // Found by search: invertible, no zero entry, exactly one singular square submatrix, of size 2 resp. 3 (so skipping that size would misclassify them).
        byte[] onlySizeTwo = [28, 65, 231, 187, 131, 251, 54, 248, 156, 111, 210, 250, 6, 58, 5, 102];
        byte[] onlySizeThree = [25, 125, 8, 229, 214, 100, 111, 156, 196, 197, 1, 179, 115, 69, 185, 206];
        foreach (var (m, size) in new[] { (onlySizeTwo, 2), (onlySizeThree, 3) })
        {
            Assert.All(m, b => Assert.NotEqual(0, b));
            Assert.Equal(4, DCL.Cryptography.Analysis.Gf256Matrix.Rank(m, 4, 4));
            Assert.False(M05Reference.AllMinorsNonzero(m, out _));
            Assert.False(DiffusionAnalyzer.IsMds(m));
            Assert.Equal(4, DiffusionAnalyzer.DifferentialBranchNumber(m).Value);
            var singular = DiffusionAnalyzer.SquareSubmatrixIndices().Where(t =>
                DCL.Cryptography.Analysis.Gf256Matrix.Determinant(DCL.Cryptography.Analysis.Gf256Matrix.Submatrix(m, 4, 4, t.Rows, t.Cols), t.Rows.Length) == 0).ToList();
            Assert.Single(singular);
            Assert.Equal(size, singular[0].Rows.Length);
        }
    }
}
