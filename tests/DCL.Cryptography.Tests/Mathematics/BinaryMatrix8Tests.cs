using DCL.Cryptography.Mathematics;
using DCL.Cryptography.Tests.Analysis;

namespace DCL.Cryptography.Tests.Mathematics;

public sealed class BinaryMatrix8Tests
{
    private static readonly byte[] IdentityRows = [1, 2, 4, 8, 16, 32, 64, 128];

    [Fact]
    public void Identity_has_rank_eight_and_applies_as_identity()
    {
        var identity = BinaryMatrix8.FromRows(IdentityRows);

        Assert.Equal(8, identity.Rank);
        Assert.True(identity.IsInvertible);
        Assert.Equal(BinaryMatrix8.Identity, identity);
        for (var x = 0; x < 256; x++)
        {
            Assert.Equal((byte)x, identity.Apply((byte)x));
        }
    }

    [Fact]
    public void Zero_matrix_has_rank_zero()
    {
        var zero = BinaryMatrix8.FromRows(new byte[8]);

        Assert.Equal(0, zero.Rank);
        Assert.False(zero.IsInvertible);
    }

    [Fact]
    public void Duplicate_row_and_dependent_rows_are_singular_with_the_exact_rank()
    {
        var duplicate = BinaryMatrix8.FromRows([1, 2, 4, 8, 16, 32, 64, 64]);
        Assert.Equal(7, duplicate.Rank);
        Assert.False(duplicate.IsInvertible);

        // Row 7 is the XOR of rows 0 and 1: rank 7.
        var dependent = BinaryMatrix8.FromRows([0x11, 0x22, 0x44, 0x88, 0x03, 0x30, 0xC0, 0x33]);
        Assert.Equal(NaiveSBoxReference.RankBySpan([0x11, 0x22, 0x44, 0x88, 0x03, 0x30, 0xC0, 0x33]), dependent.Rank);
        Assert.False(dependent.IsInvertible);

        Assert.Equal(1, BinaryMatrix8.FromRows([0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF]).Rank);
    }

    [Fact]
    public void Known_invertible_matrices_are_accepted()
    {
        // Reversed identity, a rotation matrix, and the AES affine matrix (circulant 0xF1 rotated).
        Assert.True(BinaryMatrix8.FromRows([128, 64, 32, 16, 8, 4, 2, 1]).IsInvertible);
        Assert.True(BinaryMatrix8.FromRows([0xF1, 0xE3, 0xC7, 0x8F, 0x1F, 0x3E, 0x7C, 0xF8]).IsInvertible);
        Assert.True(BinaryMatrix8.FromRows([1, 3, 7, 15, 31, 63, 127, 255]).IsInvertible);
    }

    [Fact]
    public void Rank_agrees_with_row_space_enumeration_on_pseudo_random_matrices()
    {
        var random = new Random(20260401);
        var invertible = 0;
        for (var i = 0; i < 400; i++)
        {
            var rows = new byte[8];
            random.NextBytes(rows);
            if (i % 4 == 0)
            {
                rows[random.Next(8)] = rows[random.Next(8)];
            }

            var rank = BinaryMatrix8.FromRows(rows).Rank;
            Assert.Equal(NaiveSBoxReference.RankBySpan(rows), rank);
            invertible += rank == 8 ? 1 : 0;
        }

        Assert.InRange(invertible, 50, 399); // both outcomes are exercised
    }

    [Fact]
    public void Bit_order_is_least_significant_bit_first_and_output_bit_i_comes_from_row_i()
    {
        // Row 0 selects input bit 0; the other rows are zero: only output bit 0 can be set.
        var m = BinaryMatrix8.FromRows([0x01, 0, 0, 0, 0, 0, 0, 0]);
        Assert.Equal(0x01, m.Apply(0x01));
        Assert.Equal(0x00, m.Apply(0x02));

        // Row 3 selects input bit 7: output bit 3 (value 8) equals input bit 7.
        var m3 = BinaryMatrix8.FromRows([0, 0, 0, 0x80, 0, 0, 0, 0]);
        Assert.Equal(0x08, m3.Apply(0x80));
        Assert.Equal(0x00, m3.Apply(0x7F));

        // Row i = 0xFF gives the parity of the whole input in output bit i.
        var parity = BinaryMatrix8.FromRows([0, 0, 0xFF, 0, 0, 0, 0, 0]);
        Assert.Equal(0x04, parity.Apply(0x07));
        Assert.Equal(0x00, parity.Apply(0x03));

        Assert.Equal(0x80, BinaryMatrix8.FromRows(IdentityRows).Row(7));
        Assert.Equal(0x01, BinaryMatrix8.FromRows(IdentityRows).Row(0));
    }

    [Fact]
    public void Apply_is_linear()
    {
        var random = new Random(7);
        var rows = new byte[8];
        random.NextBytes(rows);
        var m = BinaryMatrix8.FromRows(rows);
        Assert.Equal(0, m.Apply(0));
        for (var i = 0; i < 200; i++)
        {
            var x = (byte)random.Next(256);
            var y = (byte)random.Next(256);
            Assert.Equal(m.Apply(x) ^ m.Apply(y), m.Apply((byte)(x ^ y)));
            Assert.Equal(NaiveSBoxReference.Apply(rows, x), m.Apply(x));
        }
    }

    [Fact]
    public void Wrong_row_count_and_out_of_range_row_index_are_rejected()
    {
        Assert.Throws<ArgumentException>(() => BinaryMatrix8.FromRows(new byte[7]));
        Assert.Throws<ArgumentException>(() => BinaryMatrix8.FromRows(new byte[9]));
        var m = BinaryMatrix8.Identity;
        Assert.Throws<ArgumentOutOfRangeException>(() => m.Row(-1));
        Assert.Throws<ArgumentOutOfRangeException>(() => m.Row(8));
    }

    [Fact]
    public void Matrices_are_immutable_value_objects_with_value_equality()
    {
        var source = (byte[])IdentityRows.Clone();
        var m = BinaryMatrix8.FromRows(source);
        source[0] = 0xFF; // the matrix holds its own copy
        Assert.Equal(1, m.Row(0));

        Assert.Equal(m.GetHashCode(), BinaryMatrix8.Identity.GetHashCode());
        Assert.NotEqual(m, BinaryMatrix8.FromRows([2, 1, 4, 8, 16, 32, 64, 128]));
        Assert.False(m.Equals((object?)"x"));

        var copy = new byte[8];
        m.CopyRowsTo(copy);
        Assert.Equal(IdentityRows, copy);
    }
}
