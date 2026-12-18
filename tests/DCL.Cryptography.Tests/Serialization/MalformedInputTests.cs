using DCL.Cryptography.Domain;
using DCL.Cryptography.Serialization;
using DCL.Cryptography.Validation;

namespace DCL.Cryptography.Tests.Serialization;

public sealed class MalformedInputTests
{
    private static readonly CipherProfileSerializer Serializer = new(new ProfileValidator());

    // Offsets of the fields of golden vector 1 (20 bytes).
    private const int VersionOffset = 4;
    private const int SeedLengthOffset = 7;
    private const int RoundCountOffset = 8;
    private const int TransformationCountOffset = 9;
    private const int FirstParameterLengthOffset = 11;

    private static readonly int[] Vector1FieldStarts = [0, 4, 5, 7, 8, 9, 10, 11, 13, 14, 16];

    /// <summary>Encodes 32 rounds of 8 SubstituteBytes (identity tables) with a seed, from raw bytes: the maximum length the format allows.</summary>
    internal static byte[] RawWorstCase()
    {
        var bytes = new List<byte>(CanonicalProfileFormat.MaxEncodedBytes);
        bytes.AddRange("DCLP"u8.ToArray());
        bytes.Add(1);
        bytes.AddRange([0, 1]);
        bytes.Add(32);
        bytes.AddRange(TestProfiles.Seed());
        bytes.Add(32);
        var table = TestProfiles.IdentityPermutation(256);
        for (var r = 0; r < 32; r++)
        {
            bytes.Add(8);
            for (var t = 0; t < 8; t++)
            {
                bytes.Add((byte)TransformationType.SubstituteBytes);
                bytes.AddRange([1, 0]);
                bytes.AddRange(table);
            }
        }

        return bytes.ToArray();
    }

    private static ProfileFormatException AssertFormat(byte[] data, ProfileFormatError error, int offset)
    {
        var exception = Assert.Throws<ProfileFormatException>(() => Serializer.Deserialize(data));
        Assert.Equal(error, exception.Error);
        Assert.Equal(offset, exception.Offset);
        Assert.Equal($"Malformed cipher profile encoding: {error} at offset {offset}.", exception.Message);
        return exception;
    }

    private static byte[] Mutated(Action<byte[]> change)
    {
        var data = GoldenVectors.Vector1();
        change(data);
        return data;
    }

    [Fact]
    public void S5_empty_input_is_truncated_at_offset_zero()
    {
        AssertFormat([], ProfileFormatError.Truncated, 0);
    }

    [Fact]
    public void S5_every_strict_prefix_of_golden_vector_1_is_truncated_at_the_failing_field()
    {
        var full = GoldenVectors.Vector1();
        for (var length = 0; length < full.Length; length++)
        {
            var expectedOffset = Vector1FieldStarts.Last(start => start <= length);
            AssertFormat(full[..length], ProfileFormatError.Truncated, expectedOffset);
        }
    }

    [Fact]
    public void S5_every_strict_prefix_of_golden_vector_2_is_rejected_with_a_format_error()
    {
        var full = GoldenVectors.Vector2();
        var fields = ReferenceFieldWalk(full);
        Assert.Equal(full.Length, fields[^1].Start + fields[^1].Size);

        for (var length = 0; length < full.Length; length++)
        {
            // A strict prefix is cut inside or right before exactly one field: the first one that does not fit completely.
            var expectedOffset = fields.First(f => f.Start + f.Size > length).Start;
            AssertFormat(full[..length], ProfileFormatError.Truncated, expectedOffset);
        }
    }

    /// <summary>
    /// An independent reference of the DCLP v1 layout (not the decoder): lists every field as (start, size) by walking the bytes of a valid encoding.
    /// </summary>
    private static List<(int Start, int Size)> ReferenceFieldWalk(byte[] valid)
    {
        var fields = new List<(int Start, int Size)>();
        var at = 0;

        void Field(int size)
        {
            fields.Add((at, size));
            at += size;
        }

        Field(4); // magic
        Field(1); // format version
        Field(2); // generator version
        var seedLength = valid[at];
        Field(1); // seed length
        Field(seedLength); // seed
        var rounds = valid[at];
        Field(1); // round count
        for (var r = 0; r < rounds; r++)
        {
            var count = valid[at];
            Field(1); // transformation count
            for (var t = 0; t < count; t++)
            {
                Field(1); // type
                var length = (valid[at] << 8) | valid[at + 1];
                Field(2); // parameter length
                Field(length); // parameters
            }
        }

        return fields;
    }

    [Fact]
    public void S5_bad_magic()
    {
        AssertFormat(Mutated(d => d[0] = (byte)'X'), ProfileFormatError.InvalidMagic, 0);
        AssertFormat(Mutated(d => d[3] ^= 0x01), ProfileFormatError.InvalidMagic, 0);
    }

    [Theory]
    [InlineData((byte)0)]
    [InlineData((byte)2)]
    [InlineData((byte)255)]
    public void S5_unsupported_format_versions(byte version)
    {
        AssertFormat(Mutated(d => d[VersionOffset] = version), ProfileFormatError.UnsupportedFormatVersion, VersionOffset);
    }

    [Theory]
    [InlineData((byte)1)]
    [InlineData((byte)31)]
    [InlineData((byte)33)]
    [InlineData((byte)255)]
    public void S5_invalid_seed_lengths(byte length)
    {
        AssertFormat(Mutated(d => d[SeedLengthOffset] = length), ProfileFormatError.InvalidSeedLength, SeedLengthOffset);
    }

    [Theory]
    [InlineData((byte)0)]
    [InlineData((byte)33)]
    [InlineData((byte)255)]
    public void S5_round_count_out_of_range(byte count)
    {
        AssertFormat(Mutated(d => d[RoundCountOffset] = count), ProfileFormatError.RoundCountOutOfRange, RoundCountOffset);
    }

    [Theory]
    [InlineData((byte)0)]
    [InlineData((byte)9)]
    [InlineData((byte)255)]
    public void S5_transformation_count_out_of_range(byte count)
    {
        AssertFormat(Mutated(d => d[TransformationCountOffset] = count), ProfileFormatError.TransformationCountOutOfRange, TransformationCountOffset);
    }

    [Theory]
    [InlineData((byte)0x01, (byte)0x01)]
    [InlineData((byte)0xFF, (byte)0xFF)]
    [InlineData((byte)0x80, (byte)0x00)]
    public void S5_parameter_length_above_256_is_rejected_before_any_allocation(byte high, byte low)
    {
        AssertFormat(
            Mutated(d =>
            {
                d[FirstParameterLengthOffset] = high;
                d[FirstParameterLengthOffset + 1] = low;
            }),
            ProfileFormatError.ParameterLengthOutOfRange,
            FirstParameterLengthOffset);
    }

    [Fact]
    public void S5_parameter_length_within_cap_but_beyond_the_input_is_truncated()
    {
        // length 256 declared for the first transformation, only a few bytes remain.
        AssertFormat(
            Mutated(d =>
            {
                d[FirstParameterLengthOffset] = 0x01;
                d[FirstParameterLengthOffset + 1] = 0x00;
            }),
            ProfileFormatError.Truncated,
            FirstParameterLengthOffset + 2);
    }

    [Fact]
    public void S5_one_trailing_byte_is_rejected()
    {
        var data = GoldenVectors.Vector1().Append((byte)0).ToArray();
        AssertFormat(data, ProfileFormatError.TrailingData, 20);
    }

    [Fact]
    public void S5_input_above_the_maximum_length_is_rejected_first_even_if_it_is_garbage()
    {
        AssertFormat(new byte[CanonicalProfileFormat.MaxEncodedBytes + 1], ProfileFormatError.InputTooLarge, 0);
        AssertFormat(Enumerable.Repeat((byte)0xFF, CanonicalProfileFormat.MaxEncodedBytes + 1).ToArray(), ProfileFormatError.InputTooLarge, 0);
    }

    [Fact]
    public void S5_input_of_exactly_the_maximum_length_is_parsed()
    {
        // All zeros: not rejected for size; rejected for its content (magic).
        AssertFormat(new byte[CanonicalProfileFormat.MaxEncodedBytes], ProfileFormatError.InvalidMagic, 0);
    }

    [Fact]
    public void S6_semantically_invalid_but_structurally_fine_input_throws_invalid_profile()
    {
        // Identity S-box.
        var identitySbox = new List<byte>(Convert.FromHexString("44434c500100000001" + "02" + "05" + "0000" + "01" + "0100"));
        identitySbox.AddRange(TestProfiles.IdentityPermutation(256));
        var exception = Assert.Throws<InvalidProfileException>(() => Serializer.Deserialize(identitySbox.ToArray()));
        Assert.Equal(ProfileValidationErrorCode.IdentityTransformation, exception.ValidationResult.Errors[0].Code);

        // Unknown type 6.
        var unknownType = Mutated(d => d[13] = 6);
        var unknown = Assert.Throws<InvalidProfileException>(() => Serializer.Deserialize(unknownType));
        Assert.Equal(ProfileValidationErrorCode.UnknownTransformationType, unknown.ValidationResult.Errors[0].Code);
        Assert.Equal("rounds[0].transformations[1]", unknown.ValidationResult.Errors[0].Path);
    }

    [Fact]
    public void S6_seed_length_inconsistent_with_the_generator_version_is_a_validation_error()
    {
        // Generator version 1 with an empty seed.
        var data = Mutated(d => d[6] = 1);
        var exception = Assert.Throws<InvalidProfileException>(() => Serializer.Deserialize(data));
        Assert.Equal(ProfileValidationErrorCode.InvalidSeedLength, exception.ValidationResult.Errors[0].Code);
    }

    [Theory]
    [InlineData((ushort)3)]
    [InlineData(ushort.MaxValue)]
    public void S6_unknown_generator_version_is_a_validation_error_on_deserialize_and_serialize(ushort version)
    {
        // Golden vector 2 has the generator version at offsets 5..6 (big-endian) and a valid 32-byte seed.
        var data = GoldenVectors.Vector2();
        data[5] = (byte)(version >> 8);
        data[6] = (byte)version;

        var exception = Assert.Throws<InvalidProfileException>(() => Serializer.Deserialize(data));
        var error = Assert.Single(exception.ValidationResult.Errors);
        Assert.Equal(ProfileValidationErrorCode.UnsupportedGeneratorVersion, error.Code);
        Assert.Equal("generatorVersion", error.Path);

        var profile = new CipherProfile(version, TestProfiles.Seed(), TestProfiles.Round(TestProfiles.Xor()));
        var written = Assert.Throws<InvalidProfileException>(() => Serializer.Serialize(profile));
        Assert.Equal(ProfileValidationErrorCode.UnsupportedGeneratorVersion, written.ValidationResult.Errors[0].Code);
    }

    [Fact]
    public void S8_every_single_bit_flip_of_the_golden_vectors_is_accepted_as_valid_or_rejected_with_a_library_exception()
    {
        foreach (var original in new[] { GoldenVectors.Vector1(), GoldenVectors.Vector2() })
        {
            for (var bit = 0; bit < original.Length * 8; bit++)
            {
                var data = (byte[])original.Clone();
                data[bit / 8] ^= (byte)(1 << (bit % 8));
                AssertValidOrLibraryException(data);
            }
        }
    }

    [Fact]
    public void S8_seeded_random_mutations_never_escape_with_another_exception_type()
    {
        var random = new Random(20261217);
        var sources = new[] { GoldenVectors.Vector1(), GoldenVectors.Vector2() };
        for (var i = 0; i < 20_000; i++)
        {
            var data = (byte[])sources[i % 2].Clone();
            var mutations = 1 + random.Next(4);
            for (var m = 0; m < mutations; m++)
            {
                data[random.Next(data.Length)] = (byte)random.Next(256);
            }

            if (random.Next(4) == 0)
            {
                data = data[..random.Next(data.Length + 1)];
            }

            AssertValidOrLibraryException(data);
        }
    }

    [Fact]
    public void S8_random_garbage_never_escapes_with_another_exception_type()
    {
        var random = new Random(99);
        for (var i = 0; i < 5_000; i++)
        {
            var data = new byte[random.Next(0, 600)];
            random.NextBytes(data);
            if (data.Length >= 5 && i % 2 == 0)
            {
                "DCLP"u8.CopyTo(data);
                data[4] = 1;
            }

            AssertValidOrLibraryException(data);
        }
    }

    private static void AssertValidOrLibraryException(byte[] data)
    {
        try
        {
            var profile = Serializer.Deserialize(data);
            Assert.True(new ProfileValidator().Validate(profile).IsValid);
            Assert.Equal(data, Serializer.Serialize(profile));
        }
        catch (DclCryptographyException)
        {
            // expected rejection
        }
    }

    [Fact]
    public void S9_exception_messages_contain_no_seed_or_parameter_bytes()
    {
        var seed = Enumerable.Repeat((byte)0xAB, 32).ToArray();
        var table = Enumerable.Repeat((byte)0xCD, 256).ToArray();

        // Valid structure, invalid content: distinctive seed and table bytes.
        var invalid = new CipherProfile(1, seed, TestProfiles.Round(TestProfiles.Substitute(table)));
        var raw = new List<byte>("DCLP"u8.ToArray()) { 1, 0, 1, 32 };
        raw.AddRange(seed);
        raw.AddRange([1, 1, (byte)TransformationType.SubstituteBytes, 1, 0]);
        raw.AddRange(table);

        var messages = new List<string>
        {
            Assert.Throws<InvalidProfileException>(() => Serializer.Serialize(invalid)).Message,
            Assert.Throws<InvalidProfileException>(() => Serializer.Deserialize(raw.ToArray())).Message,
            Assert.Throws<ProfileFormatException>(() => Serializer.Deserialize(raw.ToArray()[..60])).Message,
        };

        foreach (var message in messages)
        {
            Assert.DoesNotContain("ABAB", message, StringComparison.OrdinalIgnoreCase);
            Assert.DoesNotContain("CDCD", message, StringComparison.OrdinalIgnoreCase);
            Assert.DoesNotContain("171", message, StringComparison.Ordinal);
            Assert.DoesNotContain("205", message, StringComparison.Ordinal);
        }
    }
}
