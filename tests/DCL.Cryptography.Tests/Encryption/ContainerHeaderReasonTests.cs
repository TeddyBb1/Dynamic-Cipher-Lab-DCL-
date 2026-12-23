using DCL.Cryptography.Encryption;
using static DCL.Cryptography.Tests.Encryption.EncryptionTestSupport;

namespace DCL.Cryptography.Tests.Encryption;

/// <summary>
/// Pins the exact public reason of structural rejections (mutation testing found that "format rejected" alone let a widened mode check through, because the
/// policy then rejected mode 0 with a different reason). Reasons are public fields only; no secret is involved.
/// </summary>
public sealed class ContainerHeaderReasonTests
{
    private static byte[] Container(DclMode mode) => DclContainer.Encrypt(MasterKey, Rule(20), new EncryptionOptions(mode, AeadAlgorithm.Aes256Gcm));

    [Theory]
    [InlineData((byte)0)]
    [InlineData((byte)3)]
    [InlineData((byte)0xFF)]
    public void An_invalid_mode_byte_is_rejected_by_the_parser_with_reason_Mode_even_when_the_policy_would_allow_everything(byte value)
    {
        SkipUnlessSupported(AeadAlgorithm.Aes256Gcm);
        foreach (var mode in new[] { DclMode.AeadOnly, DclMode.DclInsideAead })
        {
            var e = Container(mode);
            e[ContainerHeader.ModeOffset] = value;
            Assert.Equal("format:Mode", Outcome(() => DclContainer.Decrypt(MasterKey, e)));
            Assert.Equal("format:Mode", Outcome(() => DclContainer.VerifyAuthentication(MasterKey, e) ? [] : []));
        }
    }

    [Fact]
    public void Every_seed_byte_of_a_mode_1_container_must_be_zero_with_reason_Seed()
    {
        SkipUnlessSupported(AeadAlgorithm.Aes256Gcm);
        var e = Container(DclMode.AeadOnly);
        for (var i = ContainerHeader.SeedOffset; i < ContainerHeader.SeedOffset + ContainerHeader.SeedLength; i++)
        {
            Assert.Equal("format:Seed", Outcome(() => DclContainer.Decrypt(MasterKey, Flip(e, i, 0x01))));
        }
    }
}
