namespace DCL.Cryptography.Tests.Serialization;

/// <summary>Frozen canonical encodings and fingerprints. Changing any value here is a format change.</summary>
internal static class GoldenVectors
{
    /// <summary>Generator 0, no seed, one round [XorRoundKey, RotateWords32(1,2,3,4)].</summary>
    public const string Vector1Hex = "44434c5001000000010205000003000401020304";

    public const string Vector1Fingerprint = "57a0e51d66826d7dffb9073a99cd473d91f7e5b2e862e00985b0d973f593a832";

    /// <summary>
    /// Generator 1, seed 00..1F, round 0 [SubstituteBytes(AES S-box), PermuteBytes(reversed)],
    /// round 1 [MixColumnsGf256(AES MixColumns), RotateWords32(7,8,9,10), XorRoundKey]. 350 bytes.
    /// </summary>
    public const string Vector2Hex =
        "44434c5001000120000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f0202010100" +
        "637c777bf26b6fc53001672bfed7ab76ca82c97dfa5947f0add4a2af9ca472c0b7fd9326363ff7cc34a5e5f171d8311504c723c31896059a071280e2eb27b27509832c1a1b6e5aa0523bd6b329e32f8453d100ed20fcb15b6acbbe394a4c58cfd0efaafb434d338545f9027f503c9fa851a3408f929d38f5bcb6da2110fff3d2cd0c13ec5f974417c4a77e3d645d197360814fdc222a908846eeb814de5e0bdbe0323a0a4906245cc2d3ac629195e479e7c8376d8dd54ea96c56f4ea657aae08ba78252e1ca6b4c6e8dd741f4bbd8b8a703eb5664803f60e613557b986c11d9ee1f8981169d98e949b1e87e9ce5528df8ca1890dbfe6426841992d0fb054bb16" +
        "0200100f0e0d0c0b0a09080706050403020100" +
        "03040010020301010102030101010203030101020300040708090a050000";

    public const string Vector2Fingerprint = "161b8d8dfe9809fbb0a1c770eab8c9465ab6a7c535827d3a39a30fab229c674a";

    public static byte[] Vector1() => Convert.FromHexString(Vector1Hex);

    public static byte[] Vector2() => Convert.FromHexString(Vector2Hex);
}
