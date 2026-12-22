using System.Runtime.InteropServices;
using System.Security.Cryptography;
using System.Text;

namespace DCL.Cli;

/// <summary>The real AEAD and hardware support of the running platform.</summary>
internal static class PlatformReport
{
    public static string Build()
    {
        var sb = new StringBuilder();
        sb.AppendLine("DCL M07 platform support (measured by the running process, not assumed)");
        sb.AppendLine($"os_description: {RuntimeInformation.OSDescription}");
        sb.AppendLine($"os_architecture: {RuntimeInformation.OSArchitecture}");
        sb.AppendLine($"process_architecture: {RuntimeInformation.ProcessArchitecture}");
        sb.AppendLine($"framework_description: {RuntimeInformation.FrameworkDescription}");
        sb.AppendLine($"runtime_version: {Environment.Version}");
        sb.AppendLine($"logical_processors: {Environment.ProcessorCount}");
        sb.AppendLine($"AesGcm.IsSupported: {AesGcm.IsSupported}");
        sb.AppendLine($"ChaCha20Poly1305.IsSupported: {ChaCha20Poly1305.IsSupported}");
        sb.AppendLine($"System.Runtime.Intrinsics.X86.Aes.IsSupported: {System.Runtime.Intrinsics.X86.Aes.IsSupported}");
        sb.AppendLine($"System.Runtime.Intrinsics.Arm.Aes.IsSupported: {System.Runtime.Intrinsics.Arm.Aes.IsSupported}");
        sb.AppendLine($"System.Runtime.Intrinsics.X86.Pclmulqdq.IsSupported: {System.Runtime.Intrinsics.X86.Pclmulqdq.IsSupported}");
        sb.AppendLine("note: the library never falls back to another algorithm; an unsupported AEAD makes the command fail (exit 5).");
        return sb.ToString();
    }
}
