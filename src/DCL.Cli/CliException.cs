namespace DCL.Cli;

/// <summary>A failure with a fixed exit code and a message that never contains key, plaintext or derived bytes.</summary>
internal sealed class CliException(int exitCode, string message) : Exception(message)
{
    public int ExitCode { get; } = exitCode;
}
