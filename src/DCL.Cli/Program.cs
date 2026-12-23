namespace DCL.Cli;

/// <summary>Process entry point of the DCL command line.</summary>
public static class Program
{
    /// <summary>Runs the CLI against the process console streams.</summary>
    /// <param name="args">The command line arguments.</param>
    /// <returns>The process exit code (0 ok, 2 usage, 3 format rejected, 4 decryption or authentication failed, 5 other IO, 130 cancelled).</returns>
    public static int Main(string[] args) => CliApp.Run(args, Console.Out, Console.Error);
}
