namespace DCL.Cryptography.Validation;

/// <summary>One rule violation found in a profile.</summary>
/// <param name="Code">The machine-readable reason.</param>
/// <param name="Path">
/// The location, with 0-based indices: <c>""</c> (profile), <c>"seed"</c>, <c>"rounds"</c>, <c>"rounds[i]"</c>,
/// <c>"rounds[i].transformations[j]"</c> or <c>"rounds[i].transformations[j].parameters"</c>.
/// </param>
/// <param name="Message">Fixed English text. It may contain counts or limits, never parameter or seed bytes.</param>
public sealed record ProfileValidationError(ProfileValidationErrorCode Code, string Path, string Message);
