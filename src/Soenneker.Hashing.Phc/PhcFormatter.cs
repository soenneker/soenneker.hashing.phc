using System;
using System.Collections.Generic;
using System.Globalization;
using Soenneker.Utils.PooledStringBuilders;

namespace Soenneker.Hashing.Phc;

/// <summary>
/// Parses and formats Password Hashing Competition (PHC) strings.
/// </summary>
public static class PhcFormatter
{
    /// <summary>
    /// Determines whether a value is a valid Password Hashing Competition (PHC) string.
    /// </summary>
    /// <param name="value">The value to validate.</param>
    /// <returns><see langword="true"/> when the value is a valid PHC string; otherwise, <see langword="false"/>.</returns>
    public static bool IsValid(string? value) => TryParseCore(value, false, out _);

    /// <summary>
    /// Parses a PHC string.
    /// </summary>
    /// <param name="value">The PHC string to parse.</param>
    /// <returns>The parsed PHC value.</returns>
    /// <exception cref="FormatException"><paramref name="value"/> is not a valid PHC string.</exception>
    public static PhcString Parse(string value)
    {
        ArgumentNullException.ThrowIfNull(value);

        if (TryParse(value, out PhcString? result))
            return result!;

        throw new FormatException("The value is not a valid PHC string.");
    }

    /// <summary>
    /// Tries to parse a PHC string.
    /// </summary>
    /// <param name="value">The PHC string to parse.</param>
    /// <param name="result">The parsed PHC value when successful.</param>
    /// <returns><see langword="true"/> when parsing succeeds; otherwise, <see langword="false"/>.</returns>
    public static bool TryParse(string? value, out PhcString? result) => TryParseCore(value, true, out result);

    private static bool TryParseCore(string? value, bool materialize, out PhcString? result)
    {
        result = null;

        if (string.IsNullOrEmpty(value) || value[0] != '$')
            return false;

        ReadOnlySpan<char> text = value;
        Span<Range> fields = stackalloc Range[7];
        int fieldCount = text.Split(fields, '$');
        if (fieldCount is < 2 or > 6 || !IsName(text[fields[1]]))
            return false;

        var index = 2;
        int? version = null;
        PhcParameter[] parameters = [];

        if (index < fieldCount && text[fields[index]].StartsWith("v=", StringComparison.Ordinal))
        {
            ReadOnlySpan<char> versionText = text[fields[index]][2..];
            if (versionText.IsEmpty || !int.TryParse(versionText, NumberStyles.None, CultureInfo.InvariantCulture, out int parsedVersion))
                return false;
            version = parsedVersion;
            index++;
        }

        bool hasParameters = index < fieldCount && text[fields[index]].Contains('=');
        int parameterIndex = index;
        if (hasParameters)
            index++;

        int dataCount = fieldCount - index;
        if (dataCount > 2 || (dataCount >= 1 && !IsValue(text[fields[index]])) ||
            (dataCount == 2 && !IsValue(text[fields[index + 1]])))
            return false;

        if (hasParameters && !TryReadParameters(text[fields[parameterIndex]], materialize, out parameters))
            return false;

        if (materialize)
        {
            string? salt = dataCount >= 1 ? text[fields[index]].ToString() : null;
            string? hash = dataCount == 2 ? text[fields[index + 1]].ToString() : null;
            result = new PhcString(text[fields[1]].ToString(), version, salt, hash, parameters);
        }

        return true;
    }

    private static bool TryReadParameters(ReadOnlySpan<char> text, bool materialize, out PhcParameter[] parameters)
    {
        parameters = [];
        // Keep common parameter lists on the stack. Bound duplicate comparisons for longer lists.
        Span<Range> names = stackalloc Range[8];
        HashSet<string>? overflow = null;
        int count = 0;
        foreach (Range range in text.Split(','))
        {
            ReadOnlySpan<char> pair = text[range];
            int separator = pair.IndexOf('=');
            if (separator <= 0 || !IsName(pair[..separator]) || !IsValue(pair[(separator + 1)..]))
                return false;

            ReadOnlySpan<char> name = pair[..separator];
            if (count < names.Length)
            {
                for (int i = 0; i < count; i++)
                {
                    if (name.SequenceEqual(text[names[i]]))
                        return false;
                }

                int start = range.Start.Value;
                names[count] = start..(start + separator);
            }
            else
            {
                if (overflow is null)
                {
                    overflow = new HashSet<string>(StringComparer.Ordinal);
                    foreach (Range prior in names)
                        overflow.Add(text[prior].ToString());
                }

                if (!overflow.Add(name.ToString()))
                    return false;
            }
            count++;
        }

        if (!materialize)
            return true;

        parameters = new PhcParameter[count];
        if (overflow is null)
        {
            // Each value ends just before the following name, or at the end of the field.
            for (int i = 0; i < count; i++)
            {
                int start = names[i].End.Value + 1;
                int end = i + 1 < count ? names[i + 1].Start.Value - 1 : text.Length;
                parameters[i] = new PhcParameter(text[names[i]].ToString(), text[start..end].ToString());
            }
            return true;
        }

        var lookup = overflow.GetAlternateLookup<ReadOnlySpan<char>>();
        int position = 0;
        foreach (Range range in text.Split(','))
        {
            ReadOnlySpan<char> pair = text[range];
            int separator = pair.IndexOf('=');
            if (!lookup.TryGetValue(pair[..separator], out string? name))
                return false;
            parameters[position++] = new PhcParameter(name, pair[(separator + 1)..].ToString());
        }

        return true;
    }

    public static string Format(PhcString value)
    {
        ArgumentNullException.ThrowIfNull(value);

        var builder = new PooledStringBuilder(128);
        try
        {
            Append(value, ref builder);
            return builder.ToString();
        }
        finally
        {
            builder.Dispose();
        }
    }

    /// <summary>
    /// Tries to format a PHC value into a destination span.
    /// </summary>
    /// <param name="value">The value to format.</param>
    /// <param name="destination">The span that receives the formatted text.</param>
    /// <param name="charsWritten">The number of characters written.</param>
    /// <returns><see langword="true"/> when the destination is large enough; otherwise, <see langword="false"/>.</returns>
    public static bool TryFormat(PhcString value, Span<char> destination, out int charsWritten)
    {
        ArgumentNullException.ThrowIfNull(value);

        var builder = new PooledStringBuilder(128);
        try
        {
            Append(value, ref builder);
            ReadOnlySpan<char> formatted = builder.AsSpan();

            if (!formatted.TryCopyTo(destination))
            {
                charsWritten = 0;
                return false;
            }

            charsWritten = formatted.Length;
            return true;
        }
        finally
        {
            builder.Dispose();
        }
    }

    private static void Append(PhcString value, ref PooledStringBuilder builder)
    {
        builder.Append('$');
        builder.Append(value.Identifier);

        if (value.Version is int version)
        {
            builder.Append("$v=");
            builder.Append(version);
        }

        if (value.Parameters.Count > 0)
        {
            builder.Append('$');
            for (var i = 0; i < value.Parameters.Count; i++)
            {
                if (i > 0)
                    builder.Append(',');

                PhcParameter parameter = value.Parameters[i];
                builder.Append(parameter.Name);
                builder.Append('=');
                builder.Append(parameter.Value);
            }
        }

        if (value.Salt is not null)
        {
            builder.Append('$');
            builder.Append(value.Salt);
        }

        if (value.Hash is not null)
        {
            builder.Append('$');
            builder.Append(value.Hash);
        }
    }

    internal static void ValidateIdentifier(string value, string parameterName)
    {
        ArgumentNullException.ThrowIfNull(value, parameterName);
        if (!IsName(value))
            throw new ArgumentException("A PHC identifier must contain 1-32 lowercase ASCII letters, digits, or hyphens.", parameterName);
    }

    internal static void ValidateParameter(PhcParameter parameter, string parameterName)
    {
        if (!IsName(parameter.Name) || !IsValue(parameter.Value))
            throw new ArgumentException("A PHC parameter has an invalid name or value.", parameterName);
    }

    internal static string? ValidateData(string? value, string parameterName)
    {
        if (value is not null && !IsValue(value))
            throw new ArgumentException("PHC salt and hash values may contain only ASCII letters, digits, '/', '+', '.', or '-'.", parameterName);

        return value;
    }

    private static bool IsName(ReadOnlySpan<char> value)
    {
        if (value is { Length: 0 or > 32 })
            return false;

        foreach (char character in value)
        {
            if ((character < 'a' || character > 'z') && (character < '0' || character > '9') && character != '-')
                return false;
        }

        return true;
    }

    private static bool IsValue(ReadOnlySpan<char> value)
    {
        if (value.IsEmpty)
            return false;

        foreach (char character in value)
        {
            bool alphanumeric = character is >= 'a' and <= 'z' or >= 'A' and <= 'Z' or >= '0' and <= '9';
            if (!alphanumeric && character is not ('/' or '+' or '.' or '-'))
                return false;
        }

        return true;
    }
}
