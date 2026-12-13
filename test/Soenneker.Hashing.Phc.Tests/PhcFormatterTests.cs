using System;
using System.Linq;
using System.Threading.Tasks;
using TUnit.Assertions;
using TUnit.Assertions.Extensions;
using TUnit.Core;
using System.Threading;

namespace Soenneker.Hashing.Phc.Tests;

public sealed class PhcFormatterTests
{
    [Test]
    public async ValueTask Parameter_names_must_be_unique_across_the_stack_buffer_boundary(CancellationToken cancellationToken)
    {
        const string prefix = "$example$a=1,b=2,c=3,d=4,e=5,f=6,g=7,h=8,i=9";
        await Assert.That(PhcFormatter.IsValid(prefix)).IsTrue();
        await Assert.That(PhcFormatter.Parse(prefix).ToString()).IsEqualTo(prefix);

        foreach (string invalid in new[] { prefix + ",a=10", prefix + ",i=10", prefix + ",", prefix + "$salt$!" })
        {
            await Assert.That(PhcFormatter.IsValid(invalid)).IsFalse();
            await Assert.That(PhcFormatter.TryParse(invalid, out _)).IsFalse();
        }
    }

    [Test]
    public async ValueTask IsValid_identifies_valid_and_invalid_values(CancellationToken cancellationToken)
    {
        await Assert.That(PhcFormatter.IsValid("$argon2id$v=19$m=65536,t=3,p=4$c29tZXNhbHQ$YW5kYWZha2VoYXNo")).IsTrue();
        await Assert.That(PhcFormatter.IsValid("argon2id$v=19")).IsFalse();
        await Assert.That(PhcFormatter.IsValid(null)).IsFalse();
    }

    [Test]
    public async ValueTask Parse_and_format_round_trip_argon2id(CancellationToken cancellationToken)
    {
        const string encoded = "$argon2id$v=19$m=65536,t=3,p=4$c29tZXNhbHQ$YW5kYWZha2VoYXNo";

        PhcString parsed = PhcFormatter.Parse(encoded);

        await Assert.That(parsed.Identifier).IsEqualTo("argon2id");
        await Assert.That(parsed.Version).IsEqualTo(19);
        await Assert.That(parsed.Parameters.Select(static p => p.Name)).IsEquivalentTo(["m", "t", "p"]);
        await Assert.That(parsed.TryGetParameter("m", out string? memory)).IsTrue();
        await Assert.That(memory).IsEqualTo("65536");
        await Assert.That(parsed.ToString()).IsEqualTo(encoded);
    }

    [Test]
    public async ValueTask Format_supports_records_without_version_or_parameters(CancellationToken cancellationToken)
    {
        var value = new PhcString("example", salt: "c2FsdA", hash: "aGFzaA");

        await Assert.That(PhcFormatter.Format(value)).IsEqualTo("$example$c2FsdA$aGFzaA");
    }

    [Test]
    [Arguments("argon2id")]
    [Arguments("$ARGON2ID$v=19$m=1$salt$hash")]
    [Arguments("$argon2id$v=x$m=1$salt$hash")]
    [Arguments("$argon2id$m=1,m=2$salt$hash")]
    [Arguments("$argon2id$m=1$salt$hash$extra")]
    public async ValueTask TryParse_rejects_invalid_values(string encoded, CancellationToken cancellationToken)
    {
        await Assert.That(PhcFormatter.TryParse(encoded, out _)).IsFalse();
    }

    [Test]
    public async ValueTask TryFormat_reports_a_small_destination(CancellationToken cancellationToken)
    {
        var value = new PhcString("example");
        var destination = new char[2];

        bool success = PhcFormatter.TryFormat(value, destination, out int written);

        await Assert.That(success).IsFalse();
        await Assert.That(written).IsEqualTo(0);
    }
}
