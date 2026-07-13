using System.Text;
using ConectorVPN.Core;
using Xunit;

namespace ConectorVPN.Core.Tests;

public class EscapingTests
{
    [Fact]
    public void Simple() => Assert.Equal("\"abc\"", ManagementCommands.EscapeArg("abc"));

    [Fact]
    public void QuotesAndBackslashes() =>
        Assert.Equal("\"a\\\"b\\\\c\"", ManagementCommands.EscapeArg("a\"b\\c"));

    [Fact]
    public void SpacesKept() => Assert.Equal("\"a b\"", ManagementCommands.EscapeArg("a b"));

    [Fact]
    public void CredentialRejectsControlChars()
    {
        Assert.Throws<CredentialException>(() => ManagementCommands.ValidateCredential("abc\ndef"));
        Assert.Throws<CredentialException>(() => ManagementCommands.ValidateCredential("abc\rdef"));
        Assert.Throws<CredentialException>(() => ManagementCommands.ValidateCredential("abc\0def"));
    }

    [Fact]
    public void CmdBuilders()
    {
        Assert.Equal("username \"Auth\" \"user\"", ManagementCommands.CmdUsername("Auth", "user"));
        Assert.Equal(
            "password \"Auth\" \"pa\\\"ss\\\\word\"",
            ManagementCommands.CmdPassword("Auth", "pa\"ss\\word"));
    }
}

public class ChallengeBuilderTests
{
    [Fact]
    public void Scrv1ExactBase64()
    {
        var output = ManagementCommands.Scrv1Password("senha", "123456");
        var parts = output.Split(':');
        Assert.Equal("SCRV1", parts[0]);
        Assert.Equal("senha", Encoding.UTF8.GetString(Convert.FromBase64String(parts[1])));
        Assert.Equal("123456", Encoding.UTF8.GetString(Convert.FromBase64String(parts[2])));
    }

    [Fact]
    public void Scrv1Unicode()
    {
        var output = ManagementCommands.Scrv1Password("çãü", "tok");
        var b64Pass = output.Split(':')[1];
        Assert.Equal("çãü", Encoding.UTF8.GetString(Convert.FromBase64String(b64Pass)));
    }

    [Fact]
    public void Crv1OpaqueState() =>
        Assert.Equal("CRV1::st/4t3+id==::654321", ManagementCommands.Crv1Password("st/4t3+id==", "654321"));

    [Fact]
    public void CrResponse() =>
        Assert.Equal(
            "cr-response " + Convert.ToBase64String(Encoding.UTF8.GetBytes("123456")),
            ManagementCommands.CmdCrResponse("123456"));
}

public class ParsePasswordTests
{
    [Fact]
    public void NeedAuthPlain()
    {
        var ev = Assert.IsType<NeedCredentials>(ManagementProtocolParser.ParseLine(">PASSWORD:Need 'Auth' username/password"));
        Assert.Equal("Auth", ev.Kind);
        Assert.Null(ev.Static);
    }

    [Fact]
    public void NeedAuthStaticChallengeWithCommas()
    {
        var ev = Assert.IsType<NeedCredentials>(ManagementProtocolParser.ParseLine(
            ">PASSWORD:Need 'Auth' username/password SC:1,Digite o token, por favor"));
        Assert.NotNull(ev.Static);
        Assert.True(ev.Static!.Echo);
        Assert.Equal("Digite o token, por favor", ev.Static.Text);
    }

    [Fact]
    public void NeedAuthStaticChallengeNoEcho()
    {
        var ev = Assert.IsType<NeedCredentials>(
            ManagementProtocolParser.ParseLine(">PASSWORD:Need 'Auth' username/password SC:0,Token"));
        Assert.False(ev.Static!.Echo);
    }

    [Fact]
    public void NeedPrivateKey()
    {
        var ev = Assert.IsType<NeedPassphrase>(ManagementProtocolParser.ParseLine(">PASSWORD:Need 'Private Key' password"));
        Assert.Equal("Private Key", ev.Kind);
    }

    [Fact]
    public void NeedHttpProxy()
    {
        var ev = Assert.IsType<NeedCredentials>(
            ManagementProtocolParser.ParseLine(">PASSWORD:Need 'HTTP Proxy' username/password"));
        Assert.Equal("HTTP Proxy", ev.Kind);
    }

    [Fact]
    public void VerificationFailedPlain()
    {
        var ev = Assert.IsType<VerificationFailed>(ManagementProtocolParser.ParseLine(">PASSWORD:Verification Failed: 'Auth'"));
        Assert.Null(ev.Reason);
        Assert.Null(ev.Dynamic);
    }

    [Fact]
    public void VerificationFailedWithReason()
    {
        var ev = Assert.IsType<VerificationFailed>(
            ManagementProtocolParser.ParseLine(">PASSWORD:Verification Failed: 'Auth' ['Conta bloqueada']"));
        Assert.Equal("Conta bloqueada", ev.Reason);
        Assert.Null(ev.Dynamic);
    }

    [Fact]
    public void VerificationFailedCrv1WithColonsInText()
    {
        var userB64 = Convert.ToBase64String(Encoding.UTF8.GetBytes("user"));
        var line = ">PASSWORD:Verification Failed: 'Auth' " +
                   $"['CRV1:R,E:stateid123:{userB64}:Digite: o token: agora']";
        var ev = Assert.IsType<VerificationFailed>(ManagementProtocolParser.ParseLine(line));
        Assert.Equal("Auth", ev.Kind);
        var challenge = ev.Dynamic!;
        Assert.Equal(new HashSet<string> { "R", "E" }, challenge.Flags);
        Assert.Equal("stateid123", challenge.StateId);
        Assert.Equal("user", challenge.Username);
        Assert.Equal("Digite: o token: agora", challenge.Text);
        Assert.True(challenge.ResponseRequired);
        Assert.True(challenge.Echo);
    }

    [Fact]
    public void Crv1InvalidUsernameBase64()
    {
        var ev = Assert.IsType<VerificationFailed>(
            ManagementProtocolParser.ParseLine(">PASSWORD:Verification Failed: 'Auth' ['CRV1:R:sid:!!!:txt']"));
        Assert.Equal("", ev.Dynamic!.Username);
    }

    [Fact]
    public void AuthTokenPushed() =>
        Assert.IsType<AuthTokenPushed>(ManagementProtocolParser.ParseLine(">PASSWORD:Auth-Token:tok123"));
}

public class ParseOtherTests
{
    [Fact]
    public void Hold()
    {
        Assert.Equal(0, Assert.IsType<Hold>(ManagementProtocolParser.ParseLine(">HOLD:Waiting for hold release:0")).Seconds);
        Assert.Equal(5, Assert.IsType<Hold>(ManagementProtocolParser.ParseLine(">HOLD:Waiting for hold release:5")).Seconds);
    }

    [Fact]
    public void StateConnected8Fields()
    {
        var ev = Assert.IsType<StateChange>(
            ManagementProtocolParser.ParseLine(">STATE:1650000000,CONNECTED,SUCCESS,10.8.0.2,203.0.113.10,1194,,"));
        Assert.Equal("CONNECTED", ev.Name);
        Assert.Equal("SUCCESS", ev.Description);
        Assert.Equal("10.8.0.2", ev.TunIp);
        Assert.Equal("203.0.113.10", ev.RemoteIp);
        Assert.Equal(["1194", "", ""], ev.Extra);
    }

    [Fact]
    public void StateShortLine24Style()
    {
        var ev = Assert.IsType<StateChange>(ManagementProtocolParser.ParseLine(">STATE:1650000000,WAIT,,,"));
        Assert.Equal("WAIT", ev.Name);
        Assert.Equal("", ev.TunIp);
    }

    [Fact]
    public void StateVeryShort()
    {
        var ev = Assert.IsType<StateChange>(ManagementProtocolParser.ParseLine(">STATE:1650000000,RECONNECTING,ping-restart"));
        Assert.Equal("RECONNECTING", ev.Name);
        Assert.Equal("ping-restart", ev.Description);
    }

    [Fact]
    public void StateIpv6ExtraField()
    {
        var ev = Assert.IsType<StateChange>(
            ManagementProtocolParser.ParseLine(">STATE:1,CONNECTED,SUCCESS,10.8.0.2,1.2.3.4,1194,10.0.0.5,53211,fd00::2"));
        Assert.Contains("fd00::2", ev.Extra);
    }

    [Fact]
    public void Log()
    {
        var ev = Assert.IsType<LogLine>(ManagementProtocolParser.ParseLine(">LOG:1650000000,I,Init sequence, completed"));
        Assert.Equal("1650000000", ev.Timestamp);
        Assert.Equal("I", ev.Flags);
        Assert.Equal("Init sequence, completed", ev.Text);
    }

    [Fact]
    public void Bytecount()
    {
        var ev = Assert.IsType<ByteCount>(ManagementProtocolParser.ParseLine(">BYTECOUNT:1024,2048"));
        Assert.Equal(1024, ev.Rx);
        Assert.Equal(2048, ev.Tx);
    }

    [Fact]
    public void CrText()
    {
        var ev = Assert.IsType<CrTextChallenge>(ManagementProtocolParser.ParseLine(">INFOMSG:CR_TEXT:R,E:Digite o código: agora"));
        Assert.Equal(new HashSet<string> { "R", "E" }, ev.Flags);
        Assert.Equal("Digite o código: agora", ev.Text);
        Assert.True(ev.Echo);
    }

    [Fact]
    public void InfoAndFatal()
    {
        var info = Assert.IsType<Info>(ManagementProtocolParser.ParseLine(">INFO:OpenVPN Management Interface Version 3"));
        Assert.Equal("OpenVPN Management Interface Version 3", info.Text);
        var fatal = Assert.IsType<Fatal>(ManagementProtocolParser.ParseLine(">FATAL:Cannot open TUN/TAP dev"));
        Assert.Equal("Cannot open TUN/TAP dev", fatal.Text);
    }

    [Fact]
    public void Replies()
    {
        Assert.Equal("hold release succeeded",
            Assert.IsType<ReplySuccess>(ManagementProtocolParser.ParseLine("SUCCESS: hold release succeeded")).Text);
        Assert.Equal("bad command",
            Assert.IsType<ReplyError>(ManagementProtocolParser.ParseLine("ERROR: bad command")).Text);
        Assert.IsType<ReplyEnd>(ManagementProtocolParser.ParseLine("END"));
        Assert.Equal("1650000000,I,history line",
            Assert.IsType<ReplyBody>(ManagementProtocolParser.ParseLine("1650000000,I,history line")).Text);
    }

    [Fact]
    public void UnknownEvent()
    {
        var ev = Assert.IsType<Unknown>(ManagementProtocolParser.ParseLine(">NEED-OK:token insertion"));
        Assert.Equal(">NEED-OK:token insertion", ev.Raw);
    }

    [Fact]
    public void Scrub()
    {
        Assert.Equal("password \"Auth\" ***", ManagementCommands.ScrubCommand("password \"Auth\" \"abc\""));
        Assert.Equal("username \"Auth\" ***", ManagementCommands.ScrubCommand("username \"Auth\" \"u\""));
        Assert.Equal("cr-response ***", ManagementCommands.ScrubCommand("cr-response QUJD"));
        Assert.Equal("hold release", ManagementCommands.ScrubCommand("hold release"));
    }
}
