#nullable enable

using System;
using System.Collections.Generic;
using System.IO;
using System.Linq;
using KmipKit;
using KmipKit.Spec;

namespace KmipKit.Verify;

/// <summary>
/// The machinery of the suite: a connection in one configuration, running one
/// check without letting it stop the run, recording what happened, and
/// cleaning up.
///
/// A check is a <see cref="Body"/> given to <see cref="Check"/>. Every step that can
/// fail throws <see cref="Fail"/> with its outcome; the first one thrown out of the
/// body is the one that counts. Whatever the body created and handed to
/// <see cref="Track(string?)"/> is revoked and destroyed when the check ends.
/// </summary>
public sealed class Session : IDisposable
{
    /// <summary>The body of a check: returns if it passes, throws <see cref="Fail"/> if not.</summary>
    public delegate void Body(Session s);

    private readonly Config _config;
    private Way _way = Way.Standard;
    private Client? _client;
    private Reach _reach = Reach.Run;
    private readonly List<Record> _records = new();
    private List<string> _created = new();
    private List<string> _system = new();
    private List<string> _notes = new();
    private int _counter;
    /// <summary>Whether the last check ran (--suite and --only skip some).</summary>
    private bool _ran;
    /// <summary>The operations the server lists in Query, once asked; empty if it does not say.</summary>
    private List<string>? _operations;
    private readonly List<string> _leftBehind = new();

    public Session(Config config)
    {
        _config = config;
    }

    public Config Config => _config;

    /// <summary>The KMIP version of the session.</summary>
    public KmipVersion Version => _config.Version;

    /// <summary>How the library behaves in the running attempt.</summary>
    public Way Way => _way;

    /// <summary>The records of the checks that ran.</summary>
    public IReadOnlyList<Record> Records => _records;

    /// <summary>The objects that could not be destroyed.</summary>
    public IReadOnlyList<string> LeftBehind => _leftBehind;

    /// <summary>Says that something was left on the server, or other than it was.</summary>
    public void Leave(string what) => _leftBehind.Add(what);

    /// <summary>Another connection, that no check inherits.</summary>
    public Client AnotherClient(Way way) => _config.Connect(way, Reach.Run);

    /// <summary>
    /// How this check connects, for one that wants a pool or says more of the connection;
    /// changed as <paramref name="reach"/> says.
    /// </summary>
    public ClientOptions ConnectOptions(Reach? reach = null) =>
        _config.Transport.ConnectOptions(_config.Version, _way, reach ?? Reach.Run);

    /// <summary>Whether --vendor says the server is this product ("cosmian").</summary>
    public bool ServerIs(string product) => Options.VendorIs(product);

    /// <summary>The client, connecting first if there is no connection.</summary>
    public Client Client()
    {
        if (_client is null)
        {
            try
            {
                _client = _config.Connect(_way, _reach);
            }
            catch (KmipException e)
            {
                string step = _reach.Equals(Reach.Run) ? "connect" : "connect as the check asks";
                throw new Fail(Outcome.Transport(step, string.IsNullOrEmpty(e.Message) ? "no details" : e.Message));
            }
        }
        return _client;
    }

    private void DropClient()
    {
        if (_client is not null)
        {
            _client.Dispose();
            _client = null;
        }
    }

    /// <summary>
    /// The error of a request a check sent on the client itself, to read the
    /// server's refusal: as the other requests, a failure of the transport
    /// makes the next request open another connection.
    /// </summary>
    public KmipException Keep(KmipException e)
    {
        if (Outcome.IsTransportFailure(e.Kind))
        {
            DropClient();
        }
        return e;
    }

    /// <summary>Forgets the connection, so that the next request opens a clean one.</summary>
    public void Reconnect() => DropClient();

    /// <summary>Reaches the server as <paramref name="reach"/> says until the check ends, on a new connection.</summary>
    public void SetReach(Reach reach)
    {
        _reach = reach;
        DropClient();
    }

    private void ReachAsTheRun()
    {
        if (!_reach.Equals(Reach.Run))
        {
            _reach = Reach.Run;
            DropClient();
        }
    }

    /// <summary>
    /// Sends every request from now on with <paramref name="credential"/> (a Credential
    /// structure) too, on a new connection that the next check does not inherit.
    /// </summary>
    public void WithCredential(Item credential)
    {
        DropClient();
        Client c = Client();
        try
        {
            c.AddCredential(credential);
        }
        catch (KmipException e)
        {
            throw FailFrom("Credential", e);
        }
    }

    /// <summary>
    /// Sends one request and settles its result: the response if the server
    /// did it; else a <see cref="Fail"/> with <paramref name="step"/> naming the request.
    /// </summary>
    public TResponse Go<TResponse>(string step, Request<TResponse> request) where TResponse : Response =>
        Go(step, request, null);

    /// <summary>The same, with what <paramref name="call"/> adds to the request (may be null).</summary>
    public TResponse Go<TResponse>(string step, Request<TResponse> request, Call? call) where TResponse : Response
    {
        Client c = Client();
        try
        {
            return c.Send(request, call);
        }
        catch (KmipException e)
        {
            throw Settle(step, e);
        }
    }

    /// <summary>
    /// Sends one request and gives the payload of the response as the server
    /// sent it, unread (Client.SendRaw).
    /// </summary>
    public Item GoRaw(string step, Request request, Call? call = null)
    {
        Client c = Client();
        try
        {
            return c.SendRaw(request, call);
        }
        catch (KmipException e)
        {
            throw Settle(step, e);
        }
    }

    private Fail Settle(string step, KmipException e) => FailFrom(step, Keep(e));

    /// <summary>
    /// What a failed call means, for the checks that talk to the client
    /// themselves (batches). It does not drop the connection:
    /// <see cref="Keep"/> does, after a failure of the transport.
    /// </summary>
    public static Fail FailFrom(string step, KmipException e) => new(Outcome.Of(step, e));

    /// <summary>Fails the check with <paramref name="what"/> unless <paramref name="condition"/> holds.</summary>
    public static void Ensure(bool condition, string what)
    {
        if (!condition)
        {
            throw Fail.Wrong(what);
        }
    }

    /// <summary>The same, building the message only when it is needed.</summary>
    public static void Ensure(bool condition, Func<string> what)
    {
        if (!condition)
        {
            throw Fail.Wrong(what());
        }
    }

    /// <summary>A name no other object of this run has: kmipkit-interop-PID-21TTLVTLS-N.</summary>
    public string Name()
    {
        string label = _config.Label().Replace(" ", "", StringComparison.Ordinal)
            .Replace("/", "", StringComparison.Ordinal).Replace(".", "", StringComparison.Ordinal);
        _counter++;
        return $"kmipkit-interop-{Environment.ProcessId}-{label}-{_counter}";
    }

    /// <summary>Remembers an object to destroy when the check ends.</summary>
    public void Track(string? id)
    {
        if (id is not null)
        {
            _created.Add(id);
        }
    }

    /// <summary>The same for an identifier of a response.</summary>
    public void Track(Id? id)
    {
        if (id?.Text is not null)
        {
            _created.Add(id.Text);
        }
    }

    /// <summary>
    /// Remembers a user, a group or a credential to remove when the check ends.
    /// </summary>
    public void TrackSystem(string? id)
    {
        if (id is not null)
        {
            _system.Add(id);
        }
    }

    /// <summary>Adds a fact to the record of the running check.</summary>
    public void Note(string note) => _notes.Add(note);

    private void CleanUp()
    {
        List<string> objects = _created;
        _created = new List<string>();
        List<string> accounts = _system;
        _system = new List<string>();
        if (objects.Count == 0 && accounts.Count == 0)
        {
            return;
        }
        if (_client is null)
        {
            try
            {
                _client = _config.Connect(_way, Reach.Run);
            }
            catch (KmipException)
            {
                _client = null;
                _leftBehind.AddRange(objects);
                _leftBehind.AddRange(accounts);
                return;
            }
        }
        if (!DestroyAll(_client, objects, _leftBehind))
        {
            _leftBehind.AddRange(accounts);
            DropClient();
            return;
        }
        for (int i = accounts.Count - 1; i >= 0; i--)
        {
            if (!RemoveAccount(accounts[i]))
            {
                _leftBehind.Add(accounts[i]);
            }
        }
    }

    /// <summary>
    /// Destroys what a check made in the server of <paramref name="client"/>, the last one first
    /// and whatever state it is in, and adds to <paramref name="left"/> what it still has; false
    /// if the connection was lost before the end.
    /// </summary>
    internal static bool DestroyAll(Client client, List<string> made, List<string> left)
    {
        Item reason = Item.Structure(Tag.RevocationReason,
            Item.Enumeration(Tag.RevocationReasonCode, RevocationReasonCode.CessationOfOperation));
        for (int i = made.Count - 1; i >= 0; i--)
        {
            string id = made[i];
            try
            {
                client.Revoke(new RevokeRequest().WithUniqueIdentifier(id).WithRevocationReason(reason));
            }
            catch (KmipException)
            {
                // Not active, or gone already.
            }
            try
            {
                Destroy(client, id);
            }
            catch (KmipException e) when (e.Kind == ErrorKind.Server)
            {
                // Destroyed already, with its key pair or by the check, or
                // refused and still there. Some servers still answer for
                // the record of what they destroyed.
                if (!IsNotThere(e) && Exists(client, id))
                {
                    left.Add(id);
                }
            }
            catch (KmipException)
            {
                // Nor were the ones before it destroyed.
                left.AddRange(made.GetRange(0, i + 1));
                return false;
            }
        }
        return true;
    }

    /// <summary>Destroy; an archived object is not destroyed until it is recovered.</summary>
    private static void Destroy(Client client, string id)
    {
        try
        {
            client.Destroy(new DestroyRequest().WithUniqueIdentifier(id));
        }
        catch (KmipException refused) when (refused.Kind == ErrorKind.Server)
        {
            try
            {
                client.Recover(new RecoverRequest().WithUniqueIdentifier(id));
            }
            catch (KmipException)
            {
                throw refused;
            }
            client.Destroy(new DestroyRequest().WithUniqueIdentifier(id));
        }
    }

    /// <summary>Whether a server says with this error that it does not have the object.</summary>
    private static bool IsNotThere(KmipException error) => error.Kind == ErrorKind.Server
        && error.ResultReason is ResultReason.ItemNotFound or ResultReason.ObjectNotFound or ResultReason.ObjectDestroyed;

    /// <summary>
    /// Whether the server still has an object it did not destroy: it answers for
    /// it with a State other than the destroyed ones, or does not say that it has
    /// it no more.
    /// </summary>
    private static bool Exists(Client client, string id)
    {
        try
        {
            GetAttributesResponse answer = client.GetAttributes(new GetAttributesRequest().WithUniqueIdentifier(id)
                .WithAttributeReferences(new[] { Kit.MakeReference(Tag.State) }));
            uint? state = answer.Attributes?.Items.FirstOrDefault(item => item.Tag == Tag.State)?.EnumerationValue;
            return state is not (State.Destroyed or State.DestroyedCompromised);
        }
        catch (KmipException e)
        {
            return !IsNotThere(e);
        }
    }

    private bool RemoveAccount(string id)
    {
        if (_client is null)
        {
            return false;
        }
        try
        {
            _client.Destroy(new DestroyRequest().WithUniqueIdentifier(id));
            return true;
        }
        catch (KmipException)
        {
            // Obliterate may do it.
        }
        try
        {
            _client.Obliterate(new ObliterateRequest().WithUniqueIdentifier(id));
            return true;
        }
        catch (KmipException)
        {
            return false;
        }
    }

    private Outcome Attempt(Body body)
    {
        try
        {
            return AttemptOnce(body);
        }
        finally
        {
            ReachAsTheRun();
        }
    }

    private Outcome AttemptOnce(Body body)
    {
        try
        {
            body(this);
            return Outcome.Pass();
        }
        catch (Fail f)
        {
            return f.Outcome;
        }
        catch (KmipException e)
        {
            if (Outcome.IsTransportFailure(e.Kind))
            {
                DropClient();
            }
            return Outcome.Of("a call of the check", e);
        }
        catch (IOException e)
        {
            return Outcome.Wrong($"a file of this program: {e.Message}");
        }
        catch (Exception e)
        {
            return Outcome.Wrong($"the check stopped on {e}");
        }
    }

    /// <summary>
    /// Runs one check and records its outcome; whatever it created is
    /// destroyed afterwards.
    /// </summary>
    public void Check(Area area, string row, string variant, string sent, Body body) =>
        CheckIf(area, row, variant, sent, [], body);

    /// <summary>
    /// A check that cannot be done without some <paramref name="needs"/>, each an option of
    /// the run (--to-host) or an operation of the server (Re-key). If one is not there it
    /// is not run, and the record says which.
    /// </summary>
    public void CheckIf(Area area, string row, string variant, string sent, IReadOnlyList<string> needs, Body body)
    {
        _ran = Options.Asks(area, row);
        if (!_ran)
        {
            return;
        }
        if (Lacks(needs) is string why)
        {
            NotRun(area, row, variant, sent, why);
            return;
        }
        _notes = new List<string>();
        int left = _leftBehind.Count;
        Outcome result = Attempt(body);
        // What the standard does not have in this version, no option adds; nor what the
        // server lacks. Nor what was left other than it was: a second time would take it
        // for what there was.
        if (!result.IsPass && result.Counts && _leftBehind.Count == left)
        {
            CleanUp();
            _notes = new List<string>();
            _way = Way.Flexible;
            DropClient();
            Outcome flexible = Attempt(body);
            if (flexible.IsPass)
            {
                result = Outcome.Flexible(result);
            }
            else
            {
                if (!flexible.Equals(result))
                {
                    Note($"the standard way: {result.Text}");
                }
                result = flexible;
            }
            CleanUp();
            _way = Way.Standard;
            DropClient();
        }
        if (Options.Option("verbose") is not null || !result.IsPass)
        {
            Console.WriteLine($"[{_config.Label()}] {row} / {variant}: {result.Text}");
            Console.Out.Flush();
        }
        _records.Add(new Record(area, row, variant, sent, _config, result, _notes));
        _notes = new List<string>();
        CleanUp();
    }

    /// <summary>Records that a check was not run, and why.</summary>
    public void NotRun(Area area, string row, string variant, string sent, string why)
    {
        _ran = Options.Asks(area, row);
        if (!_ran)
        {
            return;
        }
        Outcome result = Outcome.NotRun(why);
        Console.WriteLine($"[{_config.Label()}] {row} / {variant}: {result.Text}");
        _records.Add(new Record(area, row, variant, sent, _config, result, []));
    }

    /// <summary>
    /// What is not there of what a check needs, as a sentence; null if nothing is. The
    /// options first, since whoever runs this can give them.
    /// </summary>
    private string? Lacks(IReadOnlyList<string> needs)
    {
        List<string> options = needs.Where(need => need.StartsWith("--", StringComparison.Ordinal)
            && Options.Option(need[2..]) is null).ToList();
        if (options.Count > 0)
        {
            return $"needs {string.Join(" and ", options)}";
        }
        List<string> operations = needs.Where(need => !need.StartsWith("--", StringComparison.Ordinal)).ToList();
        if (operations.Count == 0 || ListedOperations() is not { Count: > 0 } listed)
        {
            return null;
        }
        List<string> missing = operations.Except(listed).ToList();
        return missing.Count == 0 ? null : $"the server has no {string.Join(", no ", missing)}, as Query says";
    }

    /// <summary>
    /// The operations of Query, by their names in KMIP; none if the server does not say,
    /// and then everything is tried.
    /// </summary>
    private List<string> ListedOperations()
    {
        if (_operations is null)
        {
            _operations = new List<string>();
            try
            {
                using Client client = AnotherClient(Way.Flexible);
                QueryResponse answer = client.Query(
                    new QueryRequest().WithQueryFunctions([QueryFunction.QueryOperations]));
                _operations.AddRange((answer.Operations ?? []).Select(one => Kit.EnumName(Tag.Operation, one)));
            }
            catch (KmipException)
            {
                // The server does not say.
            }
        }
        return _operations;
    }

    /// <summary>
    /// Records, for another row, the outcome the last check had: one exchange
    /// can be the evidence for two tables.
    /// </summary>
    public void Also(Area area, string row)
    {
        if (!_ran || _records.Count == 0 || !Options.AsksRow(area, row))
        {
            return;
        }
        Record last = _records[_records.Count - 1];
        _records.Add(new Record(area, row, last.Variant, last.Sent, last.Config, last.Outcome, last.Notes));
    }

    /// <summary>Closes the connection.</summary>
    public void Dispose() => DropClient();
}
