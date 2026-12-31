#nullable enable

using System;
using System.Collections.Generic;
using System.Security.Cryptography;
using System.Threading;
using System.Threading.Tasks;

namespace KmipKit.Agility;

/// <summary>A request of a task, for the program to send. From 1.6.0 on.</summary>
/// <param name="Request">The request; it may have a plaintext: do not log it.</param>
/// <param name="Ephemeral">
/// Whether its batch item says <i>Ephemeral</i> (<see cref="Batch.Ephemeral"/>), so that the server does not return the
/// data.
/// </param>
/// <param name="SendOnce">
/// Whether not to send it again if its answer is lost: every one that is not a read. From 2.0.0 on.
/// </param>
public sealed record Step(Request Request, bool Ephemeral, bool SendOnce);

/// <summary>
/// A task that asks for its requests, and sends none (docs/agility.md, "A task a request at a time"): the library says each
/// one and what the answers mean, and the program sends it as it wants, with a client, in a queue of its own, or the next
/// one tomorrow. <see cref="Guard.RotateSteps"/> and the other methods with that ending begin one. From 1.6.0 on.
/// <para>
/// Until <see cref="Next"/> gives none: send what it gave, and give its answer (<see cref="Answer(Item)"/>), or why there is
/// none (<see cref="Fail"/>). Then <see cref="Result"/> is what the task gives. One thread at a time uses it.
/// </para>
/// <para>
/// <b>Give it every failure</b>: once the server made a key it does not end the task, and the new key is told. One that is
/// not run to its end has to be disposed of.
/// </para>
/// </summary>
/// <typeparam name="T">What the task gives.</typeparam>
public sealed class Steps<T> : IDisposable
{
    private readonly CancellationTokenSource stop = new();
    private readonly Task<T> task;
    private readonly List<Steps.Answer> given = [];
    private IReadOnlyList<Step> asked = [];

    /// <summary>Who waits for the answers; null if there is no request.</summary>
    private TaskCompletionSource<List<Steps.Answer>>? told;

    /// <summary>Ends when the task asks.</summary>
    private TaskCompletionSource turn = new();

    /// <summary>Whether the program has the requests, and owes their answers.</summary>
    private bool handed;

    /// <summary>The task that <paramref name="begin"/> begins, of a client of KMIP <paramref name="version"/>.</summary>
    internal Steps(KmipVersion version, Func<Steps.Sender, Task<T>> begin) =>
        task = begin(new Steps.Sender(version, null!, null!, null!, stop.Token) { Ask = Ask });

    private Task<List<Steps.Answer>> Ask(IReadOnlyList<Step> steps)
    {
        asked = steps;
        told = new();
        Task<List<Steps.Answer>> answers = told.Task;
        turn.SetResult();
        return answers;
    }

    /// <summary>
    /// What to send now, once the last was answered. One step: send its request alone (<see cref="Client.SendRaw"/>), and
    /// give its answer. Several: send them in one message, a <see cref="Batch"/>, since one names the output of another, and
    /// give the answer of each in order, or one failure for all. None if the task ended.
    /// </summary>
    /// <exception cref="InvalidOperationException">
    /// There are not as many answers as requests: those given are dropped, and nothing else changes.
    /// </exception>
    public IReadOnlyList<Step> Next()
    {
        if (handed)
        {
            if (given.Count != asked.Count && (given.Count != 1 || given[0].Failure is null))
            {
                Drop();
                throw new InvalidOperationException("as many answers have to be given as requests were to be sent");
            }
            List<Steps.Answer> answers = [.. given];
            given.Clear();
            Take().SetResult(answers);
        }
        // Not a wait for a server: until the library has said what comes next.
        Task.WhenAny(turn.Task, task).Wait();
        handed = told is not null;
        return asked;
    }

    /// <summary>
    /// Gives the answer of a request that was sent alone: its <i>Response Payload</i>, as <see cref="Client.SendRaw"/> gives
    /// it.
    /// </summary>
    public void Answer(Item payload)
    {
        ArgumentNullException.ThrowIfNull(payload);
        Give(new(payload.Encode(Encoding.Ttlv), null));
    }

    /// <summary>Gives the answer of a <i>Decrypt</i> of a batch.</summary>
    public void Answer(DecryptResponse response)
    {
        ArgumentNullException.ThrowIfNull(response);
        Give(new(Steps.Payload(response), null));
    }

    /// <summary>Gives the answer of an <i>Encrypt</i> of a batch.</summary>
    public void Answer(EncryptResponse response)
    {
        ArgumentNullException.ThrowIfNull(response);
        Give(new(Steps.Payload(response), null));
    }

    /// <summary>
    /// Says why a request has no answer or, given alone, why none of the message has: what was thrown. The task may end with
    /// it.
    /// </summary>
    public void Fail(Exception why)
    {
        ArgumentNullException.ThrowIfNull(why);
        Give(new(null, why));
    }

    private void Give(Steps.Answer answer)
    {
        if (!handed)
        {
            throw new InvalidOperationException("there is no request to answer: Next gives it");
        }
        given.Add(answer);
    }

    private void Drop()
    {
        given.ForEach(answer => CryptographicOperations.ZeroMemory(answer.Payload));
        given.Clear();
    }

    /// <summary>Who waits for the answers, with everything ready for the task to ask again.</summary>
    private TaskCompletionSource<List<Steps.Answer>> Take()
    {
        TaskCompletionSource<List<Steps.Answer>> waits = told!;
        (told, asked, handed, turn) = (null, [], false, new());
        return waits;
    }

    /// <summary>
    /// What the task gave, once <see cref="Next"/> gave none: what the method of the same name without <c>Steps</c> returns,
    /// or throws.
    /// </summary>
    /// <exception cref="InvalidOperationException">The task has not ended.</exception>
    public T Result() => task.IsCompleted
        ? task.GetAwaiter().GetResult()
        : throw new InvalidOperationException("the task has not ended: Next gives its next request");

    /// <summary>
    /// Ends the task, which asks for nothing more; nothing if it ended. If the server had made a key or a certificate
    /// <see cref="Result"/> gives it, with what was left to do in its problems; otherwise it throws an
    /// <see cref="OperationCanceledException"/>.
    /// </summary>
    public void Dispose()
    {
        if (!task.IsCompleted)
        {
            stop.Cancel();
            if (told is not null)
            {
                Drop();
                Take().SetException(new OperationCanceledException("the task was closed", stop.Token));
            }
            Task.WhenAny(task).Wait();
        }
        stop.Dispose();
    }
}
