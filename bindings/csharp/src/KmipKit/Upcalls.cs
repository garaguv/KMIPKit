#nullable enable

using System;
using System.Collections.Concurrent;
using System.IO;
using System.Linq;
using System.Net.Sockets;
using System.Runtime.CompilerServices;
using System.Runtime.InteropServices;
using System.Security.Cryptography;
using System.Threading;
using System.Threading.Tasks;
using KmipKit.Spec;

namespace KmipKit;

/// <summary>
/// Unmanaged-to-managed callback trampolines (<see cref="UnmanagedCallersOnlyAttribute"/>)
/// and handle table for traces, request hooks, custom transports, async completions, server handlers,
/// probe progress, and native logs. No managed exception ever crosses back into C.
/// </summary>
/// <remarks>
/// What is registered is kept alive by the table, but for what a <see cref="Registration"/> gives it.
/// </remarks>
internal static unsafe class Upcalls
{
    private static readonly ConcurrentDictionary<nint, object> Targets = new();
    private static long _nextId;
    private static readonly ThreadLocal<int> PoolDepth = new();

    /// <summary>Whether the library may still call <paramref name="target"/>: for the tests.</summary>
    internal static bool IsRegistered(object target) => Targets.Keys.Any(user => Get(user) == target);

    /// <summary>
    /// Whether this thread is in a function that an asynchronous pool calls, on its own thread or, its request hook,
    /// on that of a <see cref="AsyncPool.ValidateRequest"/>; or in a log sink, which does not know its thread.
    /// </summary>
    internal static bool MayBeOnAPoolThread => PoolDepth.Value > 0;

    /// <summary>The number <paramref name="target"/> is found by; 0, which is nobody's, for null.</summary>
    internal static nint Register(object? target)
    {
        if (target is null)
        {
            return 0;
        }
        nint id = (nint)Interlocked.Increment(ref _nextId);
        Targets[id] = target;
        return id;
    }

    internal static void Unregister(nint user)
    {
        if (user != 0)
        {
            Targets.TryRemove(user, out _);
        }
    }

    internal static object? Get(nint user) =>
        user != 0 && Targets.TryGetValue(user, out var found) ? Target(found) : null;

    /// <summary>As <see cref="Get"/>, and it is not found again.</summary>
    private static object? Take(nint user) =>
        user != 0 && Targets.TryRemove(user, out var found) ? Target(found) : null;

    private static object? Target(object found) => found is WeakReference weak ? weak.Target : found;

    /// <summary>Runs <paramref name="action"/>; <paramref name="pool"/>: see <see cref="MayBeOnAPoolThread"/>.</summary>
    internal static void Guarded(Action action, bool pool = false)
    {
        int more = pool ? 1 : 0;
        PoolDepth.Value += more;
        try
        {
            action();
        }
        catch
        {
            // Never allow a managed exception to unwind into C.
        }
        finally
        {
            PoolDepth.Value -= more;
        }
    }

    // ---- Trace callback ----------------------------------------------------

    internal static nint TracePtr =>
        (nint)(delegate* unmanaged[Cdecl]<nint, nint, void>)&OnTrace;

    /// <summary><see cref="TracePtr"/> for an <see cref="AsyncPool"/>.</summary>
    internal static nint PoolTracePtr =>
        (nint)(delegate* unmanaged[Cdecl]<nint, nint, void>)&OnPoolTrace;

    [UnmanagedCallersOnly(CallConvs = [typeof(CallConvCdecl)])]
    private static void OnTrace(nint user, nint eventPtr) => Trace(user, eventPtr, pool: false);

    [UnmanagedCallersOnly(CallConvs = [typeof(CallConvCdecl)])]
    private static void OnPoolTrace(nint user, nint eventPtr) => Trace(user, eventPtr, pool: true);

    private static void Trace(nint user, nint eventPtr, bool pool)
    {
        Guarded(() =>
        {
            if (Get(user) is not Action<Event> callback || eventPtr == 0)
            {
                return;
            }
            KmipEvent e = *(KmipEvent*)eventPtr;
            var ev = new Event(
                (EventKind)e.Kind,
                NativeRead.Text(e.Text),
                NativeRead.Text(e.Message),
                e.ElapsedUs,
                NativeRead.Text(e.Host),
                e.Port,
                e.Attempt,
                e.Attempts,
                NativeRead.Text(e.Error),
                CNames.Translate(NativeRead.Text(e.Hint)))
            {
                Operation = NativeRead.Text(e.Operation),
                DurationUs = e.DurationUs,
                ErrorKind = e.ErrorKind == 0 ? null : ErrorKindExtensions.FromStatus(e.ErrorKind),
                ResultReason = NativeRead.Text(e.ResultReason),
                NothingWasSent = e.NothingWasSent != 0,
            };
            try
            {
                // The trace of a request runs as where it was made.
                if (Get(e.CallUser) is Pending { MadeIn: { } made })
                {
                    ExecutionContext.Run(made, _ => callback(ev), null);
                }
                else
                {
                    callback(ev);
                }
            }
            catch (Exception failure)
            {
                System.Diagnostics.Trace.WriteLine(
                    $"[Error] KmipKit: a trace failed; the call goes on: {OnOneLine(failure)}");
            }
        }, pool);
    }

    // ---- Request hook ------------------------------------------------------

    internal static nint RequestHookPtr =>
        (nint)(delegate* unmanaged[Cdecl]<nint, nint, nuint, nint, void>)&OnRequestHook;

    /// <summary><see cref="RequestHookPtr"/> for an <see cref="AsyncPool"/>.</summary>
    internal static nint PoolRequestHookPtr =>
        (nint)(delegate* unmanaged[Cdecl]<nint, nint, nuint, nint, void>)&OnPoolRequestHook;

    [UnmanagedCallersOnly(CallConvs = [typeof(CallConvCdecl)])]
    private static void OnRequestHook(nint user, nint messagePtr, nuint len, nint verdict) =>
        AskHook(user, messagePtr, len, verdict, pool: false);

    [UnmanagedCallersOnly(CallConvs = [typeof(CallConvCdecl)])]
    private static void OnPoolRequestHook(nint user, nint messagePtr, nuint len, nint verdict) =>
        AskHook(user, messagePtr, len, verdict, pool: true);

    private static void AskHook(nint user, nint messagePtr, nuint len, nint verdict, bool pool)
    {
        Guarded(() =>
        {
            bool judged = false;
            try
            {
                Judge(user, messagePtr, len, verdict);
                judged = true;
            }
            catch (Exception failure)
            {
                Refuse(verdict, $"the request hook failed: {(string.IsNullOrEmpty(failure.Message) ? failure.ToString() : failure.Message)}");
                judged = true;
            }
            finally
            {
                if (!judged)
                {
                    // Saying why failed too (a Message that throws, no memory): it is refused all the same,
                    // with no reason, which needs nothing allocated. A request is never sent by a failure.
                    Native.kmip_verdict_refuse(verdict, 0, 0);
                }
            }
        }, pool);
    }

    private static void Judge(nint user, nint messagePtr, nuint len, nint verdict)
    {
        if (Get(user) is not Func<Item, Verdict> hook)
        {
            Refuse(verdict, "the request hook is no longer registered");
            return;
        }
        byte[] bytes = new byte[checked((int)len)];
        Verdict? said;
        try
        {
            new ReadOnlySpan<byte>((void*)messagePtr, bytes.Length).CopyTo(bytes);
            said = hook(Item.Decode(Encoding.Ttlv, bytes));
        }
        finally
        {
            CryptographicOperations.ZeroMemory(bytes);
        }
        if (said is null)
        {
            Refuse(verdict, "the request hook returned null, not a Verdict");
        }
        else if (said.Reason is not null)
        {
            Refuse(verdict, said.Reason);
        }
        else if (said.Message is not null)
        {
            byte[] filled = said.Message.Encode(Encoding.Ttlv);
            try
            {
                using var arena = new MarshalArena();
                var message = arena.WriteBytes(filled);
                nint errPtr = arena.AllocPointer();
                KmipException.Check(Native.kmip_verdict_fill(verdict, message.Data, message.Len, errPtr), errPtr);
            }
            finally
            {
                CryptographicOperations.ZeroMemory(filled);
            }
        }
    }

    private static void Refuse(nint verdict, string reason)
    {
        using var arena = new MarshalArena();
        Native.kmip_verdict_refuse(verdict, arena.WriteMessage(reason), 0);
    }

    // ---- Custom transport callbacks ----------------------------------------

    internal static nint TransportExchangePtr =>
        (nint)(delegate* unmanaged[Cdecl]<nint, nint, nuint, nint, void>)&OnTransportExchange;

    internal static nint TransportClosePtr =>
        (nint)(delegate* unmanaged[Cdecl]<nint, void>)&OnTransportClose;

    [UnmanagedCallersOnly(CallConvs = [typeof(CallConvCdecl)])]
    private static void OnTransportExchange(nint user, nint requestPtr, nuint len, nint reply)
    {
        Guarded(() =>
        {
            if (Get(user) is not ITransport transport)
            {
                FailReply(reply, "transport is no longer registered");
                return;
            }
            int byteLen = checked((int)len);
            byte[] request = new byte[byteLen];
            if (byteLen > 0)
            {
                new ReadOnlySpan<byte>((void*)requestPtr, byteLen).CopyTo(request);
            }
            byte[]? answer;
            try
            {
                answer = transport.Exchange(request);
                if (answer is null)
                {
                    FailReply(reply, "ITransport.Exchange returned null");
                    return;
                }
            }
            catch (Exception ex)
            {
                FailReply(reply, ex);
                return;
            }
            finally
            {
                CryptographicOperations.ZeroMemory(request);
            }
            using var arena = new MarshalArena();
            var raw = arena.WriteBytes(answer);
            Native.kmip_reply_set(reply, raw.Data, raw.Len);
        });
    }

    internal static nint TransportLimitPtr =>
        (nint)(delegate* unmanaged[Cdecl]<nint, long, byte>)&OnTransportLimit;

    internal static nint TransportReceivePtr =>
        (nint)(delegate* unmanaged[Cdecl]<nint, nint, void>)&OnTransportReceive;

    internal static nint TransportReplyPtr =>
        (nint)(delegate* unmanaged[Cdecl]<nint, nint, nuint, nint, void>)&OnTransportReply;

    [UnmanagedCallersOnly(CallConvs = [typeof(CallConvCdecl)])]
    private static byte OnTransportLimit(nint user, long milliseconds)
    {
        bool can = false;
        Guarded(() => can = Get(user) is ITransport transport
            && transport.LimitNextExchange(TimeSpan.FromMilliseconds(milliseconds)));
        return can ? (byte)1 : (byte)0;
    }

    [UnmanagedCallersOnly(CallConvs = [typeof(CallConvCdecl)])]
    private static void OnTransportReceive(nint user, nint reply)
    {
        Guarded(() =>
        {
            byte[]? request;
            try
            {
                request = ((IResponder)Get(user)!).Receive();
            }
            catch (Exception ex)
            {
                FailReply(reply, ex);
                return;
            }
            if (request is not null)
            {
                using var arena = new MarshalArena();
                var raw = arena.WriteBytes(request);
                Native.kmip_reply_set(reply, raw.Data, raw.Len);
            }
        });
    }

    [UnmanagedCallersOnly(CallConvs = [typeof(CallConvCdecl)])]
    private static void OnTransportReply(nint user, nint responsePtr, nuint len, nint failure)
    {
        Guarded(() =>
        {
            byte[] response = new ReadOnlySpan<byte>((void*)responsePtr, checked((int)len)).ToArray();
            try
            {
                ((IResponder)Get(user)!).Reply(response);
            }
            catch (Exception ex)
            {
                FailReply(failure, ex);
            }
            finally
            {
                CryptographicOperations.ZeroMemory(response);
            }
        });
    }

    internal static nint TransportTlsDetailsPtr =>
        (nint)(delegate* unmanaged[Cdecl]<nint, nint, void>)&OnTransportTlsDetails;

    [UnmanagedCallersOnly(CallConvs = [typeof(CallConvCdecl)])]
    private static void OnTransportTlsDetails(nint user, nint details)
    {
        Guarded(() => TlsDetails.Give((Get(user) as ITransport)?.TlsDetails, details));
    }

    /// <summary>Whether what a transport threw says that nothing was sent, and the library can be told.</summary>
    private static bool SentNothing(Exception failure) =>
        failure is KmipException { Kind: ErrorKind.Configuration };

    private static void FailReply(nint reply, Exception failure)
    {
        using var arena = new MarshalArena();
        nint reason = arena.WriteMessage(ReasonOf(failure));
        if (SentNothing(failure))
        {
            Native.kmip_reply_fail_unsent(reply, reason);
        }
        else
        {
            Native.kmip_reply_fail_with(reply, StatusOf(failure), reason);
        }
    }

    private static string ReasonOf(Exception failure) =>
        string.IsNullOrEmpty(failure.Message) ? failure.ToString() : failure.Message;

    /// <summary>The kind of failure that what a transport threw says, for the library.</summary>
    private static uint StatusOf(Exception? failure) =>
        (uint)((failure as KmipException)?.Kind ?? (IsTimeout(failure) ? ErrorKind.Timeout : ErrorKind.Connection));

    /// <summary>Whether it is a time-out of .NET, or what a stream or an HttpClient throws for one.</summary>
    private static bool IsTimeout(Exception? failure) =>
        failure is TimeoutException or SocketException { SocketErrorCode: SocketError.TimedOut }
        || (failure is IOException or OperationCanceledException && IsTimeout(failure.InnerException));

    private static void FailReply(nint reply, string reason)
    {
        using var arena = new MarshalArena();
        Native.kmip_reply_fail(reply, arena.WriteMessage(reason));
    }

    [UnmanagedCallersOnly(CallConvs = [typeof(CallConvCdecl)])]
    private static void OnTransportClose(nint user)
    {
        Guarded(() =>
        {
            // A transport of the program, or a client that another library is done with.
            if (Take(user) is IDisposable closed)
            {
                closed.Dispose();
            }
        });
    }

    // ---- Asynchronous transport callbacks ----------------------------------

    internal static nint AsyncTransportExchangePtr =>
        (nint)(delegate* unmanaged[Cdecl]<nint, nint, nuint, nint, void>)&OnAsyncTransportExchange;

    internal static nint AsyncTransportClosePtr =>
        (nint)(delegate* unmanaged[Cdecl]<nint, void>)&OnAsyncTransportClose;

    [UnmanagedCallersOnly(CallConvs = [typeof(CallConvCdecl)])]
    private static void OnAsyncTransportExchange(nint user, nint requestPtr, nuint len, nint reply)
    {
        Guarded(() =>
        {
            var answer = new Answer(reply);
            try
            {
                if (Get(user) is not Carrier carrier)
                {
                    answer.Fail("transport is no longer registered");
                    return;
                }
                // The bytes live only until this returns.
                answer.Message = new ReadOnlySpan<byte>((void*)requestPtr, checked((int)len)).ToArray();
                carrier.Answer = answer;
                Task<byte[]>? exchange = carrier.Exchange(answer);
                if (exchange is null)
                {
                    answer.Fail("IAsyncTransport.ExchangeAsync returned null: it returns the task of the response");
                }
                else
                {
                    exchange.ContinueWith(
                        answer.Give, CancellationToken.None, TaskContinuationOptions.ExecuteSynchronously, TaskScheduler.Default);
                }
            }
            catch (Exception failure)
            {
                answer.Fail(failure);
            }
        }, pool: true);
    }

    [UnmanagedCallersOnly(CallConvs = [typeof(CallConvCdecl)])]
    private static void OnAsyncTransportClose(nint user) => CloseAsyncTransport(user);

    /// <summary>Closes the transport, unless it was: also one that the library refused to take.</summary>
    internal static void CloseAsyncTransport(nint user)
    {
        Guarded(() =>
        {
            if (Take(user) is Carrier carrier)
            {
                try
                {
                    carrier.Transport.Dispose();
                }
                finally
                {
                    // Nobody waits any more for one that ran out of time, and its task may never end.
                    carrier.Answer?.Fail("the transport is closed");
                }
            }
        }, pool: true);
    }

    internal static nint AsyncTransportTlsDetailsPtr =>
        (nint)(delegate* unmanaged[Cdecl]<nint, nint, void>)&OnAsyncTransportTlsDetails;

    internal static nint AsyncTransportLimitPtr =>
        (nint)(delegate* unmanaged[Cdecl]<nint, long, void>)&OnAsyncTransportLimit;

    [UnmanagedCallersOnly(CallConvs = [typeof(CallConvCdecl)])]
    private static void OnAsyncTransportTlsDetails(nint user, nint details)
    {
        Guarded(() => TlsDetails.Give((Get(user) as Carrier)?.Transport.TlsDetails, details), pool: true);
    }

    [UnmanagedCallersOnly(CallConvs = [typeof(CallConvCdecl)])]
    private static void OnAsyncTransportLimit(nint user, long milliseconds)
    {
        Guarded(
            () => (Get(user) as Carrier)?.Transport.LimitNextExchange(TimeSpan.FromMilliseconds(milliseconds)),
            pool: true);
    }

    /// <summary>An <see cref="IAsyncTransport"/> of the program, and the exchange it is in.</summary>
    internal sealed class Carrier(IAsyncTransport transport)
    {
        /// <summary>The exchange the code that runs is of: it goes with it after each <c>await</c>.</summary>
        private static readonly AsyncLocal<Answer?> Here = new();

        private volatile Answer? _answer;

        internal IAsyncTransport Transport { get; } = transport;

        internal Answer? Answer
        {
            get => _answer;
            set => _answer = value;
        }

        /// <summary>Whether this is in the exchange the transport is in, which closing the pool waits for.</summary>
        internal bool IsExchangingHere => Here.Value is { IsWaiting: true } here && here == _answer;

        internal Task<byte[]>? Exchange(Answer answer)
        {
            Here.Value = answer;
            try
            {
                return Transport.ExchangeAsync(answer.Message);
            }
            finally
            {
                Here.Value = null;
            }
        }
    }

    /// <summary>Where the answer to one exchange is given to the library, once: what comes after is dropped.</summary>
    internal sealed class Answer(nint reply)
    {
        private nint _reply = reply;

        internal bool IsWaiting => Volatile.Read(ref _reply) != 0;

        /// <summary>
        /// The whole request message, key material included: erased when the exchange ends, however it ends. What the
        /// transport copied from it is the transport's.
        /// </summary>
        internal byte[] Message { get; set; } = [];

        /// <summary>What the task of an exchange ended with.</summary>
        internal void Give(Task<byte[]> ended)
        {
            if (ended.IsCompletedSuccessfully)
            {
                Give(ended.Result, () => "the task of IAsyncTransport.ExchangeAsync gave null: it gives the response "
                    + "message, or fails to say there is none");
            }
            else
            {
                Fail(ended.Exception?.InnerException ?? new TaskCanceledException(ended));
            }
        }

        internal void Fail(Exception failure) => Give(null, () => ReasonOf(failure), failure);

        internal void Fail(string reason) => Give(null, () => reason);

        private void Give(byte[]? response, Func<string> reason, Exception? failure = null)
        {
            nint waiting = Interlocked.Exchange(ref _reply, 0);
            if (waiting == 0)
            {
                return;
            }
            bool given = false;
            try
            {
                using var arena = new MarshalArena();
                if (response is not null)
                {
                    KmipBytes bytes = arena.WriteBytes(response);
                    given = true;
                    Native.kmip_async_reply_set(waiting, bytes.Data, bytes.Len);
                }
                else
                {
                    nint text = arena.WriteMessage(reason());
                    given = true;
                    if (failure is not null && SentNothing(failure))
                    {
                        Native.kmip_async_reply_fail_unsent(waiting, text);
                    }
                    else
                    {
                        Native.kmip_async_reply_fail_with(waiting, StatusOf(failure), text);
                    }
                }
            }
            catch when (!given)
            {
                // Saying why failed too (a Message that throws, no memory): it has failed all the same.
                Native.kmip_async_reply_fail(waiting, 0);
            }
            finally
            {
                CryptographicOperations.ZeroMemory(Message);
            }
        }
    }

    // ---- Async completion callbacks ----------------------------------------

    /// <summary>What ends a request, or a batch: the answer is a response, a payload, the results...</summary>
    internal delegate void CompletionHandler(uint status, nint response, nint error);

    /// <summary>
    /// A request of an asynchronous pool, until it is answered; <paramref name="MadeIn"/> is what was current where it
    /// was made (the activity), or null if the pool has no trace.
    /// </summary>
    internal sealed record Pending(CompletionHandler Answered, ExecutionContext? MadeIn);

    internal static nint CompletionPtr =>
        (nint)(delegate* unmanaged[Cdecl]<nint, uint, nint, nint, void>)&OnCompletion;

    [UnmanagedCallersOnly(CallConvs = [typeof(CallConvCdecl)])]
    private static void OnCompletion(nint user, uint status, nint response, nint error)
    {
        Guarded(() =>
        {
            if (Take(user) is Pending request)
            {
                request.Answered(status, response, error);
            }
        }, pool: true);
    }

    // ---- Server-to-client handler callbacks --------------------------------

    internal const string UnexpectedHandlerFailure = "the client failed to handle the request";

    internal static nint OnPutPtr =>
        (nint)(delegate* unmanaged[Cdecl]<nint, nint, nint, uint>)&OnPut;

    internal static nint OnNotifyPtr =>
        (nint)(delegate* unmanaged[Cdecl]<nint, nint, nint, uint>)&OnNotify;

    internal static nint OnQueryPtr =>
        (nint)(delegate* unmanaged[Cdecl]<nint, nint, uint, nint, nint, uint>)&OnQuery;

    internal static nint OnDiscoverVersionsPtr =>
        (nint)(delegate* unmanaged[Cdecl]<nint, nint, uint, nint, nint, uint>)&OnDiscoverVersions;

    internal static nint OnSetEndpointRolePtr =>
        (nint)(delegate* unmanaged[Cdecl]<nint, nint, uint, nint, nint, uint>)&OnSetEndpointRole;

    internal static nint OnMessagePtr =>
        (nint)(delegate* unmanaged[Cdecl]<nint, uint, void>)&OnMessage;

    internal static nint OnMessageExtensionsPtr =>
        (nint)(delegate* unmanaged[Cdecl]<nint, uint, nint, uint, nint, nint, uint>)&OnMessageExtensions;

    [UnmanagedCallersOnly(CallConvs = [typeof(CallConvCdecl)])]
    private static uint OnPut(nint user, nint requestPtr, nint refusal)
    {
        uint result = ResultReason.GeneralFailure;
        Guarded(() =>
        {
            if (Get(user) is not HandlerState state || state.Handler.PutHandler is null)
            {
                result = ResultReason.OperationNotSupported;
                return;
            }
            try
            {
                state.Handler.PutHandler(PutRequest.FromNative(requestPtr));
                result = 0;
            }
            catch (KmipRefusal r)
            {
                SetRefusal(refusal, r.Message);
                result = r.Reason;
            }
            catch (Exception failure)
            {
                result = Unexpected(refusal, failure);
            }
        });
        return result;
    }

    [UnmanagedCallersOnly(CallConvs = [typeof(CallConvCdecl)])]
    private static uint OnNotify(nint user, nint requestPtr, nint refusal)
    {
        uint result = ResultReason.GeneralFailure;
        Guarded(() =>
        {
            if (Get(user) is not HandlerState state || state.Handler.NotifyHandler is null)
            {
                result = ResultReason.OperationNotSupported;
                return;
            }
            try
            {
                state.Handler.NotifyHandler(NotifyRequest.FromNative(requestPtr));
                result = 0;
            }
            catch (KmipRefusal r)
            {
                SetRefusal(refusal, r.Message);
                result = r.Reason;
            }
            catch (Exception failure)
            {
                result = Unexpected(refusal, failure);
            }
        });
        return result;
    }

    [UnmanagedCallersOnly(CallConvs = [typeof(CallConvCdecl)])]
    private static uint OnQuery(nint user, nint requestPtr, uint version, nint responsePtr, nint refusal)
    {
        uint result = ResultReason.GeneralFailure;
        Guarded(() =>
        {
            if (Get(user) is not HandlerState state || state.Handler.QueryHandler is null)
            {
                result = 0;
                return;
            }
            try
            {
                var req = QueryRequest.FromNative(requestPtr);
                var current = QueryResponse.Read(responsePtr);
                var updated = state.Handler.QueryHandler(req, KmipVersionExtensions.FromNumber(version), current);
                if (updated is not null && !ReferenceEquals(updated, current))
                {
                    // Memory owned by state.QueryArena lives until the next callback or serve() ends.
                    state.ResetQueryArena();
                    updated.Write(state.QueryArena, responsePtr);
                }
                result = 0;
            }
            catch (KmipRefusal r)
            {
                SetRefusal(refusal, r.Message);
                result = r.Reason;
            }
            catch (Exception failure)
            {
                result = Unexpected(refusal, failure);
            }
        });
        return result;
    }

    [UnmanagedCallersOnly(CallConvs = [typeof(CallConvCdecl)])]
    private static uint OnDiscoverVersions(
        nint user, nint requestPtr, uint version, nint responsePtr, nint refusal)
    {
        uint result = ResultReason.GeneralFailure;
        Guarded(() =>
        {
            if (Get(user) is not HandlerState state || state.Handler.DiscoverVersionsHandler is null)
            {
                result = 0;
                return;
            }
            try
            {
                var req = DiscoverVersionsRequest.FromNative(requestPtr);
                var current = DiscoverVersionsResponse.Read(responsePtr);
                var updated = state.Handler.DiscoverVersionsHandler(
                    req, KmipVersionExtensions.FromNumber(version), current);
                if (updated is not null && !ReferenceEquals(updated, current))
                {
                    state.ResetQueryArena();
                    updated.Write(state.QueryArena, responsePtr);
                }
                result = 0;
            }
            catch (KmipRefusal r)
            {
                SetRefusal(refusal, r.Message);
                result = r.Reason;
            }
            catch (Exception failure)
            {
                result = Unexpected(refusal, failure);
            }
        });
        return result;
    }

    [UnmanagedCallersOnly(CallConvs = [typeof(CallConvCdecl)])]
    private static uint OnSetEndpointRole(
        nint user, nint requestPtr, uint version, nint responsePtr, nint refusal)
    {
        uint result = ResultReason.GeneralFailure;
        Guarded(() =>
        {
            if (Get(user) is not HandlerState state || state.Handler.SetEndpointRoleHandler is null)
            {
                result = 0;
                return;
            }
            try
            {
                var req = SetEndpointRoleRequest.FromNative(requestPtr);
                var current = SetEndpointRoleResponse.Read(responsePtr);
                var updated = state.Handler.SetEndpointRoleHandler(
                    req, KmipVersionExtensions.FromNumber(version), current);
                if (updated is not null && !ReferenceEquals(updated, current))
                {
                    state.ResetQueryArena();
                    updated.Write(state.QueryArena, responsePtr);
                }
                result = 0;
            }
            catch (KmipRefusal r)
            {
                SetRefusal(refusal, r.Message);
                result = r.Reason;
            }
            catch (Exception failure)
            {
                result = Unexpected(refusal, failure);
            }
        });
        return result;
    }

    [UnmanagedCallersOnly(CallConvs = [typeof(CallConvCdecl)])]
    private static uint OnMessageExtensions(
        nint user, uint operation, nint extensions, uint version, nint answers, nint refusal)
    {
        uint result = ResultReason.GeneralFailure;
        Guarded(() =>
        {
            if (Get(user) is not HandlerState state || state.Handler.MessageExtensionsHandler is null)
            {
                result = ResultReason.UnknownMessageExtension;
                return;
            }
            try
            {
                var given = state.Handler.MessageExtensionsHandler(
                    operation,
                    Item.FromNative(extensions).Children.Select(Types.MessageExtension.Of).ToArray(),
                    KmipVersionExtensions.FromNumber(version));
                foreach (var answer in given ?? [])
                {
                    Native.kmip_item_add(answers, answer.ToItem().ToNative());
                }
                result = 0;
            }
            catch (KmipRefusal r)
            {
                SetRefusal(refusal, r.Message);
                result = r.Reason;
            }
            catch (Exception failure)
            {
                result = Unexpected(refusal, failure);
            }
        });
        return result;
    }

    [UnmanagedCallersOnly(CallConvs = [typeof(CallConvCdecl)])]
    private static void OnMessage(nint user, uint version)
    {
        Guarded(() =>
        {
            if (Get(user) is HandlerState state)
            {
                try
                {
                    state.Handler.MessageHandler?.Invoke(KmipVersionExtensions.FromNumber(version));
                }
                catch (Exception failure)
                {
                    System.Diagnostics.Trace.WriteLine($"[Error] KmipKit: OnMessage failed: {OnOneLine(failure)}");
                }
            }
        });
    }

    /// <summary>The server learns that the handler failed, not why: that is only for the traces of this side.</summary>
    private static uint Unexpected(nint refusal, Exception failure)
    {
        SetRefusal(refusal, UnexpectedHandlerFailure);
        System.Diagnostics.Trace.WriteLine(
            $"[Error] KmipKit: a handler failed; the request is refused: {OnOneLine(failure)}");
        return ResultReason.GeneralFailure;
    }

    // As every line of the library's logs: what the server sent and an exception quotes cannot pass for another line.
    private static string OnOneLine(Exception failure) => Show.EscapeControl(failure.ToString());

    private static void SetRefusal(nint refusal, string? message)
    {
        if (refusal == 0 || string.IsNullOrEmpty(message))
        {
            return;
        }
        using var arena = new MarshalArena();
        Native.kmip_refusal_set_message(refusal, arena.WriteMessage(message));
    }

    // ---- Probe progress callback -------------------------------------------

    internal static nint ProbeProgressPtr =>
        (nint)(delegate* unmanaged[Cdecl]<nint, ulong, nint, void>)&OnProbeProgress;

    [UnmanagedCallersOnly(CallConvs = [typeof(CallConvCdecl)])]
    private static void OnProbeProgress(nint user, ulong number, nint what)
    {
        Guarded(() =>
        {
            if (Get(user) is Action<ulong, string> progress)
            {
                progress(number, NativeRead.Text(what) ?? string.Empty);
            }
        });
    }

    // ---- Log callback ------------------------------------------------------

    internal static nint LogPtr =>
        (nint)(delegate* unmanaged[Cdecl]<nint, uint, nint, nint, void>)&OnLog;

    [UnmanagedCallersOnly(CallConvs = [typeof(CallConvCdecl)])]
    private static void OnLog(nint context, uint level, nint target, nint text)
    {
        Guarded(
            () =>
            {
                // Null: it was replaced since the library began to call it.
                if (Get(context) is LogSink sink)
                {
                    Logs.Deliver(sink, level, NativeRead.Text(target), NativeRead.Text(text));
                }
            },
            pool: true);
    }
}

/// <summary>
/// A function or a transport of the program the library may call, until it is released. Only whoever has this keeps it
/// alive, not the table: one that refers to the object it was given to would keep it, and itself, for ever. It is found
/// until it is really collected: what frees the object still calls it.
/// </summary>
internal sealed class Registration(object? target)
{
    /// <summary>Only to keep it alive.</summary>
    internal object? Target { get; } = target;

    /// <summary>What the library is given; 0 for null.</summary>
    internal nint User { get; } =
        Upcalls.Register(target is null ? null : new WeakReference(target, trackResurrection: true));

    internal void Release() => Upcalls.Unregister(User);
}

internal sealed class HandlerState : IDisposable
{
    internal Handler Handler { get; }
    internal MarshalArena QueryArena { get; private set; } = new();

    internal HandlerState(Handler handler)
    {
        Handler = handler;
    }

    internal void ResetQueryArena()
    {
        QueryArena.Dispose();
        QueryArena = new MarshalArena();
    }

    public void Dispose()
    {
        QueryArena.Dispose();
    }
}
