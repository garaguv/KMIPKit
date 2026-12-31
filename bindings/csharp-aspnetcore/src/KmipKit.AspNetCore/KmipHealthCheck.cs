using System;
using System.Collections.Generic;
using System.Threading;
using System.Threading.Tasks;
using KmipKit.Spec;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.DependencyInjection.Extensions;
using Microsoft.Extensions.Diagnostics.HealthChecks;

namespace KmipKit.AspNetCore;

/// <summary><c>AddHealthChecks().AddKmip()</c>.</summary>
public static class KmipHealthChecksBuilderExtensions
{
    /// <summary>
    /// A check of the server of the <see cref="Pool"/>: healthy when it answers this client a Query within
    /// <paramref name="timeout"/> (default 5 seconds), also if it does not have it or denies it to this client: it
    /// has taken who the client is. Its data are the version, or why not, never a secret.
    /// </summary>
    public static IHealthChecksBuilder AddKmip(
        this IHealthChecksBuilder builder,
        string name = "kmip",
        TimeSpan? timeout = null,
        HealthStatus? failureStatus = null,
        IEnumerable<string>? tags = null)
    {
        // One for the application: it keeps the check under way between runs.
        builder.Services.TryAddSingleton<KmipHealthCheck>();
        return builder.Add(new HealthCheckRegistration(
            name,
            provider => provider.GetRequiredService<KmipHealthCheck>(),
            failureStatus,
            tags,
            timeout ?? TimeSpan.FromSeconds(5)));
    }
}

/// <summary>Healthy when the server answers this client a Query.</summary>
public sealed class KmipHealthCheck(Pool pool) : IHealthCheck
{
    private readonly object gate = new();
    // What OpenSSL says of its FIPS module does not change while the program runs.
    private readonly FipsState fips = Kmip.FipsState();
    private Task<(string Version, string? Refused)>? running;

    /// <inheritdoc/>
    public async Task<HealthCheckResult> CheckHealthAsync(HealthCheckContext context, CancellationToken cancellationToken = default)
    {
        try
        {
            (string version, string? refused) = await Running().WaitAsync(cancellationToken).ConfigureAwait(false);
            var data = new Dictionary<string, object>
            {
                ["version"] = version, ["openssl"] = fips.OpenSslVersion, ["fips"] = fips.InUse,
            };
            if (refused is not null)
            {
                data["query"] = refused;
            }
            return HealthCheckResult.Healthy(data: data);
        }
        catch (KmipException failure)
        {
            return new HealthCheckResult(context.Registration.FailureStatus, Said(failure));
        }
    }

    /// <summary>Why the check failed, without the words of the server, which may repeat what it was given.</summary>
    internal static string Said(KmipException failure) => failure switch
    {
        KmipServerException { ResultReason: ResultReason.AuthenticationNotSuccessful } =>
            "the server refused who the client is: look at its certificate, user name, password or device",
        KmipServerException => $"the server answered with an error: {Kmip.ValueName(Tag.ResultReason, failure.ResultReason)}",
        _ => failure.Message,
    };

    /// <summary>
    /// The check under way, or a new one if none is: a server that does not answer is waited for by one
    /// check, not by one more each time.
    /// </summary>
    private Task<(string Version, string? Refused)> Running()
    {
        lock (gate)
        {
            if (running is null || running.IsCompleted)
            {
                running = Task.Run(() =>
                {
                    using Client client = pool.Acquire();
                    return (client.Version.Label(), Refused(client));
                });
                // A check nobody waits for any more may fail: its error is looked at, and not left for the collector.
                _ = running.ContinueWith(
                    static failed => _ = failed.Exception, CancellationToken.None,
                    TaskContinuationOptions.OnlyOnFaulted | TaskContinuationOptions.ExecuteSynchronously,
                    TaskScheduler.Default);
            }
            return running;
        }
    }

    /// <summary>
    /// Why the server refused a Query, or null. A Discover Versions would not do: some servers answer it to anybody.
    /// </summary>
    private static string? Refused(Client client)
    {
        try
        {
            client.Query(new QueryRequest { QueryFunctions = [QueryFunction.QueryOperations] });
            return null;
        }
        catch (KmipServerException failure) when (failure.ResultReason == ResultReason.PermissionDenied)
        {
            return "Permission Denied";
        }
        catch (KmipServerException failure) when (failure.ResultReason == ResultReason.OperationNotSupported)
        {
            return "Operation Not Supported";
        }
    }
}
