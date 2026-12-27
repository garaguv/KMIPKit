using System;
using System.Collections.Generic;
using System.Linq;
using System.Threading;
using System.Threading.Tasks;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.DependencyInjection.Extensions;
using Microsoft.Extensions.Diagnostics.HealthChecks;

namespace KmipKit.AspNetCore;

/// <summary><c>AddHealthChecks().AddKmip()</c>.</summary>
public static class KmipHealthChecksBuilderExtensions
{
    /// <summary>
    /// A check of the server of the <see cref="Pool"/>: healthy when it answers a Discover Versions within
    /// <paramref name="timeout"/> (default 5 seconds). Its data are the versions, or why not, never a secret.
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

/// <summary>Healthy when the server answers a Discover Versions.</summary>
public sealed class KmipHealthCheck(Pool pool) : IHealthCheck
{
    private readonly object gate = new();
    // What OpenSSL says of its FIPS module does not change while the program runs.
    private readonly FipsState fips = Kmip.FipsState();
    private Task<string>? running;

    /// <inheritdoc/>
    public async Task<HealthCheckResult> CheckHealthAsync(HealthCheckContext context, CancellationToken cancellationToken = default)
    {
        try
        {
            string versions = await Running().WaitAsync(cancellationToken).ConfigureAwait(false);
            return HealthCheckResult.Healthy(data: new Dictionary<string, object>
            {
                ["versions"] = versions, ["openssl"] = fips.OpenSslVersion, ["fips"] = fips.InUse,
            });
        }
        catch (KmipException failure)
        {
            return new HealthCheckResult(context.Registration.FailureStatus, failure.Message);
        }
    }

    /// <summary>
    /// The check under way, or a new one if none is: a server that does not answer is waited for by one
    /// check, not by one more each time.
    /// </summary>
    private Task<string> Running()
    {
        lock (gate)
        {
            if (running is null || running.IsCompleted)
            {
                running = Task.Run(() =>
                {
                    using Client client = pool.Get();
                    return string.Join(", ", (client.DiscoverVersions(new DiscoverVersionsRequest()).ProtocolVersions ?? [])
                        .Select(version => version.ProtocolVersionValue()));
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
}
