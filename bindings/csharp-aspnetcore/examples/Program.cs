// The smallest application of KmipKit.AspNetCore. The settings come from appsettings.json, the environment
// (KmipKit__Host) or the command line (--KmipKit:Host=...). It asks the server a Query through the health check
// and, when KmipKit:Envelope:Key is set, keeps the key ring of Data Protection in a folder, sealed with that KMS key,
// and protects and unprotects a word.
using System;
using System.IO;
using KmipKit.AspNetCore;
using Microsoft.AspNetCore.DataProtection;
using Microsoft.Extensions.Configuration;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Diagnostics.HealthChecks;
using Microsoft.Extensions.Hosting;

HostApplicationBuilder builder = Host.CreateApplicationBuilder(args);
builder.Services.AddKmipKit(builder.Configuration.GetSection("KmipKit"));
builder.Services.AddHealthChecks().AddKmip();
bool sealing = !string.IsNullOrEmpty(builder.Configuration["KmipKit:Envelope:Key"]);
if (sealing)
{
    string ring = builder.Configuration["KeyRing"] ?? Path.Combine(Path.GetTempPath(), "kmipkit-example-keys");
    builder.Services.AddDataProtection().PersistKeysToFileSystem(new DirectoryInfo(ring)).ProtectKeysWithKmip();
}

using IHost host = builder.Build();
await host.StartAsync();
HealthReport health = await host.Services.GetRequiredService<HealthCheckService>().CheckHealthAsync();
HealthReportEntry kmip = health.Entries["kmip"];
Console.WriteLine($"kmip: {kmip.Status} {kmip.Description}{string.Join(", ", kmip.Data.Values)}");
if (sealing)
{
    IDataProtector protector = host.Services.GetRequiredService<IDataProtectionProvider>().CreateProtector("example");
    string protectedText = protector.Protect("hello");
    Console.WriteLine($"protected {protectedText.Length} characters, unprotected: {protector.Unprotect(protectedText)}");
}
await host.StopAsync();
return kmip.Status == HealthStatus.Healthy ? 0 : 1;
