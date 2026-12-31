using System;
using System.Linq;
using KmipKit;
using KmipKit.AspNetCore;
using Microsoft.Data.Sqlite;
using Microsoft.EntityFrameworkCore;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Hosting;

// A column sealed on write and opened on read, through Entity Framework Core. The settings come from the command line
// (--KmipKit:Host=... --KmipKit:Envelope:Key=...) or the environment (KmipKit__Host).
HostApplicationBuilder builder = Host.CreateApplicationBuilder(args);
builder.Services.AddKmipKit(builder.Configuration.GetSection("KmipKit"));
// SQLite in memory lives as long as its connection.
using var connection = new SqliteConnection("Data Source=:memory:");
connection.Open();
builder.Services.AddDbContext<Shop>(options => options.UseSqlite(connection));
// The key of the fingerprints that find a row (docs/blind-index.md says what they reveal). It is made once: a real
// program keeps it, sealed as it is, with its settings.
builder.Services.AddSingleton(services =>
{
    using Client client = services.GetRequiredService<Pool>().Acquire();
    return new IndexKey(BlindIndex.NewKey(services.GetRequiredService<Envelope>(), client, "customers.iban"u8));
});
using IHost host = builder.Build();

using (IServiceScope scope = host.Services.CreateScope())
{
    Shop shop = scope.ServiceProvider.GetRequiredService<Shop>();
    shop.Database.EnsureCreated();
    shop.Customers.Add(new Customer { Id = 1, Iban = Customer.Normalised("ES91 2100 0418 4502 0005 1332") });
    shop.SaveChanges();
}

using (IServiceScope scope = host.Services.CreateScope())
{
    Shop shop = scope.ServiceProvider.GetRequiredService<Shop>();
    string stored = shop.Database.SqlQueryRaw<string>("SELECT Iban AS Value FROM Customers").Single();
    Console.WriteLine($"stored: {stored[..20]}...");
    string iban = Customer.Normalised("es9121000418450200051332");
    Console.WriteLine($"found: {shop.Customers.Single(customer => customer.IbanSearch == iban).Iban}");
}

internal sealed class Customer
{
    public int Id { get; set; }

    public string? Iban { get; set; }

    // The column with the fingerprint of Iban: it returns it and holds nothing.
    public string? IbanSearch { get => Iban; private set { } }

    // One way to write an IBAN, to store it and to look for it.
    public static string Normalised(string iban) => iban.Replace(" ", "").ToUpperInvariant();
}

internal sealed record IndexKey(byte[] Sealed);

internal sealed class Shop(DbContextOptions<Shop> options, Envelope envelope, Pool pool, IndexKey key)
    : DbContext(options)
{
    public DbSet<Customer> Customers => Set<Customer>();

    protected override void OnModelCreating(ModelBuilder modelBuilder) => modelBuilder.Entity<Customer>(customer =>
    {
        customer.Property(each => each.Iban).IsEncryptedWithKmip(envelope, pool, "customers.iban");
        customer.Property(each => each.IbanSearch)
            .IsFingerprintedWithKmip(envelope, pool, key.Sealed, "customers.iban", bound: true);
        customer.HasIndex(each => each.IbanSearch);
    });
}
