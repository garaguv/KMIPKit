#nullable enable

using System;
using System.Collections.Concurrent;
using System.Collections.Generic;
using System.Linq;
using Microsoft.Data.Sqlite;
using Microsoft.EntityFrameworkCore;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Hosting;
using Microsoft.Extensions.Logging;
using Xunit;

namespace KmipKit.AspNetCore.Tests;

/// <summary>Encrypted columns through EF Core on SQLite in memory.</summary>
public sealed class FieldEncryptionTest
{
    private const string Iban = "ES91 2100 0418 4502 0005 1332";

    private sealed class Customer
    {
        public int Id { get; set; }

        public string Iban { get; set; } = "";

        public string? Note { get; set; }

        public byte[]? Photo { get; set; }
    }

    private sealed class Shop(DbContextOptions<Shop> options, Envelope envelope, Pool pool) : DbContext(options)
    {
        public DbSet<Customer> Customers => Set<Customer>();

        protected override void OnModelCreating(ModelBuilder modelBuilder) => modelBuilder.Entity<Customer>(customer =>
        {
            customer.Property(each => each.Iban).IsEncryptedWithKmip(envelope, pool, "customers.iban");
            customer.Property(each => each.Note).IsEncryptedWithKmip(envelope, pool, "customers.note");
            customer.Property(each => each.Photo).IsEncryptedWithKmip(envelope, pool, "customers.photo");
        });
    }

    [Fact]
    public void SealedOnWriteOpenedOnRead()
    {
        using var connection = new SqliteConnection("Data Source=:memory:");
        connection.Open();
        using IHost host = AspNetCoreTest.Host(
            new() { ["KmipKit:Envelope:Key"] = AspNetCoreTest.AesKey() },
            services => services.AddDbContext<Shop>(options => options.UseSqlite(connection)));
        T In<T>(Func<Shop, T> work)
        {
            using IServiceScope scope = host.Services.CreateScope();
            return work(scope.ServiceProvider.GetRequiredService<Shop>());
        }
        byte[] photo = { 1, 2, 3 };
        In(shop =>
        {
            shop.Database.EnsureCreated();
            shop.Customers.Add(new Customer { Id = 1, Iban = Iban, Photo = photo });
            return shop.SaveChanges();
        });

        string Stored() => In(shop => shop.Database.SqlQueryRaw<string>("SELECT Iban AS Value FROM Customers").Single());
        string stored = Stored();
        Assert.Equal((ulong)Iban.Length, Envelope.Info(Convert.FromBase64String(stored)).PlaintextSize);
        Assert.Equal(1, In(shop => shop.Database.SqlQueryRaw<int>("SELECT Note IS NULL AS Value FROM Customers").Single()));

        // Read back, and not sealed again when nothing changed.
        In(shop =>
        {
            Customer customer = shop.Customers.Single();
            Assert.Equal(Iban, customer.Iban);
            Assert.Null(customer.Note);
            Assert.Equal(photo, customer.Photo);
            return shop.SaveChanges();
        });
        Assert.Equal(stored, Stored());

        // No row is found by a sealed value: each sealing is different.
        Assert.Empty(In(shop => shop.Customers.Where(each => each.Iban == Iban).ToList()));

        // Nor is a value in the text of a statement in clear: a constant is sealed as a parameter is.
        string[] texts = In(shop => new[]
        {
            shop.Customers.Where(each => each.Iban == Iban).ToQueryString(),
            shop.Customers.Where(each => each.Iban == EF.Constant(Iban)).ToQueryString(),
        });
        Assert.DoesNotContain(texts, text => text.Contains("ES91", StringComparison.Ordinal));

        // A value copied to another column does not open there.
        In(shop => shop.Database.ExecuteSqlRaw("UPDATE Customers SET Note = Iban"));
        KmipException failure = Assert.ThrowsAny<KmipException>(() => In(shop => shop.Customers.Single()));
        Assert.Equal(ErrorKind.Integrity, failure.Kind);

        // Half a surrogate pair is refused, not stored as another character.
        Exception refused = Assert.ThrowsAny<Exception>(() => In(shop =>
        {
            shop.Customers.Add(new Customer { Id = 2, Iban = "ES91 \ud800" });
            return shop.SaveChanges();
        }));
        Assert.Contains("customers.iban: the text is not valid Unicode", refused.ToString());
        Assert.DoesNotContain("ES91", refused.ToString());
        Assert.DoesNotContain("D800", refused.ToString(), StringComparison.OrdinalIgnoreCase);

        // Nor what is read: bytes of another writer, and a value in clear.
        using (IServiceScope scope = host.Services.CreateScope())
        {
            var envelope = scope.ServiceProvider.GetRequiredService<Envelope>();
            using Client client = scope.ServiceProvider.GetRequiredService<Pool>().Get();
            string bytes = Convert.ToBase64String(
                envelope.Seal(client, new byte[] { 0x4B, 0xDE, 0x4B }, "customers.iban"u8.ToArray()));
            In(shop => shop.Database.ExecuteSqlRaw("UPDATE Customers SET Note = NULL, Iban = {0}", bytes));
        }
        refused = Assert.ThrowsAny<Exception>(() => In(shop => shop.Customers.Single()));
        Assert.Contains("customers.iban: the text is not valid Unicode", refused.ToString());
        Assert.DoesNotContain("[DE]", refused.ToString());
        In(shop => shop.Database.ExecuteSqlRaw("UPDATE Customers SET Iban = {0}", Iban + "-"));
        refused = Assert.ThrowsAny<Exception>(() => In(shop => shop.Customers.Single()));
        Assert.Contains("customers.iban: the column does not hold a sealed value", refused.ToString());
        Assert.DoesNotContain("ES91", refused.ToString());
    }

    /// <summary>What an application that sets no level of its log writes.</summary>
    private sealed class Written : ILoggerProvider, ILogger
    {
        public ConcurrentQueue<string> Lines { get; } = new();

        public ILogger CreateLogger(string categoryName) => this;

        public IDisposable? BeginScope<TState>(TState state) where TState : notnull => null;

        public bool IsEnabled(Microsoft.Extensions.Logging.LogLevel logLevel) => true;

        public void Log<TState>(
            Microsoft.Extensions.Logging.LogLevel logLevel, EventId eventId, TState state, Exception? exception,
            Func<TState, Exception?, string> formatter) =>
            Lines.Enqueue(formatter(state, exception) + exception);

        public void Dispose()
        {
        }
    }

    [Fact]
    public void AFailureToSealDoesNotShowTheValue()
    {
        using var connection = new SqliteConnection("Data Source=:memory:");
        connection.Open();
        var log = new Written();
        // Nothing listens there.
        using IHost host = AspNetCoreTest.Host(
            new() { ["KmipKit:Envelope:Key"] = "a-key", ["KmipKit:Port"] = "1" },
            services => services.AddLogging(logging => logging.AddProvider(log)).AddDbContext<Shop>(
                options => options.UseSqlite(connection).EnableServiceProviderCaching(false)));
        var work = new List<Action<Shop>>
        {
            shop =>
            {
                shop.Customers.Add(new Customer { Id = 2, Iban = Iban, Photo = "ES91 in bytes"u8.ToArray() });
                shop.SaveChanges();
            },
            shop =>
            {
                var customer = new Customer { Id = 1 };
                shop.Attach(customer);
                customer.Iban = Iban;
                shop.SaveChanges();
            },
            shop => shop.Customers.Where(each => each.Iban == Iban).ToList(),
        };
        using (IServiceScope scope = host.Services.CreateScope())
        {
            scope.ServiceProvider.GetRequiredService<Shop>().Database.EnsureCreated();
        }
        foreach (Action<Shop> each in work)
        {
            using IServiceScope scope = host.Services.CreateScope();
            Exception failure = Assert.ThrowsAny<Exception>(() => each(scope.ServiceProvider.GetRequiredService<Shop>()));
            Assert.IsAssignableFrom<KmipException>(failure.GetBaseException());
            Assert.DoesNotContain("ES91", failure.ToString());
        }
        Assert.NotEmpty(log.Lines);
        Assert.DoesNotContain(log.Lines, line => line.Contains("ES91", StringComparison.Ordinal));
    }
}
