#nullable enable

using System;
using System.Linq;
using Microsoft.Data.Sqlite;
using Microsoft.EntityFrameworkCore;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Hosting;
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

        // A value copied to another column does not open there.
        In(shop => shop.Database.ExecuteSqlRaw("UPDATE Customers SET Note = Iban"));
        KmipException failure = Assert.ThrowsAny<KmipException>(() => In(shop => shop.Customers.Single()));
        Assert.Equal(ErrorKind.Integrity, failure.Kind);
    }
}
