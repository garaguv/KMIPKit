#nullable enable

using System;
using System.Collections.Concurrent;
using System.Collections.Generic;
using System.Linq;
using Microsoft.Data.Sqlite;
using Microsoft.EntityFrameworkCore;
using Microsoft.EntityFrameworkCore.Metadata.Builders;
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
            using Client client = scope.ServiceProvider.GetRequiredService<Pool>().Acquire();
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

    private sealed class Account
    {
        public int Id { get; set; }

        public string? Iban { get; set; }

        public string? IbanSearch { get => Iban; private set { } }

        public string? IbanSearch2 { get => Iban; private set { } }

        public byte[]? Document { get; set; }

        public byte[]? DocumentSearch { get => Document; private set { } }
    }

    private sealed record IndexKeys(byte[] First, byte[] Second);

    private sealed class Bank(DbContextOptions<Bank> options, Envelope envelope, Pool pool, IndexKeys keys)
        : DbContext(options)
    {
        public DbSet<Account> Accounts => Set<Account>();

        protected override void OnModelCreating(ModelBuilder modelBuilder) => modelBuilder.Entity<Account>(account =>
        {
            account.Property(each => each.Iban).IsEncryptedWithKmip(envelope, pool, "accounts.iban");
            account.Property(each => each.IbanSearch).IsFingerprintedWithKmip(envelope, pool, keys.First, "accounts.iban");
            account.Property(each => each.IbanSearch2)
                .IsFingerprintedWithKmip(envelope, pool, keys.Second, "accounts.iban", bound: true);
            account.HasIndex(each => each.IbanSearch).IsUnique();
            account.Property(each => each.Document).IsEncryptedWithKmip(envelope, pool, "accounts.document");
            account.Property(each => each.DocumentSearch)
                .IsFingerprintedWithKmip(envelope, pool, keys.First, "accounts.document");
        });
    }

    [Fact]
    public void ARowIsFoundByTheValueOfAnEncryptedColumn()
    {
        const string iban = "ES9121000418450200051332";
        byte[] same = System.Text.Encoding.UTF8.GetBytes(iban);
        using var connection = new SqliteConnection("Data Source=:memory:");
        connection.Open();
        using IHost host = AspNetCoreTest.Host(
            new() { ["KmipKit:Envelope:Key"] = AspNetCoreTest.AesKey() },
            services => services.AddDbContext<Bank>(options => options.UseSqlite(connection)).AddSingleton(provider =>
            {
                Envelope envelope = provider.GetRequiredService<Envelope>();
                using Client client = provider.GetRequiredService<Pool>().Acquire();
                return new IndexKeys(
                    BlindIndex.NewKeyForAnyColumn(envelope, client), BlindIndex.NewKey(envelope, client, "accounts.iban"u8));
            }));
        T In<T>(Func<Bank, T> work)
        {
            using IServiceScope scope = host.Services.CreateScope();
            return work(scope.ServiceProvider.GetRequiredService<Bank>());
        }
        string?[] Column(string name)
        {
            string query = $"SELECT {name} AS Value FROM Accounts ORDER BY Id";
            return In(bank => bank.Database.SqlQueryRaw<string?>(query).ToArray());
        }
        int[] Found(string value) =>
            In(bank => bank.Accounts.Where(each => each.IbanSearch == value).Select(each => each.Id).ToArray());

        In(bank =>
        {
            bank.Database.EnsureCreated();
            // The model has its own copy.
            Array.Clear(host.Services.GetRequiredService<IndexKeys>().First);
            bank.Accounts.AddRange(new Account { Id = 1, Iban = iban, Document = same },
                new Account { Id = 2, Iban = "another" }, new Account { Id = 3 }, new Account { Id = 4 });
            return bank.SaveChanges();
        });
        Assert.Equal([1], Found(iban));
        Assert.Equal([2], Found("another"));
        Assert.Empty(Found(iban.ToLowerInvariant()));
        Assert.Equal(1, In(bank => bank.Accounts.Single(each => each.DocumentSearch == same)).Id);

        // NULL stays NULL, two columns do not match, and no column shows the value.
        string?[] first = Column("IbanSearch"), documents = Column("DocumentSearch");
        Assert.Equal([false, false, true, true], first.Select(each => each is null));
        Assert.Equal([false, true, true, true], documents.Select(each => each is null));
        Assert.Equal(64, first[0]!.Length);
        Assert.NotEqual(first[0], documents[0]);
        Assert.DoesNotContain(iban, string.Concat(first.Concat(Column("Iban"))), StringComparison.Ordinal);

        // Read and not changed, nothing is written; changed, the fingerprint follows; written whole, it is the same.
        Assert.Equal(0, In(bank => bank.Accounts.ToList().Count + bank.SaveChanges() - 4));
        In(bank =>
        {
            bank.Accounts.Single(each => each.Id == 2).Iban = "changed";
            return bank.SaveChanges();
        });
        Assert.Empty(Found("another"));
        Assert.Equal([2], Found("changed"));
        Account detached = In(bank => bank.Accounts.AsNoTracking().Single(each => each.Id == 1));
        In(bank =>
        {
            bank.Update(detached);
            return bank.SaveChanges();
        });
        Assert.Equal(first[0], Column("IbanSearch")[0]);

        // A unique index sees equal values.
        Assert.Throws<DbUpdateException>(() => In(bank =>
        {
            bank.Accounts.Add(new Account { Id = 5, Iban = iban });
            return bank.SaveChanges();
        }));

        // Another key: the rows written before it are walked, and then found with it.
        In(bank => bank.Database.ExecuteSqlRaw("UPDATE Accounts SET IbanSearch2 = NULL"));
        Assert.Empty(In(bank => bank.Accounts.Where(each => each.IbanSearch2 == iban).ToList()));
        In(bank =>
        {
            foreach (Account account in bank.Accounts.Where(each => each.Iban != null))
            {
                bank.Entry(account).Property(each => each.IbanSearch2).IsModified = true;
            }
            return bank.SaveChanges();
        });
        Assert.Equal(1, In(bank => bank.Accounts.Single(each => each.IbanSearch2 == iban)).Id);
        Assert.NotEqual(Column("IbanSearch")[0], Column("IbanSearch2")[0]);
    }

    private sealed class Clerk(DbContextOptions<Clerk> options, Envelope envelope, Pool pool, IndexKeys keys, bool text)
        : DbContext(options)
    {
        // A model for each `text`, and not the first one for both.
        protected override void OnModelCreating(ModelBuilder modelBuilder) => modelBuilder.Entity<Account>(account =>
        {
            account.Ignore(each => each.IbanSearch2);
            account.Property(each => each.Iban).IsEncryptedWithKmip(envelope, pool, "accounts.iban");
            account.Property(each => each.Document).IsEncryptedWithKmip(envelope, pool, "accounts.document");
            // The key of another column, and one of no column.
            account.Property(each => each.IbanSearch)
                .IsFingerprintedWithKmip(envelope, pool, text ? keys.Second : keys.First, "accounts.other");
            account.Property(each => each.DocumentSearch)
                .IsFingerprintedWithKmip(envelope, pool, keys.First, "accounts.document", bound: true);
        });
    }

    [Theory]
    [InlineData(true)]
    [InlineData(false)]
    public void AKeyThatIsNotOfTheColumnMakesNoFingerprint(bool text)
    {
        using IHost host = AspNetCoreTest.Host(new() { ["KmipKit:Envelope:Key"] = AspNetCoreTest.AesKey() }, _ => { });
        Envelope envelope = host.Services.GetRequiredService<Envelope>();
        Pool pool = host.Services.GetRequiredService<Pool>();
        IndexKeys keys;
        using (Client client = pool.Acquire())
        {
            keys = new IndexKeys(
                BlindIndex.NewKeyForAnyColumn(envelope, client), BlindIndex.NewKey(envelope, client, "accounts.iban"u8));
        }
        using var connection = new SqliteConnection("Data Source=:memory:");
        connection.Open();
        using ServiceProvider apart = new ServiceCollection().AddEntityFrameworkSqlite().BuildServiceProvider();
        using var clerk = new Clerk(
            new DbContextOptionsBuilder<Clerk>().UseSqlite(connection).UseInternalServiceProvider(apart).Options,
            envelope, pool, keys, text);
        clerk.Database.EnsureCreated();
        clerk.Add(text ? new Account { Id = 1, Iban = "a" } : new Account { Id = 1, Document = [1] });
        Exception refused = Assert.ThrowsAny<Exception>(() => clerk.SaveChanges()).GetBaseException();
        Assert.Equal(ErrorKind.Integrity, Assert.IsAssignableFrom<KmipException>(refused).Kind);
    }

    private sealed class Wrong
    {
        public int Id { get; set; }

        public string? Search { get; set; }
    }

    [Fact]
    public void APropertyThatHoldsItsOwnValueIsNoFingerprint()
    {
        var model = new ModelBuilder();
        using var envelope = new Envelope("a key");
        using IHost host = AspNetCoreTest.Host();
        Pool pool = host.Services.GetRequiredService<Pool>();
        Assert.Throws<ArgumentException>(() => model.Entity<Wrong>().Property(each => each.Search)
            .IsFingerprintedWithKmip(envelope, pool, [], "wrong.search"));
        Assert.Throws<ArgumentNullException>(() =>
            ((PropertyBuilder<string>)null!).IsFingerprintedWithKmip(envelope, pool, [], "wrong.search"));
        Assert.Throws<ArgumentException>(() => model.Entity<Wrong>().Property<string>("Shadow")
            .IsFingerprintedWithKmip(envelope, pool, [], "wrong.search"));
        // EF Core finds the field by its name, and would write in it.
        using var context = new ByHandContext(envelope, pool);
        Assert.Contains("must return the encrypted one", Assert.Throws<ArgumentException>(() => context.Model).Message);
    }

    private sealed class ByHand
    {
        private string? _search;

        public int Id { get; set; }

        public string? Search
        {
            get => _search;
            set => _search = value;
        }
    }

    private sealed class ByHandContext(Envelope envelope, Pool pool) : DbContext
    {
        protected override void OnConfiguring(DbContextOptionsBuilder options) => options.UseSqlite("Data Source=:memory:");

        protected override void OnModelCreating(ModelBuilder modelBuilder) =>
            modelBuilder.Entity<ByHand>().Property(each => each.Search)
                .IsFingerprintedWithKmip(envelope, pool, [], "by_hand.search");
    }
}
