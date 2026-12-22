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
using IHost host = builder.Build();

using (IServiceScope scope = host.Services.CreateScope())
{
    Shop shop = scope.ServiceProvider.GetRequiredService<Shop>();
    shop.Database.EnsureCreated();
    shop.Customers.Add(new Customer { Id = 1, Iban = "ES91 2100 0418 4502 0005 1332" });
    shop.SaveChanges();
}

using (IServiceScope scope = host.Services.CreateScope())
{
    Shop shop = scope.ServiceProvider.GetRequiredService<Shop>();
    string stored = shop.Database.SqlQueryRaw<string>("SELECT Iban AS Value FROM Customers").Single();
    Console.WriteLine($"stored: {stored[..20]}...");
    Console.WriteLine($"read: {shop.Customers.Single().Iban}");
}

internal sealed class Customer
{
    public int Id { get; set; }

    public string? Iban { get; set; }
}

internal sealed class Shop(DbContextOptions<Shop> options, Envelope envelope, Pool pool) : DbContext(options)
{
    public DbSet<Customer> Customers => Set<Customer>();

    protected override void OnModelCreating(ModelBuilder modelBuilder) =>
        modelBuilder.Entity<Customer>().Property(customer => customer.Iban)
            .IsEncryptedWithKmip(envelope, pool, "customers.iban");
}
