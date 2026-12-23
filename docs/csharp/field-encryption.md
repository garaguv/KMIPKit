# Encrypted columns with Entity Framework Core

From 1.2.0 on. A property that EF Core seals on write and opens on read,
with the envelope of the application. What is stored, what cannot be done
with a sealed column and how the context works are on the
[page for every language](../field-encryption.md): read it first.

`IsEncryptedWithKmip` is in the package
[`KmipKit.AspNetCore`](aspnetcore.md). It needs EF Core 8 or later, which
the program references itself: the package does not bring it. Tested with EF
Core 8.0.34 and 9.0.23 on .NET 8 and with 10.0.16 on .NET 10.

## Marking a property

Take the `Envelope` and the `Pool` that `AddKmipKit` registers in the
constructor of the `DbContext`, and mark each `string` (a text column, in
base64) or `byte[]` (a binary column) property with the context of its
column:

```csharp
public sealed class Customer
{
    public int Id { get; set; }
    public string? Iban { get; set; }
    public byte[]? Photo { get; set; }
}

public sealed class Shop(DbContextOptions<Shop> options, Envelope envelope, Pool pool) : DbContext(options)
{
    public DbSet<Customer> Customers => Set<Customer>();

    protected override void OnModelCreating(ModelBuilder modelBuilder) => modelBuilder.Entity<Customer>(customer =>
    {
        customer.Property(each => each.Iban).IsEncryptedWithKmip(envelope, pool, "customers.iban");
        customer.Property(each => each.Photo).IsEncryptedWithKmip(envelope, pool, "customers.photo");
    });
}
```

Register it as any other, with `KmipKit:Envelope:Key` set:

```csharp
builder.Services.AddKmipKit(builder.Configuration.GetSection("KmipKit"));
builder.Services.AddDbContext<Shop>(options => options.UseSqlite("Data Source=shop.db"));
```

EF Core builds the model once for each type of `DbContext` and keeps it:
the envelope and the pool of the first instance serve all the others. With
the singletons of `AddKmipKit` that is right. A test that makes several
hosts in one process needs `options.EnableServiceProviderCaching(false)`,
or the second host would use the closed pool of the first.

Two features of EF Core do not go with a sealed property:

- **`HasData`.** The seed values are written sealed in the migration and in
  its snapshot, not in clear, but each `dotnet ef migrations add` calls the KMS
  and seals them again, so every migration rewrites those rows, and from EF
  Core 9 on `Migrate` stops because the model changes each time it is built.
  Write such rows from the program instead, with `SaveChanges`.
- **Compiled models** (`dotnet ef dbcontext optimize`): the command fails with
  `Encountered a constant of unsupported type 'Envelope'`.

The conversion is synchronous, also under `SaveChangesAsync` and
`ToListAsync`: the thread waits for the KMS.

The example is
[`FieldEncryption`](../../bindings/csharp-aspnetcore/examples/FieldEncryption/Program.cs).

## Fewer calls to the KMS

Add your own `Envelope` before `AddKmipKit`, which then uses it
([what each setting costs](../envelope.md#reusing-a-data-key-and-caching-opened-ones)):

```csharp
builder.Services.AddSingleton(_ => new Envelope("KMS-KEY-ID")
    .WithReuseDataKey(500, TimeSpan.FromMinutes(5))
    .WithCacheDataKeys(1000, TimeSpan.FromMinutes(5)));
builder.Services.AddKmipKit(builder.Configuration.GetSection("KmipKit"));
```

## After a rotation of the KMS key

Put the former key in `KmipKit:Envelope:Accept`, then move the stored
values with SQL, which does not go through the conversion
([why it is safe while the program runs](../field-encryption.md#rotating-the-kms-key)):

```csharp
public sealed record Stored(int Id, string Iban);

public static class Rotation
{
    public static void RewrapIbans(DbContext database, Envelope envelope, Client client, string newKey)
    {
        int last = 0;
        while (true)
        {
            List<Stored> rows = database.Database
                .SqlQuery<Stored>($"SELECT Id, Iban FROM Customers WHERE Id > {last} AND Iban IS NOT NULL")
                .OrderBy(row => row.Id).Take(500).ToList();
            if (rows.Count == 0)
            {
                return;
            }
            foreach (Stored row in rows)
            {
                byte[] sealedData = Convert.FromBase64String(row.Iban);
                if (Envelope.Info(sealedData).Key != newKey)
                {
                    string moved = Convert.ToBase64String(envelope.Rewrap(client, sealedData, newKey));
                    database.Database.ExecuteSql(
                        $"UPDATE Customers SET Iban = {moved} WHERE Id = {row.Id} AND Iban = {row.Iban}");
                }
            }
            last = rows[^1].Id;
        }
    }
}
```

Call it outside a transaction: each value is then one of its own, and none
waits for the KMS.

## What can go wrong

No error, and nothing EF Core writes to its log unless you call
`EnableSensitiveDataLogging`, has the clear value when the KMS or the pool
fails.

| What you see | Why |
|---|---|
| `KmipKit:Envelope:Key: not set` when the `DbContext` is made | The envelope has no KMS key. |
| `IsEncryptedWithKmip` is not found | The program has no reference to EF Core, or no `using KmipKit.AspNetCore`. |
| `KmipException` of kind `Integrity` | The value was changed, or belongs to another column. |
| `ArgumentException`, `the text is not valid Unicode`, when a row is written | The string has half a surrogate pair, which UTF-8 cannot hold. |
| `FormatException`, `the column does not hold a sealed value: it is not base64`, when a row is read | The text column holds something that is not sealed, such as a value in clear. |
| `ObjectDisposedException` in a second host of the same process | EF Core kept the model of the first: see above. |
| A query by the property finds nothing | [Sealed values cannot be compared](../field-encryption.md#no-search-no-order-no-unique). |
