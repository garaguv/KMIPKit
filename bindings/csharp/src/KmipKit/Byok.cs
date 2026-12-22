#nullable enable

using System;

namespace KmipKit;

/// <summary>The cloud a key is wrapped for (<see cref="Byok"/>).</summary>
public enum Cloud : uint
{
    /// <summary>AWS KMS: the encrypted key material of <c>aws kms import-key-material</c>.</summary>
    Aws = Abi.CloudAws,
    /// <summary>Azure Key Vault and Managed HSM: the key transfer blob of <c>az keyvault key import
    /// --byok-file</c>.</summary>
    Azure = Abi.CloudAzure,
    /// <summary>Google Cloud KMS: the wrapped key of <c>gcloud kms keys versions import</c>.</summary>
    Google = Abi.CloudGoogle,
}

/// <summary>
/// Takes a key of the KMS to a cloud (<em>bring your own key</em>, <c>kmip_byok_wrap</c> in C): the KMS wraps it with
/// the public key the cloud gave, in the file that the command line of the cloud imports. The key is never in clear
/// here.
/// </summary>
/// <remarks>
/// docs/byok.md has the commands of each cloud before and after, what a KMS has to support, and what does not work.
/// It throws <see cref="NotSupportedException"/> with a kmipkit_c older than 1.3.0.
/// </remarks>
public static unsafe class Byok
{
    /// <summary>
    /// Has the KMS wrap the key for the cloud, and gives the bytes of the file the cloud imports. What it makes in the
    /// KMS for that it destroys at the end, also after an error; the key is not changed.
    /// </summary>
    /// <remarks>
    /// It throws <see cref="KmipException"/> of kind <see cref="ErrorKind.Configuration"/> if the cloud does not import
    /// that key or the wrapping key is not one of it, and nothing was made; <see cref="ErrorKind.Server"/> if the KMS
    /// refused, and its hint says what it lacks; <see cref="ErrorKind.InvalidResponse"/> if it did not wrap the key as
    /// it was asked.
    /// </remarks>
    /// <param name="client">The client, its own or one of a pool.</param>
    /// <param name="key">The <em>Unique Identifier</em> of the key in the KMS.</param>
    /// <param name="cloud">The cloud.</param>
    /// <param name="wrappingKey">The public key the cloud gave, in PEM or DER.</param>
    /// <param name="kekId">The identifier of that key in Azure (<c>kid</c>), with its version; null for the
    /// others.</param>
    public static byte[] Wrap(
        Client client, string key, Cloud cloud, ReadOnlySpan<byte> wrappingKey, string? kekId = null)
    {
        ArgumentNullException.ThrowIfNull(client);
        ArgumentNullException.ThrowIfNull(key);
        Library.Require("kmip_byok_wrap", "kmipkit_c 1.3.0");
        fixed (byte* pinned = wrappingKey)
        {
            nint bytes = (nint)pinned;
            nuint length = (nuint)wrappingKey.Length;
            return client.WithHandle(handle =>
            {
                using var arena = new MarshalArena();
                nint error = arena.AllocPointer();
                KmipBuffer* buffer = arena.AllocBuffer();
                KmipException.Check(
                    Native.kmip_byok_wrap(handle, arena.WriteText(key, "key"), (uint)cloud, bytes, length,
                        arena.WriteText(kekId, "kekId"), (nint)buffer, error),
                    error);
                return Envelope.TakeBuffer(buffer, wipe: false);
            });
        }
    }
}
