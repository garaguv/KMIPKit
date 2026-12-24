// A TLS server whose key is in the KMS: docs/csharp/platform-keys.md. Its arguments are the
// port, the certificate and the address of the key.
using System.Net;
using System.Net.Security;
using System.Net.Sockets;
using System.Runtime.Versioning;
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;

[assembly: SupportedOSPlatform("linux")]

using var key = SafeEvpPKeyHandle.OpenKeyFromProvider("pkcs11", args[2]);
using var file = X509CertificateLoader.LoadCertificateFromFile(args[1]);
using var certificate = file.GetECDsaPublicKey() is null
    ? file.CopyWithPrivateKey(new RSAOpenSsl(key))
    : file.CopyWithPrivateKey(new ECDsaOpenSsl(key));

var listener = new TcpListener(IPAddress.Loopback, int.Parse(args[0]));
listener.Start();
while (true)
{
    try
    {
        using var client = await listener.AcceptTcpClientAsync();
        using var tls = new SslStream(client.GetStream());
        await tls.AuthenticateAsServerAsync(certificate);
        await tls.ReadAtLeastAsync(new byte[4096], 1);
        await tls.WriteAsync("HTTP/1.0 200 OK\r\n\r\nfrom dotnet"u8.ToArray());
        await tls.ShutdownAsync();
    }
    catch (IOException why)
    {
        // A client that leaves before the end of the handshake.
        Console.Error.WriteLine(why.Message);
    }
}
