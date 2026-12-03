## Introduction

This project features a C# implementation of the post-quantum ML-KEM key exchange and ML-DSA signature algorithms with an easy-to-use API.
It is based on [The Bouncy Castle Cryptography Library for .NET](https://www.bouncycastle.org/csharp/),
and suitable either for stand-alone usage, or as a plugin for [Rebex libraries](https://www.rebex.net/total-pack/) running on older frameworks or operating systems.

See [Rebex PQC plugins](https://www.rebex.net/kb/pqc-plugins/) for usage instructions with Rebex libraries.

Supported platforms:

- .NET 11,10,9,8,7,6,5
- .NET Framework 4.0-4.8.1
- .NET Framework 3.5 SP1
- .NET Core 3.1 (via .NET Standard 2.0)
- Xamarin.iOS (13.10 and higher)
- Xamarin.Android (10.1 and higher)
- Mono 6.12


## Licence

The project wraps PQC algorithms from [The Bouncy Castle Cryptography Library](http://www.bouncycastle.org/) by the Legion of the Bouncy Castle Inc.
and retains its original [MIT license](LICENSE.md).


## Installation

The packages is available at [NuGet.org](https://www.nuget.org/packages/Rebex.PQC.Castle).
Use `dotnet` command to add it to your .NET project:
```bash
dotnet package add Rebex.PQC.Castle
```

The simple <code>MLKem</code> and <code>MLDsa</code> API is available in `Rebex.Security.Cryptography` namespace.


## Usage with Rebex libraries

On all platforms listed above, this package can be used to enable the following PQC SSH ciphers in Rebex libraries:

`mlkem768nistp256-sha2561`, `mlkem1024nistp384-sha384`, `mlkem768x25519-sha256`
`ssh-mldsa44-ed25519`, `ssh-mldsa87-p384`, `ssh-mldsa-44`, `ssh-mldsa-65`, `ssh-mldsa-87`, `x509v3-mldsa-44`, `x509v3-mldsa-65`
`x509v3-mldsa-87`

This package can also be used to enable the following PQC TLS ciphers in Rebex libraries:

`X25519MLKEM768`, `SecP256r1MLKEM768`, `SecP384r1MLKEM1024`
`mldsa44`, `mldsa65`, `mldsa87`

To use this package as a [plugin for Rebex libraries](https://www.rebex.net/kb/simple-elliptic-curve-libraries/),
in addition to adding the package reference, use the following code to enable the algorithms:

```csharp
using Rebex.Security.Cryptography;
...

// register ML-KEM and ML-DSA plugins if not supported by the underlying platform
if (!AsymmetricKeyAlgorithm.IsSupported(AsymmetricKeyAlgorithmId.MLDsa, "mldsa44", 0))
{
    AsymmetricKeyAlgorithm.Register(MLKem.Create);
    AsymmetricKeyAlgorithm.Register(MLDsa.Create);
}

```

For details, see [HOWTO: ML-DSA with Rebex SSH libraries](https://blog.rebex.net/experimental-ml-dsa-ssh-pqc), [New release: Post-quantum composite signatures in SSH](https://blog.rebex.net/version-8-0-9820), or [TLS 1.3 cipher suites](https://doctest.rebex.net/tls/features/tls-ssl.aspx#tls-13-ciphers).

