using System;
using Org.BouncyCastle.Asn1;
using Org.BouncyCastle.Crypto.Generators;
using Org.BouncyCastle.Crypto.Kems;
using Org.BouncyCastle.Crypto.Parameters;
using Org.BouncyCastle.Security;
using Org.BouncyCastle.Utilities;

namespace Rebex.Security.Cryptography
{
    /// <summary>
    /// Module-Lattice-Based Key-Encapsulation Mechanism (ML-KEM).
    /// </summary>
    public class MLKem : IDisposable
    {
        private readonly MLKemPublicKeyParameters _publicKey;
        private readonly MLKemPrivateKeyParameters _privateKey;
        private readonly MLKemParameters _parameters;
        private bool _disposed;

        private MLKem(MLKemPublicKeyParameters publicKey, MLKemPrivateKeyParameters privateKey, MLKemParameters parameters)
        {
            _privateKey = privateKey;
            _publicKey = publicKey;
            _parameters = parameters;
        }

        private void CheckDisposed()
        {
            if (_disposed)
                throw new ObjectDisposedException(nameof(MLKem));
        }

        private void CheckPrivateKey()
        {
            if (_privateKey == null)
                throw new InvalidOperationException("Private key not available.");
        }

        private static MLKemParameters GetParameters(MLKemAlgorithm algorithm)
        {
            if (algorithm == null)
                throw new ArgumentNullException(nameof(algorithm));

            if (!MLKemParameters.ByOid.TryGetValue(algorithm.Id, out var parameters))
                throw new ArgumentException("Unknown algorithm.", nameof(algorithm));

            return parameters;
        }

        /// <summary>
        /// Generates new private/public key pair for the specified algorithm.
        /// </summary>
        public static MLKem GenerateKey(MLKemAlgorithm algorithm)
        {
            var parameters = GetParameters(algorithm);

            var generator = new MLKemKeyPairGenerator();
            generator.Init(new MLKemKeyGenerationParameters(new SecureRandom(), parameters));

            var keyPair = generator.GenerateKeyPair();
            return new MLKem((MLKemPublicKeyParameters)keyPair.Public, (MLKemPrivateKeyParameters)keyPair.Private, parameters);
        }

        /// <summary>
        /// Initializes the algorithm from a public key.
        /// </summary>
        public static MLKem ImportEncapsulationKey(MLKemAlgorithm algorithm, byte[] publicKey)
        {
            var parameters = GetParameters(algorithm);

            var publicKeyParams = MLKemPublicKeyParameters.FromEncoding(parameters, publicKey);
            return new MLKem(publicKeyParams, null, parameters);
        }

        /// <summary>
        /// Returns public key.
        /// </summary>
        public byte[] ExportPublicKey()
        {
            CheckDisposed();

            byte[] rawPublicKey = _publicKey.GetEncoded();
            return rawPublicKey;
        }

        /*
        public byte[] ExportSubjectPublicKeyInfo()
        {
            //TODO
            throw new InvalidOperationException();
        }
        */

        /// <summary>
        /// Generates a shared secret (using public key).
        /// </summary>
        /// <param name="ciphertext">Shared secret in ciphertext.</param>
        /// <param name="sharedSecret">Shared secret in plaintext.</param>
        public void Encapsulate(out byte[] ciphertext, out byte[] sharedSecret)
        {
            CheckDisposed();

            var encapsulator = new MLKemEncapsulator(_parameters);
            encapsulator.Init(new ParametersWithRandom(_publicKey, new SecureRandom()));

            ciphertext = new byte[encapsulator.EncapsulationLength];
            sharedSecret = new byte[encapsulator.SecretLength];
            encapsulator.Encapsulate(ciphertext, 0, ciphertext.Length, sharedSecret, 0, sharedSecret.Length);
        }

        /// <summary>
        /// Decapsulates a shared secret from the given ciphertext (requires private key).
        /// </summary>
        public byte[] Decapsulate(byte[] ciphertext)
        {
            if (ciphertext == null)
                throw new ArgumentNullException(nameof(ciphertext));

            CheckDisposed();
            CheckPrivateKey();

            var decapsulator = new MLKemDecapsulator(_parameters);
            decapsulator.Init(_privateKey);

            byte[] sharedSecret = new byte[decapsulator.SecretLength];
            decapsulator.Decapsulate(ciphertext, 0, ciphertext.Length, sharedSecret, 0, sharedSecret.Length);
            return sharedSecret;
        }

        /// <summary>
        /// Gets the algorithm factory method (intended for plugins).
        /// </summary>
        /// <param name="algorithm">Algorithm name or OID.</param>
        public static object Create(string algorithm)
        {
            if (!MLKemParameters.ByName.TryGetValue(algorithm, out MLKemParameters parameters))
            {
                var oid = new DerObjectIdentifier(algorithm);
                if (!MLKemParameters.ByOid.TryGetValue(oid, out parameters))
                {
                    return null;
                }
            }

            var alg = new MLKemAlgorithm(parameters.Oid);

            static MLKem ToMLKem(object obj) => (obj as MLKem) ?? throw new NotSupportedException("Unsupported object type.");

            return (Func<string, object>)(methodName =>
            {
                switch (methodName)
                {
                    case null:
                        return typeof(MLKem);
                    case "GenerateKey":
                        return (Func<object>)(() => GenerateKey(alg));
                    case "ImportEncapsulationKey":
                        return (Func<byte[], object>)(source => ImportEncapsulationKey(alg, source));
                    case "ExportPublicKey":
                        return (Func<object, byte[]>)(obj => ToMLKem(obj).ExportPublicKey());
                    case "Decapsulate":
                        return (Func<object, byte[], byte[]>)((obj, ciphertext) => ToMLKem(obj).Decapsulate(ciphertext));
                    case "Encapsulate":
#if NET35
                        return (Func<object, byte[][]>)(obj =>
                        {
                            ToMLKem(obj).Encapsulate(out var ciphertext, out var sharedSecret);
                            return new byte[][] { ciphertext, sharedSecret };
                        });
#else
                        return (Func<object, Tuple<byte[], byte[]>>)(obj =>
                        {
                            ToMLKem(obj).Encapsulate(out var ciphertext, out var sharedSecret);
                            return new Tuple<byte[], byte[]>(ciphertext, sharedSecret);
                        });
#endif
                    case "Dispose":
                        return (Action<object>)(obj => ToMLKem(obj).Dispose());
                    default:
                        throw new NotSupportedException("Method not supported.");
                }
            });
        }

        /// <summary>
        /// Disposes the object and clears any stored private key material.
        /// </summary>
        public void Dispose()
        {
            _disposed = true;
            var privateKey = _privateKey;
            if (privateKey != null)
            {
                Arrays.Clear(privateKey.m_s);
                Arrays.Clear(privateKey.m_hpk);
                Arrays.Clear(privateKey.m_nonce);
                Arrays.Clear(privateKey.m_t);
                Arrays.Clear(privateKey.m_rho);
                Arrays.Clear(privateKey.m_seed);
            }
        }
    }
}
