using System;
using Org.BouncyCastle.Asn1;
using Org.BouncyCastle.Crypto;
using Org.BouncyCastle.Crypto.Generators;
using Org.BouncyCastle.Crypto.Parameters;
using Org.BouncyCastle.Crypto.Signers;
using Org.BouncyCastle.Security;
using Org.BouncyCastle.Utilities;

namespace Rebex.Security.Cryptography
{
    /// <summary>
    /// Module-Lattice-Based Digital Signature Algorithm (ML-DSA).
    /// </summary>
    public class MLDsa : IDisposable
    {
        private readonly MLDsaPublicKeyParameters _publicKey;
        private readonly MLDsaPrivateKeyParameters _privateKey;
        private readonly MLDsaParameters _parameters;
        private bool _disposed;

        private MLDsa(MLDsaPublicKeyParameters publicKey, MLDsaPrivateKeyParameters privateKey, MLDsaParameters parameters)
        {
            _privateKey = privateKey;
            _publicKey = publicKey;
            _parameters = parameters;
        }

        private void CheckDisposed()
        {
            if (_disposed)
                throw new ObjectDisposedException(nameof(MLDsa));
        }

        private void CheckPrivateKey()
        {
            if (_privateKey == null)
                throw new InvalidOperationException("Private key not available.");
        }

        private static MLDsaParameters GetParameters(MLDsaAlgorithm algorithm)
        {
            if (algorithm == null)
                throw new ArgumentNullException(nameof(algorithm));

            if (!MLDsaParameters.ByOid.TryGetValue(algorithm.Id, out var parameters))
                throw new ArgumentException("Unknown algorithm.", nameof(algorithm));

            return parameters;
        }

        /// <summary>
        /// Generates new private/public key pair for the specified algorithm.
        /// </summary>
        public static MLDsa GenerateKey(MLDsaAlgorithm algorithm)
        {
            var parameters = GetParameters(algorithm);

            var generator = new MLDsaKeyPairGenerator();
            generator.Init(new MLDsaKeyGenerationParameters(new SecureRandom(), parameters));

            var keyPair = generator.GenerateKeyPair();
            return new MLDsa((MLDsaPublicKeyParameters)keyPair.Public, (MLDsaPrivateKeyParameters)keyPair.Private, parameters);
        }

        /// <summary>
        /// Initializes the algorithm from a private key seed.
        /// </summary>
        public static MLDsa ImportPrivateSeed(MLDsaAlgorithm algorithm, byte[] privateKeySeed)
        {
            var parameters = GetParameters(algorithm);

            var privateKeyParams = MLDsaPrivateKeyParameters.FromSeed(parameters, privateKeySeed);
            return new MLDsa(privateKeyParams.GetPublicKey(), privateKeyParams, parameters);
        }

        /// <summary>
        /// Initializes the algorithm from a private key (without seed).
        /// </summary>
        public static MLDsa ImportPrivateKey(MLDsaAlgorithm algorithm, byte[] privateKey)
        {
            var parameters = GetParameters(algorithm);

            var privateKeyParams = MLDsaPrivateKeyParameters.FromEncoding(parameters, privateKey);
            return new MLDsa(privateKeyParams.GetPublicKey(), privateKeyParams, parameters);
        }

        /// <summary>
        /// Initializes the algorithm from a public key.
        /// </summary>
        public static MLDsa ImportPublicKey(MLDsaAlgorithm algorithm, byte[] publicKey)
        {
            var parameters = GetParameters(algorithm);

            var publicKeyParams = MLDsaPublicKeyParameters.FromEncoding(parameters, publicKey);
            return new MLDsa(publicKeyParams, null, parameters);
        }

        /// <summary>
        /// Returns public key.
        /// </summary>
        public byte[] ExportPublicKey()
        {
            CheckDisposed();

            return _publicKey.GetEncoded();
        }

        /// <summary>
        /// Returns private key (without seed).
        /// </summary>
        public byte[] ExportPrivateKey()
        {
            CheckDisposed();
            CheckPrivateKey();

            return _privateKey.GetEncoded();
        }

        /// <summary>
        /// Returns private key seed.
        /// </summary>
        public byte[] ExportPrivateSeed()
        {
            CheckDisposed();
            CheckPrivateKey();

            if (_privateKey.Seed == null)
                throw new InvalidOperationException("Private key seed not available.");

            return _privateKey.GetSeed();
        }

        /// <summary>
        /// Verifies that the given signature matches the supplied message.
        /// </summary>
        /// <param name="message">Message to be verified.</param>
        /// <param name="signature">Signature to be verified.</param>
        /// <param name="context">An optional context used when signing. Max 255 bytes allowed.</param>
        public bool VerifyMessage(byte[] message, byte[] signature, byte[] context = null)
        {
            if (message == null)
                throw new ArgumentNullException(nameof(message));

            if (signature == null)
                throw new ArgumentNullException(nameof(signature));

            if (context != null && context.Length > 255)
                throw new ArgumentOutOfRangeException("context", "Context too long.");

            CheckDisposed();

            var cipherParameters = context != null && context.Length > 0
                ? new ParametersWithContext(_publicKey, context)
                : (ICipherParameters)_publicKey;

            var signer = new MLDsaSigner(_parameters, true);
            signer.Init(false, cipherParameters);
            signer.BlockUpdate(message, 0, message.Length);

            bool result = signer.VerifySignature(signature);
            signer.Reset();

            return result;
        }

        /// <summary>
        /// Signs the supplied message (requires private key).
        /// </summary>
        /// <param name="message">Message to be signed.</param>
        /// <param name="context">An optional context to bind the signature to. Max 255 bytes allowed.</param>
        public byte[] SignMessage(byte[] message, byte[] context = null)
        {
            if (message == null)
                throw new ArgumentNullException(nameof(message));

            if (context != null && context.Length > 255)
                throw new ArgumentOutOfRangeException("context", "Context too long.");

            CheckDisposed();
            CheckPrivateKey();

            var cipherParameters = context != null && context.Length > 0
                ? new ParametersWithContext(_privateKey, context)
                : (ICipherParameters)_privateKey;

            var signer = new MLDsaSigner(_parameters, true);
            signer.Init(true, cipherParameters);
            signer.BlockUpdate(message, 0, message.Length);

            byte[] signature = signer.GenerateSignature();
            signer.Reset();

            return signature;
        }

        /// <summary>
        /// Gets the algorithm factory method (intended for plugins).
        /// </summary>
        /// <param name="algorithm">Algorithm name or OID.</param>
        public static object Create(string algorithm)
        {
            if (!MLDsaParameters.ByName.TryGetValue(algorithm, out MLDsaParameters parameters))
            {
                var oid = new DerObjectIdentifier(algorithm);
                if (!MLDsaParameters.ByOid.TryGetValue(oid, out parameters))
                {
                    return null;
                }
            }

            var alg = new MLDsaAlgorithm(parameters.Oid);

            static MLDsa ToMLDsa(object obj) => (obj as MLDsa) ?? throw new NotSupportedException("Unsupported object type.");

            return (Func<string, object>)(methodName =>
            {
                switch (methodName)
                {
                    case null:
                        return typeof(MLDsa);
                    case "GenerateKey":
                        return (Func<object>)(() => GenerateKey(alg));
                    case "ImportPrivateSeed":
                        return (Func<byte[], object>)(source => ImportPrivateSeed(alg, source));
                    case "ImportPrivateKey":
                        return (Func<byte[], object>)(source => ImportPrivateKey(alg, source));
                    case "ImportPublicKey":
                        return (Func<byte[], object>)(source => ImportPublicKey(alg, source));
                    case "ExportPublicKey":
                        return (Func<object, byte[]>)(obj => ToMLDsa(obj).ExportPublicKey());
                    case "ExportPrivateKey":
                        return (Func<object, byte[]>)(obj => ToMLDsa(obj).ExportPrivateKey());
                    case "ExportPrivateSeed":
                        return (Func<object, byte[]>)(obj => ToMLDsa(obj).ExportPrivateSeed());
                    case "SignMessage":
                        return (Func<object, byte[], byte[], byte[]>)((obj, message, context) => ToMLDsa(obj).SignMessage(message, context));
                    case "VerifyMessage":
                        return (Func<object, byte[], byte[], byte[], bool>)((obj, message, signature, context) => ToMLDsa(obj).VerifyMessage(message, signature, context));
                    case "Dispose":
                        return (Action<object>)(obj => ToMLDsa(obj).Dispose());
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
                Arrays.Clear(privateKey.m_rho);
                Arrays.Clear(privateKey.m_k);
                Arrays.Clear(privateKey.m_tr);
                Arrays.Clear(privateKey.m_s1);
                Arrays.Clear(privateKey.m_s2);
                Arrays.Clear(privateKey.m_t0);
                Arrays.Clear(privateKey.m_t1);
                Arrays.Clear(privateKey.m_seed);
            }
        }
    }
}
