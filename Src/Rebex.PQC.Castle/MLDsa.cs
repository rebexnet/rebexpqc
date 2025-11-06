using System;
using Org.BouncyCastle.Asn1;
using Org.BouncyCastle.Crypto.Generators;
using Org.BouncyCastle.Crypto.Parameters;
using Org.BouncyCastle.Crypto.Signers;
using Org.BouncyCastle.Security;
using Org.BouncyCastle.Utilities;

namespace Rebex.Security.Cryptography
{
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

        private static MLDsaParameters GetParameters(MLDsaAlgorithm algorithm)
        {
            if (algorithm == null)
                throw new ArgumentNullException(nameof(algorithm));

            if (!MLDsaParameters.ByOid.TryGetValue(algorithm.Id, out var parameters))
                throw new ArgumentException("Unknown algorithm.", nameof(algorithm));

            return parameters;
        }

        public static MLDsa GenerateKey(MLDsaAlgorithm algorithm)
        {
            var parameters = GetParameters(algorithm);

            var generator = new MLDsaKeyPairGenerator();
            generator.Init(new MLDsaKeyGenerationParameters(new SecureRandom(), parameters));

            var keyPair = generator.GenerateKeyPair();
            return new MLDsa((MLDsaPublicKeyParameters)keyPair.Public, (MLDsaPrivateKeyParameters)keyPair.Private, parameters);
        }

        public static MLDsa ImportPrivateSeed(MLDsaAlgorithm algorithm, byte[] source)
        {
            var parameters = GetParameters(algorithm);

            var privateKey = MLDsaPrivateKeyParameters.FromSeed(parameters, source);
            return new MLDsa(privateKey.GetPublicKey(), privateKey, parameters);
        }

        public static MLDsa ImportPublicKey(MLDsaAlgorithm algorithm, byte[] source)
        {
            var parameters = GetParameters(algorithm);

            var publicKey = MLDsaPublicKeyParameters.FromEncoding(parameters, source);
            return new MLDsa(publicKey, null, parameters);
        }

        public byte[] ExportPublicKey()
        {
            CheckDisposed();

            byte[] rawPublicKey = _publicKey.GetEncoded();
            return rawPublicKey;
        }

        public bool VerifyMessage(byte[] message, byte[] signature)
        {
            if (message == null)
                throw new ArgumentNullException(nameof(message));

            if (signature == null)
                throw new ArgumentNullException(nameof(signature));

            CheckDisposed();

            var signer = new MLDsaSigner(_parameters, true);
            signer.Init(false, _publicKey);
            signer.BlockUpdate(message, 0, message.Length);

            bool result = signer.VerifySignature(signature);
            signer.Reset();

            return result;
        }

        public byte[] SignMessage(byte[] message)
        {
            if (message == null)
                throw new ArgumentNullException(nameof(message));

            CheckDisposed();

            var signer = new MLDsaSigner(_parameters, true);
            signer.Init(true, _privateKey);
            signer.BlockUpdate(message, 0, message.Length);

            byte[] signature = signer.GenerateSignature();
            signer.Reset();

            return signature;
        }

        public static object Create(string algorithmName)
        {
            if (!MLDsaParameters.ByName.TryGetValue(algorithmName, out MLDsaParameters parameters))
            {
                var oid = new DerObjectIdentifier(algorithmName);
                if (!MLDsaParameters.ByOid.TryGetValue(oid, out parameters))
                {
                    return null;
                }
            }

            var algorithm = new MLDsaAlgorithm(parameters.Oid);

            static MLDsa ToMLDsa(object obj) => (obj as MLDsa) ?? throw new NotSupportedException("Unsupported object type.");

            return (Func<string, object>)(methodName =>
            {
                switch (methodName)
                {
                    case null:
                        return typeof(MLDsa);
                    case "GenerateKey":
                        return (Func<object>)(() => GenerateKey(algorithm));
                    case "ImportPrivateSeed":
                        return (Func<byte[], object>)(source => ImportPrivateSeed(algorithm, source));
                    case "ImportPublicKey":
                        return (Func<byte[], object>)(source => ImportPublicKey(algorithm, source));
                    case "ExportPublicKey":
                        return (Func<object, byte[]>)(obj => ToMLDsa(obj).ExportPublicKey());
                    case "SignMessage":
                        return (Func<object, byte[], byte[]>)((obj, message) => ToMLDsa(obj).SignMessage(message));
                    case "VerifyMessage":
                        return (Func<object, byte[], byte[], bool>)((obj, message, signature) => ToMLDsa(obj).VerifyMessage(message, signature));
                    case "Dispose":
                        return (Action<object>)(obj => ToMLDsa(obj).Dispose());
                    default:
                        throw new NotSupportedException("Method not supported.");
                }
            });
        }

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
