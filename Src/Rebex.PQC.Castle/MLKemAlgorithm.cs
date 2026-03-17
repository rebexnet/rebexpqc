using System;
using Org.BouncyCastle.Asn1.Nist;
using Org.BouncyCastle.Asn1;

namespace Rebex.Security.Cryptography
{
    /// <summary>
    /// Identifies ML-KEM algorithm.
    /// </summary>
    public sealed class MLKemAlgorithm : IEquatable<MLKemAlgorithm>
    {
        private readonly DerObjectIdentifier _id;

        /// <summary>
        /// ML-KEM-512.
        /// </summary>
        public static MLKemAlgorithm MLKem512 => _mlKem512;
        private static readonly MLKemAlgorithm _mlKem512 = new MLKemAlgorithm(NistObjectIdentifiers.id_alg_ml_kem_512);

        /// <summary>
        /// ML-KEM-768.
        /// </summary>
        public static MLKemAlgorithm MLKem768 => _mlKem768;
        private static readonly MLKemAlgorithm _mlKem768 = new MLKemAlgorithm(NistObjectIdentifiers.id_alg_ml_kem_768);

        /// <summary>
        /// ML-KEM-1024.
        /// </summary>
        public static MLKemAlgorithm MLKem1024 => _mlKem1024;
        private static readonly MLKemAlgorithm _mlKem1024 = new MLKemAlgorithm(NistObjectIdentifiers.id_alg_ml_kem_1024);

        //TODO: Name

        internal DerObjectIdentifier Id => _id;

        internal MLKemAlgorithm(DerObjectIdentifier id)
        {
            _id = id;
        }

        bool IEquatable<MLKemAlgorithm>.Equals(MLKemAlgorithm other)
        {
            return Equals(other);
        }

        /// <inheritdoc/>
        public override bool Equals(object obj)
        {
            var other = obj as MLKemAlgorithm;
            return Equals(other);
        }

        private bool Equals(MLKemAlgorithm other)
        {
            return other != null ? _id.Equals(other._id) : false;
        }

        /// <inheritdoc/>
        public override int GetHashCode()
        {
            return _id.GetHashCode();
        }

        /// <inheritdoc/>
        public override string ToString()
        {
            return _id.Oid;
        }
    }
}
