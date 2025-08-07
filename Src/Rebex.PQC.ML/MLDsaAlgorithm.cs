using System;
using Org.BouncyCastle.Asn1.Nist;
using Org.BouncyCastle.Asn1;

namespace Rebex.Security.Cryptography
{
    public sealed class MLDsaAlgorithm : IEquatable<MLDsaAlgorithm>
    {
        private readonly DerObjectIdentifier _id;

        public static MLDsaAlgorithm MLDsa44 => _mlDsa44;
        private static readonly MLDsaAlgorithm _mlDsa44 = new MLDsaAlgorithm(NistObjectIdentifiers.id_ml_dsa_44);

        public static MLDsaAlgorithm MLDsa65 => _mlDsa65;
        private static readonly MLDsaAlgorithm _mlDsa65 = new MLDsaAlgorithm(NistObjectIdentifiers.id_ml_dsa_65);

        public static MLDsaAlgorithm MLDsa87 => _mlDsa87;
        private static readonly MLDsaAlgorithm _mlDsa87 = new MLDsaAlgorithm(NistObjectIdentifiers.id_ml_dsa_87);

        //TODO: Name, params

        internal DerObjectIdentifier Id => _id;

        internal MLDsaAlgorithm(DerObjectIdentifier id)
        {
            _id = id;
        }

        bool IEquatable<MLDsaAlgorithm>.Equals(MLDsaAlgorithm other)
        {
            return Equals(other);
        }

        public override bool Equals(object obj)
        {
            var other = obj as MLDsaAlgorithm;
            return Equals(other);
        }

        private bool Equals(MLDsaAlgorithm other)
        {
            return other != null ? _id.Equals(other._id) : false;
        }

        public override int GetHashCode()
        {
            return _id.GetHashCode();
        }
    }
}
