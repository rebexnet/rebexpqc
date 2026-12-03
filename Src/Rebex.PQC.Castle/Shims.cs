using System;
using System.Collections.Generic;
using System.Security.Cryptography;
using Org.BouncyCastle.Crypto;
using Org.BouncyCastle.Crypto.Parameters;

namespace Org.BouncyCastle.Crypto
{
    public interface ICipherParameters
    {
    }

    public interface IAsymmetricCipherKeyPairGenerator
    {
    }

    internal interface IKemDecapsulator
    {
    }

    internal interface IKemEncapsulator
    {
    }

    public interface IDigest
    {
#if NETCOREAPP2_1_OR_GREATER || NETSTANDARD2_1_OR_GREATER
        void BlockUpdate(ReadOnlySpan<byte> input);
        int DoFinal(Span<byte> output);
#else
        void BlockUpdate(byte[] input, int inOff, int len);
        int DoFinal(byte[] output, int outOff);
#endif
        void Update(byte input);
    }

    public interface IXof
        : IDigest
    {
#if NETCOREAPP2_1_OR_GREATER || NETSTANDARD2_1_OR_GREATER
        int OutputFinal(Span<byte> output);
#else
        int OutputFinal(byte[] output, int outOff, int outLen);
#endif
    }

    public class DataLengthException : Exception
    {
        public DataLengthException(string message) : base(message)
        {
        }
    }

    public class OutputLengthException : Exception
    {
        public OutputLengthException(string message) : base(message)
        {
        }
    }

    internal static class AesUtilities
    {
        public static IBlockCipher CreateEngine()
        {
            throw new NotImplementedException();
        }
    }
}

namespace Org.BouncyCastle.Crypto.Parameters
{
    public class ParametersWithIV : ICipherParameters
    {
        private readonly ICipherParameters _parameters;
        private readonly byte[] _iv;

        public ParametersWithIV(ICipherParameters parameters, byte[] iv)
        {
            _parameters = parameters;
            _iv = (byte[])iv.Clone();
        }

        public ICipherParameters Parameters
        {
            get { return _parameters; }
        }

        public byte[] GetIV()
        {
            return (byte[])_iv.Clone();
        }
    }

    public class ParametersWithContext : ICipherParameters
    {
        private readonly ICipherParameters _parameters;
        private readonly byte[] _context;

        public ParametersWithContext(ICipherParameters parameters, byte[] context)
        {
            _parameters = parameters;
            _context = (byte[])context.Clone();
        }

        public ICipherParameters Parameters
        {
            get { return _parameters; }
        }

        public byte[] GetContext()
        {
            return (byte[])_context.Clone();
        }

        public int ContextLength
        {
            get { return _context.Length; }
        }
    }
}

namespace Org.BouncyCastle.Crypto.Signers
{
    public interface ISigner
    {
    }

    internal static class Array
    {
        internal static void Copy(System.Array sourceArray, System.Array destinationArray, int length)
        {
            System.Array.Copy(sourceArray, destinationArray, length);
        }

        internal static void Copy(System.Array sourceArray, int sourceIndex, System.Array destinationArray, int destinationIndex, int length)
        {
            System.Array.Copy(sourceArray, sourceIndex, destinationArray, destinationIndex, length);
        }

        internal static T[] Empty<T>()
        {
            return new T[0];
        }
    }
}

namespace Org.BouncyCastle.Security
{
    public class SecureRandom
    {
        private readonly RandomNumberGenerator _rng = RandomNumberGenerator.Create();

        internal static byte[] GetNextBytes(SecureRandom random, int count)
        {
            if (random == null) throw new ArgumentNullException("random");
            byte[] tmp = new byte[count];
            random._rng.GetBytes(tmp);
            return tmp;
        }

#if NETCOREAPP2_1_OR_GREATER || NETSTANDARD2_1_OR_GREATER
        internal void NextBytes(Span<byte> buffer)
        {
            _rng.GetBytes(buffer);
        }
#endif

        internal void NextBytes(byte[] buffer)
        {
            _rng.GetBytes(buffer);
        }

        internal void NextBytes(byte[] buffer, int offset, int count)
        {
            byte[] tmp = new byte[count];
            _rng.GetBytes(tmp);
            tmp.CopyTo(buffer, offset);
            Array.Clear(tmp, 0, count);
        }
    }

    public static class ParameterUtilities
    {
        internal static ICipherParameters GetContext(ICipherParameters parameters, int minLen, int maxLen, out byte[] context)
        {
            var p = parameters as ParametersWithContext;
            if (p == null)
            {
                context = null;
                return parameters;
            }

            context = p.GetContext();
            return p.Parameters;
        }

        internal static ICipherParameters GetRandom(ICipherParameters parameters, out SecureRandom random)
        {
            var p = parameters as ParametersWithRandom;
            if (p == null)
            {
                random = null;
                return parameters;
            }

            random = p.Random;
            return p.Parameters;
        }

        internal static ICipherParameters IgnoreRandom(ICipherParameters parameters)
        {
            var p = parameters as ParametersWithRandom;
            if (p == null)
            {
                return parameters;
            }

            return p.Parameters;
        }
    }
}

namespace Org.BouncyCastle.Utilities
{
    public interface IMemoable
    {
    }
}

namespace Org.BouncyCastle.Asn1
{
    public class DerObjectIdentifier : IComparable, IEquatable<DerObjectIdentifier>
    {
        private readonly string _oid;

        public string Oid => _oid;

        public DerObjectIdentifier(string oid)
        {
            _oid = oid;
        }

        int IComparable.CompareTo(object obj) => CompareTo(obj as DerObjectIdentifier);

        bool IEquatable<DerObjectIdentifier>.Equals(DerObjectIdentifier other) => CompareTo(other) == 0;

        public override bool Equals(object obj) => CompareTo(obj as DerObjectIdentifier) == 0;

        private int CompareTo(DerObjectIdentifier other)
        {
            return other != null ? _oid.CompareTo(other._oid) : 1;
        }

        public override int GetHashCode()
        {
            return _oid.GetHashCode();
        }
    }
}

namespace Org.BouncyCastle.Math
{
    public class BigInteger
    {
        internal BigInteger(int sign, byte[] bytes)
        {
            throw new NotImplementedException();
        }

        public BigInteger(int sign, byte[] bytes, bool bigEndian)
        {
            throw new NotImplementedException();
        }

#if NETCOREAPP2_1_OR_GREATER || NETSTANDARD2_1_OR_GREATER
        public BigInteger(int sign, ReadOnlySpan<byte> bytes, bool bigEndian)
        {
            throw new NotImplementedException();
        }

        public int GetLengthofUInt32ArrayUnsigned()
        {
            throw new NotImplementedException();
        }

        [CLSCompliant(false)]
        public void ToUInt32ArrayLittleEndianUnsigned(Span<uint> output)
        {
            throw new NotImplementedException();
        }
#endif

        internal ulong LongValue { get; set; }
        internal int SignValue { get; set; }
        internal int BitLength { get; set; }
        internal uint IntValue { get; set; }

        internal BigInteger ShiftRight(int v)
        {
            throw new NotImplementedException();
        }
    }
}

namespace Org.BouncyCastle.Asn1.Nist
{
    internal struct NistObjectIdentifiers
    {
        public static readonly DerObjectIdentifier id_alg_ml_kem_512 = new DerObjectIdentifier("2.16.840.1.101.3.4.4.1");
        public static readonly DerObjectIdentifier id_alg_ml_kem_768 = new DerObjectIdentifier("2.16.840.1.101.3.4.4.2");
        public static readonly DerObjectIdentifier id_alg_ml_kem_1024 = new DerObjectIdentifier("2.16.840.1.101.3.4.4.3");

        public static readonly DerObjectIdentifier id_ml_dsa_44 = new DerObjectIdentifier("2.16.840.1.101.3.4.3.17");
        public static readonly DerObjectIdentifier id_ml_dsa_65 = new DerObjectIdentifier("2.16.840.1.101.3.4.3.18");
        public static readonly DerObjectIdentifier id_ml_dsa_87 = new DerObjectIdentifier("2.16.840.1.101.3.4.3.19");

        public static readonly DerObjectIdentifier id_hash_ml_dsa_44_with_sha512 = new DerObjectIdentifier("2.16.840.1.101.3.4.3.32");
        public static readonly DerObjectIdentifier id_hash_ml_dsa_65_with_sha512 = new DerObjectIdentifier("2.16.840.1.101.3.4.3.33");
        public static readonly DerObjectIdentifier id_hash_ml_dsa_87_with_sha512 = new DerObjectIdentifier("2.16.840.1.101.3.4.3.34");

        public static readonly DerObjectIdentifier IdSha512 = new DerObjectIdentifier("2.16.840.1.101.3.4.2.3");
    }
}

#if NET35 || NET40
namespace Org.BouncyCastle.Utilities
{
    internal static class ArrayExtensions
    {
        extension(Array)
        {
            public static T[] Empty<T>() => [];
        }
    }
}
#endif

namespace Org.BouncyCastle.Utilities.Collections
{
    internal class CollectionUtilities
    {
        internal static T GetValueOrNull<T>(Dictionary<string, T> dictionary, string name)
        {
            throw new NotImplementedException();
        }

        internal static IDictionary<T, P> ReadOnly<T, P>(Dictionary<T, P> dictionary)
        {
            return dictionary;
        }
    }
}

namespace Org.BouncyCastle.Pqc.Crypto.SphincsPlus
{
}

namespace Org.BouncyCastle.Math.Raw
{
}

#if NETFRAMEWORK
namespace System.Threading
{
    internal class Volatile
    {
        internal static TValue Read<TValue>(ref TValue value) where TValue : class
        {
            return value;
        }
    }
}
#endif

#if NET35
namespace System
{
    internal class Tuple<T1, T2>
    {
    }

    internal static class Tuple
    {
        internal static Tuple<T1, T2> Create<T1, T2>(T1 item1, T2 item2)
        {
            throw new NotImplementedException();
        }
    }
}
#endif
