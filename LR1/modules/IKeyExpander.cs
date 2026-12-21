using System;

namespace CryptoLab
{
    public interface IKeyExpander
    {
        byte[][] ExpandKey(byte[] key);
    }

    public class SimpleKeyExpander : IKeyExpander
    {
        private readonly int _rounds;
        private readonly int _roundKeySize;

        public SimpleKeyExpander(int rounds, int roundKeySize)
        {
            _rounds = rounds;
            _roundKeySize = roundKeySize;
        }

        public byte[][] ExpandKey(byte[] key)
        {
            if (key == null) throw new ArgumentNullException(nameof(key));

            byte[][] rk = new byte[_rounds][];
            for (int r = 0; r < _rounds; r++)
            {
                rk[r] = new byte[_roundKeySize];
                for (int i = 0; i < _roundKeySize; i++)
                    rk[r][i] = (byte)(key[i % key.Length] ^ (byte)(r + 1));
            }
            return rk;
        }
    }

    public class DESKeyExpander : IKeyExpander
    {
        public byte[][] ExpandKey(byte[] key)
        {
            if (key == null || key.Length != 8)
                throw new ArgumentException("Key must be 8 bytes", nameof(key));

            byte[] key56 = BitPermutation.Permute(key, DESConstants.PC1, false, 1);

            int[] C = new int[28];
            int[] D = new int[28];
            for (int i = 0; i < 28; i++) C[i] = BitPermutation.GetBit(key56, i,      false);
            for (int i = 0; i < 28; i++) D[i] = BitPermutation.GetBit(key56, 28 + i, false);

            byte[][] roundKeys = new byte[16][];
            for (int r = 0; r < 16; r++)
            {
                C = RotateLeft(C, DESConstants.Shifts[r]);
                D = RotateLeft(D, DESConstants.Shifts[r]);

                byte[] CD = new byte[7];
                for (int i = 0; i < 28; i++) BitPermutation.SetBit(CD, i,      C[i], false);
                for (int i = 0; i < 28; i++) BitPermutation.SetBit(CD, 28 + i, D[i], false);

                roundKeys[r] = BitPermutation.Permute(CD, DESConstants.PC2, false, 1);
            }
            return roundKeys;
        }

        private static int[] RotateLeft(int[] a, int shift)
        {
            int n = a.Length;
            int[] r = new int[n];
            for (int i = 0; i < n; i++)
                r[i] = a[(i + shift) % n];
            return r;
        }
    }
}