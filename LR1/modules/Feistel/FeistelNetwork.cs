using System;

namespace CryptoLab
{
    public class FeistelNetwork : ISymmetricCipher
    {
        private readonly IKeyExpander _keyExpander;
        private readonly IRoundFunction _roundFunction;
        private byte[][] _roundKeys;

        public int BlockSize { get; }

        public FeistelNetwork(IKeyExpander keyExpander, IRoundFunction roundFunction, int blockSize)
        {
            if (keyExpander == null)   throw new ArgumentNullException(nameof(keyExpander));
            if (roundFunction == null) throw new ArgumentNullException(nameof(roundFunction));
            if (blockSize < 2)         throw new ArgumentException("BlockSize must be >= 2", nameof(blockSize));
            if (blockSize % 2 != 0)    throw new ArgumentException("BlockSize must be even", nameof(blockSize));

            _keyExpander = keyExpander;
            _roundFunction = roundFunction;
            BlockSize = blockSize;
        }

        public void SetKey(byte[] key)
        {
            if (key == null) throw new ArgumentNullException(nameof(key));

            _roundKeys = _keyExpander.ExpandKey(key);

            if (_roundKeys == null || _roundKeys.Length == 0)
                throw new InvalidOperationException("Problem with ExpandKey");
        }

        public byte[] EncryptBlock(byte[] block) => RunRounds(block, reverse: false);

        public byte[] DecryptBlock(byte[] block) => RunRounds(block, reverse: true);

        private byte[] RunRounds(byte[] block, bool reverse)
        {
            if (block == null) throw new ArgumentNullException(nameof(block));
            if (block.Length != BlockSize)
                throw new ArgumentException($"Block must be {BlockSize} bytes", nameof(block));
            if (_roundKeys == null)
                throw new InvalidOperationException("RKeys is null");

            int half = BlockSize / 2;
            byte[] L = new byte[half];
            byte[] R = new byte[half];
            Buffer.BlockCopy(block, 0, L, 0, half);
            Buffer.BlockCopy(block, half, R, 0, half);

            int n = _roundKeys.Length;
            for (int step = 0; step < n; step++)
            {
                int i = reverse ? (n - 1 - step) : step;
                byte[] f = _roundFunction.Transform(R, _roundKeys[i]);

                if (f == null || f.Length != half)
                    throw new InvalidOperationException("Problem with Transform");

                byte[] newR = Xor(L, f);
                L = R;
                R = newR;
            }

            byte[] result = new byte[BlockSize];
            Buffer.BlockCopy(R, 0, result, 0, half);
            Buffer.BlockCopy(L, 0, result, half, half);
            return result;
        }

        private static byte[] Xor(byte[] a, byte[] b)
        {
            byte[] r = new byte[a.Length];
            for (int i = 0; i < a.Length; i++) r[i] = (byte)(a[i] ^ b[i]);
            return r;
        }
    }
}