using System;

namespace CryptoLab
{
    public interface IRoundFunction
    {
        byte[] Transform(byte[] block, byte[] roundKey);
    }

    public class SimpleRoundFunction : IRoundFunction
    {
        public byte[] Transform(byte[] block, byte[] roundKey)
        {
            if (block == null) throw new ArgumentNullException(nameof(block));
            if (roundKey == null) throw new ArgumentNullException(nameof(roundKey));

            byte[] r = new byte[block.Length];
            for (int i = 0; i < block.Length; i++)
                r[i] = (byte)~(block[i] ^ roundKey[i % roundKey.Length]);
            return r;
        }
    }

    public class DESRoundFunction : IRoundFunction
    {
        public byte[] Transform(byte[] block, byte[] roundKey)
        {
            if (block == null || block.Length != 4)
                throw new ArgumentException("Block must be 4 bytes", nameof(block));
            if (roundKey == null || roundKey.Length != 6)
                throw new ArgumentException("RKey must be 6 bytes", nameof(roundKey));

            byte[] expanded = BitPermutation.Permute(block, DESConstants.E, false, 1);

            byte[] xored = new byte[6];
            for (int i = 0; i < 6; i++)
                xored[i] = (byte)(expanded[i] ^ roundKey[i]);

            byte[] sOut = new byte[4];
            for (int i = 0; i < 8; i++)
            {
                int bits = 0;
                for (int j = 0; j < 6; j++)
                    bits = (bits << 1) | BitPermutation.GetBit(xored, i * 6 + j, false);

                int row = (((bits >> 5) & 1) << 1) | (bits & 1);
                int col = (bits >> 1) & 0b1111;
                int val = DESConstants.SBoxes[i][row, col];

                for (int j = 0; j < 4; j++)
                    BitPermutation.SetBit(sOut, i * 4 + j, (val >> (3 - j)) & 1, false);
            }

            return BitPermutation.Permute(sOut, DESConstants.P, false, 1);
        }
    }
}