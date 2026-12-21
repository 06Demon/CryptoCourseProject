using System;

namespace CryptoLab
{
    public class DESAsRoundFunctionAdapter : IRoundFunction
    {
        public byte[] Transform(byte[] block, byte[] roundKey)
        {
            if (block == null || block.Length != 8)
                throw new ArgumentException("Block must be 8 bytes", nameof(block));
            if (roundKey == null || roundKey.Length != 16)
                throw new ArgumentException("RoundKey must be 16 bytes", nameof(roundKey));

            byte[] rkL = new byte[8];
            byte[] rkR = new byte[8];
            Buffer.BlockCopy(roundKey, 0, rkL, 0, 8);
            Buffer.BlockCopy(roundKey, 8, rkR, 0, 8);

            byte[] xored = new byte[8];
            for (int i = 0; i < 8; i++)
                xored[i] = (byte)(block[i] ^ rkL[i]);

            var des = new DESCipher(); 
            des.SetKey(rkR);
            return des.EncryptBlock(xored);
        }
    }

    public class DEALKeyExpander : IKeyExpander
    {
        private const int Rounds   = 6;
        private const int KeySize  = 16;

        private static readonly byte[] C1 = { 0x01,0x23,0x45,0x67,0x89,0xAB,0xCD,0xEF };
        private static readonly byte[] C2 = { 0x23,0x45,0x67,0x89,0xAB,0xCD,0xEF,0x01 };

        public byte[][] ExpandKey(byte[] key)
        {
            if (key == null || key.Length != KeySize)
                throw new ArgumentException("DEAL key must be 16 bytes", nameof(key));

            byte[] K1 = new byte[8];
            byte[] K2 = new byte[8];
            Buffer.BlockCopy(key, 0, K1, 0, 8);
            Buffer.BlockCopy(key, 8, K2, 0, 8);

            var des = new DESCipher();
            byte[][] rk = new byte[Rounds][];

            des.SetKey(K1); byte[] partL = des.EncryptBlock(C1);
            des.SetKey(K2); byte[] partR = des.EncryptBlock(C2);
            rk[0] = Concat(partL, partR);

            for (int i = 1; i < Rounds; i++)
            {
                byte[] prevL = new byte[8];
                byte[] prevR = new byte[8];
                Buffer.BlockCopy(rk[i - 1], 0, prevL, 0, 8);
                Buffer.BlockCopy(rk[i - 1], 8, prevR, 0, 8);

                des.SetKey(K1); byte[] newL = des.EncryptBlock(prevL);
                des.SetKey(K2); byte[] newR = des.EncryptBlock(prevR);
                rk[i] = Concat(newL, newR);
            }
            return rk;
        }

        private static byte[] Concat(byte[] a, byte[] b)
        {
            byte[] r = new byte[a.Length + b.Length];
            Buffer.BlockCopy(a, 0, r, 0, a.Length);
            Buffer.BlockCopy(b, 0, r, a.Length, b.Length);
            return r;
        }
    }

    public class DEALCipher : ISymmetricCipher
    {
        private readonly FeistelNetwork _feistel;

        public int BlockSize => 16;

        public DEALCipher()
        {
            _feistel = new FeistelNetwork(
                new DEALKeyExpander(),
                new DESAsRoundFunctionAdapter(),
                blockSize: 16);
        }

        public void SetKey(byte[] key) => _feistel.SetKey(key);

        public byte[] EncryptBlock(byte[] block)
        {
            if (block == null || block.Length != 16)
                throw new ArgumentException("Block must be 16 bytes", nameof(block));
            return _feistel.EncryptBlock(block);
        }

        public byte[] DecryptBlock(byte[] block)
        {
            if (block == null || block.Length != 16)
                throw new ArgumentException("Block must be 16 bytes", nameof(block));
            return _feistel.DecryptBlock(block);
        }
    }
}