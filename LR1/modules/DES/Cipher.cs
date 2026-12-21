using System;

namespace CryptoLab
{
    public class DESCipher : ISymmetricCipher
    {
        private readonly FeistelNetwork _feistel;

        public int BlockSize => 8;

        public DESCipher()
        {
            _feistel = new FeistelNetwork(
                new DESKeyExpander(),
                new DESRoundFunction(),
                blockSize: 8);
        }

        public void SetKey(byte[] key) => _feistel.SetKey(key);

        public byte[] EncryptBlock(byte[] block)
        {
            if (block == null || block.Length != 8)
                throw new ArgumentException("Block must be 8 bytes", nameof(block));

            byte[] ip    = BitPermutation.Permute(block, DESConstants.IP, false, 1);
            byte[] inner = _feistel.EncryptBlock(ip);
            return BitPermutation.Permute(inner, DESConstants.FP, false, 1);
        }

        public byte[] DecryptBlock(byte[] block)
        {
            if (block == null || block.Length != 8)
                throw new ArgumentException("Block must be 8 bytes", nameof(block));

            byte[] ip    = BitPermutation.Permute(block, DESConstants.IP, false, 1);
            byte[] inner = _feistel.DecryptBlock(ip);
            return BitPermutation.Permute(inner, DESConstants.FP, false, 1);
        }
    }
}