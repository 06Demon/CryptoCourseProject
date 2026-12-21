using System;

namespace CryptoLab
{
    public static class PaddingHelper
    {
        public static byte[] Pad(byte[] data, int blockSize, PaddingMode mode)
        {
            if (data == null) data = Array.Empty<byte>();

            if (mode == PaddingMode.Zeros)
            {
                int pad = (blockSize - (data.Length % blockSize)) % blockSize;
                if (pad == 0) return (byte[])data.Clone();
                byte[] z = new byte[data.Length + pad];
                Buffer.BlockCopy(data, 0, z, 0, data.Length);
                return z;
            }

            int padBytes = blockSize - (data.Length % blockSize);
            if (padBytes == 0) padBytes = blockSize;

            byte[] result = new byte[data.Length + padBytes];
            Buffer.BlockCopy(data, 0, result, 0, data.Length);

            switch (mode)
            {
                case PaddingMode.ANSIX923:
                    result[result.Length - 1] = (byte)padBytes;
                    break;

                case PaddingMode.PKCS7:
                    for (int i = data.Length; i < result.Length; i++)
                        result[i] = (byte)padBytes;
                    break;

                case PaddingMode.ISO10126:
                    var rng = new Random();
                    for (int i = data.Length; i < result.Length - 1; i++)
                        result[i] = (byte)rng.Next(256);
                    result[result.Length - 1] = (byte)padBytes;
                    break;
            }
            return result;
        }

        public static byte[] Unpad(byte[] data, int blockSize, PaddingMode mode)
        {
            if (data == null || data.Length == 0) return data;

            if (mode == PaddingMode.Zeros)
            {
                int end = data.Length;
                while (end > 0 && data[end - 1] == 0) end--;
                byte[] r = new byte[end];
                Buffer.BlockCopy(data, 0, r, 0, end);
                return r;
            }

            int padLen = data[data.Length - 1];
            if (padLen < 1 || padLen > blockSize || padLen > data.Length)
                throw new InvalidOperationException("Wrong padding");

            byte[] result = new byte[data.Length - padLen];
            Buffer.BlockCopy(data, 0, result, 0, result.Length);
            return result;
        }
    }
}