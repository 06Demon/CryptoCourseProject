using System;

namespace CryptoLab
{
    public static class BitPermutation
    {
        public static byte[] Permute(byte[] data, int[] pBlock, bool lsbFirst, int startBit)
        {
            int totalBits = data.Length * 8;
            int outBits = pBlock.Length;
            int outBytes = (outBits + 7) / 8;
            byte[] result = new byte[outBytes];

            if (outBits == 0) throw new ArgumentException("pblock null");

            for (int i = 0; i < outBits; i++)
            {
                int bitIdx = pBlock[i] - startBit;
                if (bitIdx < 0 || bitIdx >= totalBits)
                    throw new ArgumentException($"idx {pBlock[i]} out of range");

                int bit = GetBit(data, bitIdx, lsbFirst);
                SetBit(result, i, bit, lsbFirst);
            }
            return result;
        }

        public static int GetBit(byte[] data, int bitIndex, bool lsbFirst)
        {
            int byteIndex = bitIndex / 8;
            int bitInByte = lsbFirst ? (bitIndex % 8) : (7 - (bitIndex % 8));
            return (data[byteIndex] >> bitInByte) & 1;
        }

        public static void SetBit(byte[] data, int bitIndex, int value, bool lsbFirst)
        {
            int byteIndex = bitIndex / 8;
            int bitInByte = lsbFirst ? (bitIndex % 8) : (7 - (bitIndex % 8));
            if (value != 0) data[byteIndex] |=  (byte)(1 << bitInByte);
            else data[byteIndex] &= (byte)~(1 << bitInByte);
        }
    }
}