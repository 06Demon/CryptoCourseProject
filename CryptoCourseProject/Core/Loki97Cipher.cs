using System.Buffers.Binary;
using System.Numerics;

namespace Coursework;

public sealed class Loki97Cipher : IBlockCipher
{
    private const int Rounds = 16;
    private const ulong Delta = 0x9E3779B97F4A7C15;
    private static readonly byte[] S1 = BuildSBox(13, 0x2911);
    private static readonly byte[] S2 = BuildSBox(11, 0xAA7);
    private static readonly ulong[][] Permutation = BuildPermutation();
    private ulong[]? _subkeys;

    public int BlockSize => 16;

    public void SetKey(byte[] key)
    {
        ArgumentNullException.ThrowIfNull(key);
        if (key.Length is not (16 or 24 or 32))
            throw new ArgumentException("Для LOKI97 требуется 16, 24 или 32 байта ключа.", nameof(key));

        ulong k4 = BinaryPrimitives.ReadUInt64BigEndian(key);
        ulong k3 = BinaryPrimitives.ReadUInt64BigEndian(key.AsSpan(8));
        ulong k2 = key.Length >= 24
            ? BinaryPrimitives.ReadUInt64BigEndian(key.AsSpan(16))
            : RoundFunction(k3, k4);
        ulong k1 = key.Length == 32
            ? BinaryPrimitives.ReadUInt64BigEndian(key.AsSpan(24))
            : RoundFunction(k4, k3);

        var subkeys = new ulong[3 * Rounds];
        for (int i = 0; i < subkeys.Length; i++)
        {
            ulong next = k4 ^ RoundFunction(unchecked(k1 + k3 + (ulong)(i + 1) * Delta), k2);
            subkeys[i] = next;
            (k4, k3, k2, k1) = (k3, k2, k1, next);
        }
        Volatile.Write(ref _subkeys, subkeys);
    }

    public byte[] EncryptBlock(byte[] block)
    {
        ArgumentNullException.ThrowIfNull(block);
        var result = new byte[BlockSize];
        EncryptBlock(block, result);
        return result;
    }

    void IBlockCipher.EncryptBlock(Span<byte> block) => EncryptBlock(block, block);

    private void EncryptBlock(ReadOnlySpan<byte> block, Span<byte> output)
    {
        ulong[] subkeys = GetSubkeys(block.Length);
        ulong left = BinaryPrimitives.ReadUInt64BigEndian(block);
        ulong right = BinaryPrimitives.ReadUInt64BigEndian(block[8..]);
        for (int i = 0; i < subkeys.Length; i += 3)
        {
            ulong sum = unchecked(right + subkeys[i]);
            (left, right) = (unchecked(sum + subkeys[i + 2]), left ^ RoundFunction(sum, subkeys[i + 1]));
        }
        WriteBlock(right, left, output);
    }

    public byte[] DecryptBlock(byte[] block)
    {
        ArgumentNullException.ThrowIfNull(block);
        ulong[] subkeys = GetSubkeys(block.Length);
        ulong right = BinaryPrimitives.ReadUInt64BigEndian(block);
        ulong left = BinaryPrimitives.ReadUInt64BigEndian(block.AsSpan(8));
        for (int i = subkeys.Length - 3; i >= 0; i -= 3)
        {
            ulong sum = unchecked(left - subkeys[i + 2]);
            (left, right) = (right ^ RoundFunction(sum, subkeys[i + 1]), unchecked(sum - subkeys[i]));
        }
        var result = new byte[BlockSize];
        WriteBlock(left, right, result);
        return result;
    }

   
    private static ulong RoundFunction(ulong data, ulong key)
    {
        uint al = (uint)(data >> 32);
        uint ar = (uint)data;
        uint br = (uint)key;

        uint high = (al & ~br) | (ar & br);
        uint low  = (ar & ~br) | (al & br);
        ulong d = ((ulong)high << 32) | low;

        byte[] s = new byte[8];

        ulong dRot = (d << 8) | (d >> 56);

        s[0] = S1[(int)(dRot & 0x1FFF)];
        s[1] = S2[(int)((d >> 48) & 0x7FF)];
        s[2] = S1[(int)((d >> 40) & 0x1FFF)];
        s[3] = S2[(int)((d >> 32) & 0x7FF)];
        s[4] = S2[(int)((d >> 24) & 0x7FF)];
        s[5] = S1[(int)((d >> 16) & 0x1FFF)];
        s[6] = S2[(int)((d >> 8) & 0x7FF)];
        s[7] = S1[(int)(d & 0x1FFF)];

        ulong e = 0;
        for (int k = 0; k < 8; k++)
        {
            for (int j = 0; j < 8; j++)
            {
                e |= (ulong)((s[k] >> j) & 1) << (8 * j + k);
            }
        }

        uint kh = (uint)(key >> 32);
        byte[] output = new byte[8];

        output[0] = S2[(int)((((kh >> 29) & 0x7) << 8) | (byte)(e >> 56))];
        output[1] = S2[(int)((((kh >> 26) & 0x7) << 8) | (byte)(e >> 48))];
        output[2] = S1[(int)((((kh >> 21) & 0x1F) << 8) | (byte)(e >> 40))];
        output[3] = S1[(int)((((kh >> 16) & 0x1F) << 8) | (byte)(e >> 32))];
        output[4] = S2[(int)((((kh >> 13) & 0x7) << 8) | (byte)(e >> 24))];
        output[5] = S2[(int)((((kh >> 10) & 0x7) << 8) | (byte)(e >> 16))];
        output[6] = S1[(int)((((kh >> 5) & 0x1F) << 8) | (byte)(e >> 8))];
        output[7] = S1[(int)(((kh & 0x1F) << 8) | (byte)e)];

        return BinaryPrimitives.ReadUInt64BigEndian(output);
    }


    
    private static ulong[][] BuildPermutation()
    {
        var permutation = new ulong[8][];

        for (int sourceByte = 0; sourceByte < 8; sourceByte++)
        {
            var row = new ulong[256];

            for (int value = 0; value < row.Length; value++)
            {
                for (int bit = 0; bit < 8; bit++)
                {
                    row[value] |= (ulong)((value >> bit) & 1)
                        << (7 * bit + sourceByte);
                }
            }

            permutation[sourceByte] = row;
        }

        return permutation;
    }


    private static byte[] BuildSBox(int degree, int polynomial)
    {
        int size = 1 << degree;
        var box = new byte[size];
        for (int i = 0; i < size; i++)
        {
            int x = i ^ (size - 1);
            int square = Multiply(x, x, size, polynomial);
            box[i] = (byte)Multiply(square, x, size, polynomial);
        }
        return box;
    }

    private static int Multiply(int a, int b, int size, int polynomial)
    {
        int product = 0;
        while (b != 0)
        {
            if ((b & 1) != 0)
                product ^= a;
            b >>= 1;
            a <<= 1;
            if ((a & size) != 0)
                a ^= polynomial;
        }
        return product;
    }

    private ulong[] GetSubkeys(int blockLength)
    {
        if (blockLength != BlockSize)
            throw new ArgumentException("Размер блока LOKI97 должен быть 16 байт.", "block");
        return Volatile.Read(ref _subkeys)
            ?? throw new InvalidOperationException("Сначала задайте ключ методом SetKey.");
    }

    private static void WriteBlock(ulong first, ulong second, Span<byte> output)
    {
        BinaryPrimitives.WriteUInt64BigEndian(output, first);
        BinaryPrimitives.WriteUInt64BigEndian(output[8..], second);
    }
}
