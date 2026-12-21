using System.Buffers.Binary;
using System.Numerics;

namespace Coursework;

public sealed class Rc5Cipher : IBlockCipher
{
    private const int Rounds = 12;
    private const uint P = 0xB7E15163;
    private const uint Q = 0x9E3779B9;
    private uint[]? _subkeys;

    public int BlockSize => 8;

    public void SetKey(byte[] key)
    {
        ArgumentNullException.ThrowIfNull(key);
        if (key.Length != 16)
            throw new ArgumentException("Для RC5-32/12/16 требуется 16 байт ключа.", nameof(key));

        unchecked
        {
            Span<uint> words = stackalloc uint[4];
            for (int i = 0; i < words.Length; i++)
                words[i] = BinaryPrimitives.ReadUInt32LittleEndian(key.AsSpan(i * 4));

            var subkeys = new uint[2 * (Rounds + 1)];
            subkeys[0] = P;
            for (int i = 1; i < subkeys.Length; i++)
                subkeys[i] = subkeys[i - 1] + Q;

            uint a = 0, b = 0;
            int s = 0, l = 0;
            for (int i = 0; i < 3 * Math.Max(subkeys.Length, words.Length); i++)
            {
                a = subkeys[s] = BitOperations.RotateLeft(subkeys[s] + a + b, 3);
                b = words[l] = BitOperations.RotateLeft(words[l] + a + b, (int)(a + b));
                s = (s + 1) % subkeys.Length;
                l = (l + 1) % words.Length;
            }
            Volatile.Write(ref _subkeys, subkeys);
        }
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
        uint[] subkeys = GetSubkeys(block.Length);
        unchecked
        {
            uint a = BinaryPrimitives.ReadUInt32LittleEndian(block) + subkeys[0];
            uint b = BinaryPrimitives.ReadUInt32LittleEndian(block[4..]) + subkeys[1];
            for (int i = 1; i <= Rounds; i++)
            {
                a = BitOperations.RotateLeft(a ^ b, (int)b) + subkeys[2 * i];
                b = BitOperations.RotateLeft(b ^ a, (int)a) + subkeys[2 * i + 1];
            }
            WriteBlock(a, b, output);
        }
    }

    public byte[] DecryptBlock(byte[] block)
    {
        ArgumentNullException.ThrowIfNull(block);
        uint[] subkeys = GetSubkeys(block.Length);
        unchecked
        {
            uint a = BinaryPrimitives.ReadUInt32LittleEndian(block);
            uint b = BinaryPrimitives.ReadUInt32LittleEndian(block.AsSpan(4));
            for (int i = Rounds; i >= 1; i--)
            {
                b = BitOperations.RotateRight(b - subkeys[2 * i + 1], (int)a) ^ a;
                a = BitOperations.RotateRight(a - subkeys[2 * i], (int)b) ^ b;
            }
            var result = new byte[BlockSize];
            WriteBlock(a - subkeys[0], b - subkeys[1], result);
            return result;
        }
    }

    private uint[] GetSubkeys(int blockLength)
    {
        if (blockLength != BlockSize)
            throw new ArgumentException("Размер блока RC5 должен быть 8 байт.", "block");
        return Volatile.Read(ref _subkeys)
            ?? throw new InvalidOperationException("Сначала задайте ключ методом SetKey.");
    }

    private static void WriteBlock(uint a, uint b, Span<byte> output)
    {
        BinaryPrimitives.WriteUInt32LittleEndian(output, a);
        BinaryPrimitives.WriteUInt32LittleEndian(output[4..], b);
    }
}
