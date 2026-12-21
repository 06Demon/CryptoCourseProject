using System;
using System.IO;
using System.Threading.Tasks;

namespace CryptoLab
{
    public class SymmetricCipherContext
    {
        private readonly ISymmetricCipher _cipher;
        private readonly CipherMode _mode;
        private readonly PaddingMode _padding;
        private readonly byte[] _iv;
        private readonly object[] _extra;
        private readonly int _blockSize;

        public SymmetricCipherContext(
            ISymmetricCipher cipher,
            byte[] key,
            CipherMode mode,
            PaddingMode padding,
            byte[] iv = null,
            params object[] extra)
        {
            if (cipher == null) throw new ArgumentNullException(nameof(cipher));
            if (key == null) throw new ArgumentNullException(nameof(key));

            _cipher = cipher;
            _mode = mode;
            _padding = padding;
            _iv = iv;
            _extra = extra ?? Array.Empty<object>();
            _blockSize = cipher.BlockSize;

            cipher.SetKey(key);

            if (NeedsIV(mode))
            {
                if (_iv == null)
                    throw new ArgumentException("IV required");
                if (_iv.Length != _blockSize)
                    throw new ArgumentException("Wrong IV length");
            }
        }

        private static bool NeedsIV(CipherMode m) => m != CipherMode.ECB;

        public void Encrypt(byte[] input, ref byte[] output)
            => output = Process(input, encrypt: true);

        public void Decrypt(byte[] input, ref byte[] output)
            => output = Process(input, encrypt: false);

        public void EncryptFile(string inPath, string outPath)
            => File.WriteAllBytes(outPath, Process(File.ReadAllBytes(inPath), true));

        public void DecryptFile(string inPath, string outPath)
            => File.WriteAllBytes(outPath, Process(File.ReadAllBytes(inPath), false));

        public Task<byte[]> EncryptAsync(byte[] input)
            => Task.Run(() => Process(input, encrypt: true));

        public Task<byte[]> DecryptAsync(byte[] input)
            => Task.Run(() => Process(input, encrypt: false));

        public async Task EncryptFileAsync(string inPath, string outPath)
        {
            byte[] data = await File.ReadAllBytesAsync(inPath).ConfigureAwait(false);
            byte[] result = await Task.Run(() => Process(data, true)).ConfigureAwait(false);
            await File.WriteAllBytesAsync(outPath, result).ConfigureAwait(false);
        }

        public async Task DecryptFileAsync(string inPath, string outPath)
        {
            byte[] data = await File.ReadAllBytesAsync(inPath).ConfigureAwait(false);
            byte[] result = await Task.Run(() => Process(data, false)).ConfigureAwait(false);
            await File.WriteAllBytesAsync(outPath, result).ConfigureAwait(false);
        }

        private byte[] Process(byte[] input, bool encrypt)
        {
            if (input == null) throw new ArgumentNullException(nameof(input));

            byte[] data = encrypt
                ? PaddingHelper.Pad(input, _blockSize, _padding)
                : (byte[])input.Clone();

            if (data.Length % _blockSize != 0)
                throw new ArgumentException("Data length not multiple of block size");

            int blockCount = data.Length / _blockSize;
            byte[] result = new byte[data.Length];

            switch (_mode)
            {
                case CipherMode.ECB:         ProcessECB(data, result, blockCount, encrypt); break;
                case CipherMode.CBC:         ProcessCBC(data, result, blockCount, encrypt); break;
                case CipherMode.PCBC:        ProcessPCBC(data, result, blockCount, encrypt); break;
                case CipherMode.CFB:         ProcessCFB(data, result, blockCount, encrypt); break;
                case CipherMode.OFB:         ProcessOFB(data, result, blockCount); break;
                case CipherMode.CTR:         ProcessCTR(data, result, blockCount); break;
                case CipherMode.RandomDelta: ProcessRandomDelta(data, result, blockCount); break;
            }

            return encrypt ? result : PaddingHelper.Unpad(result, _blockSize, _padding);
        }

        private void ProcessECB(byte[] data, byte[] result, int blockCount, bool encrypt)
        {
            Parallel.For(0, blockCount, i =>
            {
                byte[] block = new byte[_blockSize];
                Buffer.BlockCopy(data, i * _blockSize, block, 0, _blockSize);
                byte[] outBlock = encrypt
                    ? _cipher.EncryptBlock(block)
                    : _cipher.DecryptBlock(block);
                Buffer.BlockCopy(outBlock, 0, result, i * _blockSize, _blockSize);
            });
        }

        private void ProcessCBC(byte[] data, byte[] result, int blockCount, bool encrypt)
        {
            byte[] prev = (byte[])_iv.Clone();
            for (int i = 0; i < blockCount; i++)
            {
                byte[] cur = new byte[_blockSize];
                Buffer.BlockCopy(data, i * _blockSize, cur, 0, _blockSize);

                byte[] outBlock;
                if (encrypt)
                {
                    outBlock = _cipher.EncryptBlock(Xor(cur, prev));
                    prev = outBlock;
                }
                else
                {
                    outBlock = Xor(_cipher.DecryptBlock(cur), prev);
                    prev = cur;
                }
                Buffer.BlockCopy(outBlock, 0, result, i * _blockSize, _blockSize);
            }
        }

        private void ProcessPCBC(byte[] data, byte[] result, int blockCount, bool encrypt)
        {
            byte[] prevC = (byte[])_iv.Clone();
            byte[] prevP = new byte[_blockSize];
            for (int i = 0; i < blockCount; i++)
            {
                byte[] cur = new byte[_blockSize];
                Buffer.BlockCopy(data, i * _blockSize, cur, 0, _blockSize);

                byte[] outBlock;
                if (encrypt)
                {
                    outBlock = _cipher.EncryptBlock(Xor(Xor(cur, prevC), prevP));
                    prevP = cur;
                    prevC = outBlock;
                }
                else
                {
                    outBlock = Xor(Xor(_cipher.DecryptBlock(cur), prevC), prevP);
                    prevP = outBlock;
                    prevC = cur;
                }
                Buffer.BlockCopy(outBlock, 0, result, i * _blockSize, _blockSize);
            }
        }

        private void ProcessCFB(byte[] data, byte[] result, int blockCount, bool encrypt)
        {
            byte[] prev = (byte[])_iv.Clone();
            for (int i = 0; i < blockCount; i++)
            {
                byte[] cur = new byte[_blockSize];
                Buffer.BlockCopy(data, i * _blockSize, cur, 0, _blockSize);

                byte[] ks = _cipher.EncryptBlock(prev);
                byte[] outBlock = Xor(cur, ks);
                prev = encrypt ? outBlock : cur;
                Buffer.BlockCopy(outBlock, 0, result, i * _blockSize, _blockSize);
            }
        }

        private void ProcessOFB(byte[] data, byte[] result, int blockCount)
        {
            byte[] fb = (byte[])_iv.Clone();
            for (int i = 0; i < blockCount; i++)
            {
                fb = _cipher.EncryptBlock(fb);
                byte[] cur = new byte[_blockSize];
                Buffer.BlockCopy(data, i * _blockSize, cur, 0, _blockSize);
                Buffer.BlockCopy(Xor(cur, fb), 0, result, i * _blockSize, _blockSize);
            }
        }

        private void ProcessCTR(byte[] data, byte[] result, int blockCount)
        {
            byte[] ks = new byte[blockCount * _blockSize];

            Parallel.For(0, blockCount, i =>
            {
                byte[] counter = (byte[])_iv.Clone();
                AddCounter(counter, (ulong)i);
                Buffer.BlockCopy(_cipher.EncryptBlock(counter), 0, ks, i * _blockSize, _blockSize);
            });

            for (int i = 0; i < data.Length; i++)
                result[i] = (byte)(data[i] ^ ks[i]);
        }

        private void ProcessRandomDelta(byte[] data, byte[] result, int blockCount)
        {
            if (blockCount == 0) return;

            byte[] delta = _extra.Length > 0 && _extra[0] is byte[] d && d.Length == _blockSize
                ? d
                : DefaultDelta(_blockSize);

            byte[][] counters = new byte[blockCount][];
            counters[0] = (byte[])_iv.Clone();
            for (int i = 1; i < blockCount; i++)
            {
                counters[i] = (byte[])counters[i - 1].Clone();
                AddCounter(counters[i], delta);
            }

            byte[] ks = new byte[blockCount * _blockSize];
            Parallel.For(0, blockCount, i =>
            {
                Buffer.BlockCopy(_cipher.EncryptBlock(counters[i]), 0, ks, i * _blockSize, _blockSize);
            });

            for (int i = 0; i < data.Length; i++)
                result[i] = (byte)(data[i] ^ ks[i]);
        }

        private static byte[] Xor(byte[] a, byte[] b)
        {
            byte[] r = new byte[a.Length];
            for (int i = 0; i < a.Length; i++) r[i] = (byte)(a[i] ^ b[i]);
            return r;
        }

        private static void AddCounter(byte[] counter, ulong value)
        {
            ulong carry = value;
            for (int i = counter.Length - 1; i >= 0 && carry > 0; i--)
            {
                ulong sum = counter[i] + (carry & 0xFF);
                counter[i] = (byte)(sum & 0xFF);
                carry = (carry >> 8) + (sum >> 8);
            }
        }

        private static void AddCounter(byte[] counter, byte[] delta)
        {
            int carry = 0;
            for (int i = counter.Length - 1; i >= 0; i--)
            {
                int sum = counter[i] + delta[i] + carry;
                counter[i] = (byte)(sum & 0xFF);
                carry = sum >> 8;
            }
        }

        private static byte[] DefaultDelta(int size)
        {
            byte[] d = new byte[size];
            d[size - 1] = 1;
            return d;
        }
    }
}
