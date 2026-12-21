using Coursework;

var tests = new[]
{
    new CipherTest(
        "LOKI97",
        key =>
        {
            var cipher = new Loki97Cipher();
            cipher.SetKey(key);
            return (cipher.EncryptBlock, cipher.DecryptBlock);
        },
        "000102030405060708090A0B0C0D0E0F101112131415161718191A1B1C1D1E1F",
        "000102030405060708090A0B0C0D0E0F",
        "75080E359F10FE640144B35C57128DAD"),

    new CipherTest(
        "RC5-32/12/16",
        key =>
        {
            var cipher = new Rc5Cipher();
            cipher.SetKey(key);
            return (cipher.EncryptBlock, cipher.DecryptBlock);
        },
        "01020304050607081020304050607080",
        "1122334455667788",
        "294ddb46b3278d60")
};

bool allPassed = true;

foreach (CipherTest test in tests)
{
    Console.WriteLine($"[{test.Name}]");

    try
    {
        byte[] key = Convert.FromHexString(test.KeyHex);
        byte[] plaintext = Convert.FromHexString(test.PlaintextHex);
        byte[] expectedCiphertext = Convert.FromHexString(test.CiphertextHex);

        var operations = test.CreateCipher(key);

        byte[] actualCiphertext = operations.Encrypt(plaintext);
        bool encryptionPassed = actualCiphertext.AsSpan()
            .SequenceEqual(expectedCiphertext);

        byte[] actualPlaintext = operations.Decrypt(expectedCiphertext);
        bool decryptionPassed = actualPlaintext.AsSpan()
            .SequenceEqual(plaintext);

        Console.WriteLine(
            $"  Encrypt: {(encryptionPassed ? "PASS" : "FAIL")}");
        Console.WriteLine($"    Ожидалось: {Convert.ToHexString(expectedCiphertext)}");
        Console.WriteLine($"    Получено:  {Convert.ToHexString(actualCiphertext)}");

        Console.WriteLine(
            $"  Decrypt: {(decryptionPassed ? "PASS" : "FAIL")}");
        Console.WriteLine($"    Ожидалось: {Convert.ToHexString(plaintext)}");
        Console.WriteLine($"    Получено:  {Convert.ToHexString(actualPlaintext)}");

        allPassed &= encryptionPassed && decryptionPassed;
    }
    catch (Exception exception)
    {
        allPassed = false;
        Console.WriteLine($"  ERROR: {exception.Message}");
    }

    Console.WriteLine();
}

Console.WriteLine(allPassed
    ? "Все эталонные тесты пройдены."
    : "Обнаружена ошибка: не все эталонные тесты пройдены.");

return allPassed ? 0 : 1;

internal sealed record CipherTest(
    string Name,
    Func<byte[], (Func<byte[], byte[]> Encrypt, Func<byte[], byte[]> Decrypt)> CreateCipher,
    string KeyHex,
    string PlaintextHex,
    string CiphertextHex);
