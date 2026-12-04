using System.Security.Cryptography;

public class Example {
    public static byte[] Hash(byte[] data) {
        return SHA256.HashData(data);
    }
    public static byte[] WeakHash(byte[] data) {
        return MD5.HashData(data);
    }
    public static byte[] Encrypt(byte[] data, byte[] key, byte[] iv) {
        using var aes = Aes.Create();
        aes.Key = key;
        aes.IV = iv;
        return aes.CreateEncryptor().TransformFinalBlock(data, 0, data.Length);
    }
}
