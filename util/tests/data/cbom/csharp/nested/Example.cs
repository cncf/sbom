using System.Security.Cryptography;

namespace Nested {
    public class Example {
        public static byte[] Hash(byte[] data) {
            return SHA512.HashData(data);
        }
    }
}
