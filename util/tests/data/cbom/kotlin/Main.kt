import java.security.MessageDigest
import javax.crypto.Cipher

fun example() {
    MessageDigest.getInstance("SHA-256")
    Cipher.getInstance("AES/GCM/NoPadding")
}
