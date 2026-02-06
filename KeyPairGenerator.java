import java.io.BufferedReader;
import java.io.FileOutputStream;
import java.io.IOException;
import java.io.InputStreamReader;
import java.io.OutputStreamWriter;
import java.math.BigInteger;
import java.nio.charset.StandardCharsets;
import java.security.KeyPair;
import java.security.PrivateKey;
import java.security.PublicKey;
import java.security.SecureRandom;
import java.security.interfaces.RSAPrivateCrtKey;
import java.util.Base64;
import javax.crypto.Cipher;
import javax.crypto.SecretKey;
import javax.crypto.SecretKeyFactory;
import javax.crypto.spec.IvParameterSpec;
import javax.crypto.spec.PBEKeySpec;
import javax.crypto.spec.SecretKeySpec;

/**
 * Generates a 4096-bit RSA key pair and exports them in PEM or Base64 format.
 *
 * Encrypted private key uses PKCS#8 EncryptedPrivateKeyInfo with PBES2
 * (PBKDF2-HMAC-SHA256 + AES-256-CBC, 100,000 iterations).
 *
 * Compatible with C# RSA.ExportEncryptedPkcs8PrivateKey() and
 * RSA.ExportSubjectPublicKeyInfoPem().
 */
public class KeyPairGenerator {

    private static final int RSA_KEY_SIZE = 4096;
    private static final int PEM_LINE_LENGTH = 64;
    private static final int PBKDF2_ITERATIONS = 100_000;
    private static final int SALT_LENGTH = 16;
    private static final int IV_LENGTH = 16;
    private static final int AES_KEY_LENGTH_BITS = 256;

    // ASN.1 OID byte arrays
    private static final byte[] OID_PBES2 = {42, (byte) 0x86, 0x48, (byte) 0x86, (byte) 0xF7, 0x0D, 0x01, 0x05, 0x0D};
    private static final byte[] OID_PBKDF2 = {42, (byte) 0x86, 0x48, (byte) 0x86, (byte) 0xF7, 0x0D, 0x01, 0x05, 0x0C};
    private static final byte[] OID_HMAC_SHA256 = {42, (byte) 0x86, 0x48, (byte) 0x86, (byte) 0xF7, 0x0D, 0x02, 0x09};
    private static final byte[] OID_AES256_CBC = {0x60, (byte) 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x01, 0x2A};

    public static void main(String[] args) {
        String passphrase = null;
        String format = "PEM";

        for (int i = 0; i < args.length; i++) {
            switch (args[i]) {
                case "--passphrase":
                case "-p":
                    if (i + 1 < args.length) {
                        passphrase = args[++i];
                    }
                    break;
                case "--format":
                case "-f":
                    if (i + 1 < args.length) {
                        format = args[++i].toUpperCase();
                    }
                    break;
                case "--help":
                case "-h":
                    printUsage();
                    return;
                default:
                    break;
            }
        }

        if (!format.equals("PEM") && !format.equals("BASE64")) {
            System.err.println("Invalid format. Supported: PEM, BASE64");
            System.exit(1);
        }

        // Interactive passphrase prompt if not provided via args
        if (passphrase == null) {
            System.out.print("Enter passphrase (leave empty for unencrypted): ");
            try {
                if (System.console() != null) {
                    char[] chars = System.console().readPassword();
                    passphrase = (chars != null) ? new String(chars) : "";
                } else {
                    BufferedReader reader = new BufferedReader(new InputStreamReader(System.in));
                    String line = reader.readLine();
                    passphrase = (line != null) ? line : "";
                }
            } catch (IOException e) {
                System.err.println("Failed to read passphrase: " + e.getMessage());
                System.exit(1);
            }
        }

        try {
            System.out.println("Generating " + RSA_KEY_SIZE + "-bit RSA key pair...");

            java.security.KeyPairGenerator kpg = java.security.KeyPairGenerator.getInstance("RSA");
            kpg.initialize(RSA_KEY_SIZE, new SecureRandom());
            KeyPair keyPair = kpg.generateKeyPair();

            // Export private key
            String privateKeyOutput = exportPrivateKey(keyPair.getPrivate(), format, passphrase);
            writeFile("private_key.pem", privateKeyOutput);

            String encInfo = passphrase.isEmpty()
                ? "unencrypted, PKCS#1"
                : "PBES2 (PBKDF2-HMAC-SHA256, AES-256-CBC, " + PBKDF2_ITERATIONS + " iterations)";
            System.out.println("Private key saved to: private_key.pem (" + encInfo + ")");

            // Export public key
            String publicKeyOutput = exportPublicKey(keyPair.getPublic(), format);
            writeFile("public_key.pem", publicKeyOutput);
            System.out.println("Public key saved to: public_key.pem");

            System.out.println("Key pair generation complete.");

        } catch (Exception e) {
            System.err.println("Key generation failed: " + e.getMessage());
            e.printStackTrace();
            System.exit(1);
        }
    }

    // ========== Key Export Methods ==========

    /**
     * Exports the private key in the specified format.
     * With passphrase: PKCS#8 encrypted PEM (PBES2)
     * Without passphrase: PKCS#1 PEM (unencrypted)
     * Base64: raw PKCS#1 DER bytes, base64 encoded
     */
    private static String exportPrivateKey(PrivateKey privateKey, String format, String passphrase)
            throws Exception {

        if (format.equals("PEM")) {
            if (passphrase != null && !passphrase.isEmpty()) {
                return exportEncryptedPkcs8Pem(privateKey, passphrase);
            } else {
                return exportPkcs1Pem(privateKey);
            }
        } else {
            byte[] pkcs1Bytes = toPkcs1Der(privateKey);
            return Base64.getEncoder().encodeToString(pkcs1Bytes);
        }
    }

    /**
     * Exports the public key in the specified format.
     * PEM: X.509 SubjectPublicKeyInfo PEM
     * Base64: raw SubjectPublicKeyInfo DER bytes, base64 encoded
     */
    private static String exportPublicKey(PublicKey publicKey, String format) {
        byte[] spkiBytes = publicKey.getEncoded();

        if (format.equals("PEM")) {
            return "-----BEGIN PUBLIC KEY-----\n"
                + base64Encode(spkiBytes)
                + "-----END PUBLIC KEY-----\n";
        } else {
            return Base64.getEncoder().encodeToString(spkiBytes);
        }
    }

    /**
     * Encrypts and exports private key as PKCS#8 EncryptedPrivateKeyInfo PEM.
     * Uses PBES2 with PBKDF2-HMAC-SHA256 (100,000 iterations) + AES-256-CBC.
     *
     * Equivalent to C#:
     *   rsa.ExportEncryptedPkcs8PrivateKey(
     *       Encoding.UTF8.GetBytes(passphrase),
     *       new PbeParameters(PbeEncryptionAlgorithm.Aes256Cbc, HashAlgorithmName.SHA256, 100000));
     */
    private static String exportEncryptedPkcs8Pem(PrivateKey privateKey, String passphrase)
            throws Exception {

        byte[] pkcs8Bytes = privateKey.getEncoded();

        SecureRandom random = new SecureRandom();
        byte[] salt = new byte[SALT_LENGTH];
        random.nextBytes(salt);
        byte[] iv = new byte[IV_LENGTH];
        random.nextBytes(iv);

        // Derive AES-256 key using PBKDF2-HMAC-SHA256
        PBEKeySpec keySpec = new PBEKeySpec(
            passphrase.toCharArray(), salt, PBKDF2_ITERATIONS, AES_KEY_LENGTH_BITS);
        try {
            SecretKeyFactory skf = SecretKeyFactory.getInstance("PBKDF2WithHmacSHA256");
            SecretKey derivedKey = skf.generateSecret(keySpec);
            SecretKeySpec aesKey = new SecretKeySpec(derivedKey.getEncoded(), "AES");

            // Encrypt with AES-256-CBC
            Cipher cipher = Cipher.getInstance("AES/CBC/PKCS5Padding");
            cipher.init(Cipher.ENCRYPT_MODE, aesKey, new IvParameterSpec(iv));
            byte[] encrypted = cipher.doFinal(pkcs8Bytes);

            // Build standard PKCS#8 EncryptedPrivateKeyInfo ASN.1 structure
            byte[] encryptedPkcs8Der = buildEncryptedPkcs8Der(salt, PBKDF2_ITERATIONS, iv, encrypted);

            return "-----BEGIN ENCRYPTED PRIVATE KEY-----\n"
                + base64Encode(encryptedPkcs8Der)
                + "-----END ENCRYPTED PRIVATE KEY-----\n";
        } finally {
            keySpec.clearPassword();
        }
    }

    /**
     * Exports private key as unencrypted PKCS#1 RSAPrivateKey PEM.
     * Equivalent to C#: rsa.ExportRSAPrivateKeyPem()
     */
    private static String exportPkcs1Pem(PrivateKey privateKey) {
        byte[] pkcs1Bytes = toPkcs1Der(privateKey);

        return "-----BEGIN RSA PRIVATE KEY-----\n"
            + base64Encode(pkcs1Bytes)
            + "-----END RSA PRIVATE KEY-----\n";
    }

    // ========== PKCS#8 EncryptedPrivateKeyInfo ASN.1 Builder ==========

    /**
     * Builds the PKCS#8 EncryptedPrivateKeyInfo ASN.1 DER structure:
     *
     * SEQUENCE {
     *   SEQUENCE {                              -- encryptionAlgorithm
     *     OID 1.2.840.113549.1.5.13             -- PBES2
     *     SEQUENCE {                            -- PBES2-params
     *       SEQUENCE {                          -- keyDerivationFunc
     *         OID 1.2.840.113549.1.5.12         -- PBKDF2
     *         SEQUENCE {                        -- PBKDF2-params
     *           OCTET STRING                    -- salt
     *           INTEGER                         -- iterationCount
     *           INTEGER                         -- keyLength (32 for AES-256)
     *           SEQUENCE {                      -- prf
     *             OID 1.2.840.113549.2.9        -- hmacWithSHA256
     *             NULL
     *           }
     *         }
     *       }
     *       SEQUENCE {                          -- encryptionScheme
     *         OID 2.16.840.1.101.3.4.1.42       -- aes256-CBC
     *         OCTET STRING                      -- iv
     *       }
     *     }
     *   }
     *   OCTET STRING                            -- encryptedData
     * }
     */
    private static byte[] buildEncryptedPkcs8Der(byte[] salt, int iterations, byte[] iv, byte[] encryptedData) {
        // PRF: hmacWithSHA256, NULL
        byte[] prfAlgId = derSequence(derOid(OID_HMAC_SHA256), derNull());

        // PBKDF2-params: salt, iterations, keyLength, prf
        byte[] pbkdf2Params = derSequence(
            derOctetString(salt),
            derInteger(BigInteger.valueOf(iterations)),
            derInteger(BigInteger.valueOf(32)),
            prfAlgId
        );

        // keyDerivationFunc: PBKDF2 OID + params
        byte[] kdfAlgId = derSequence(derOid(OID_PBKDF2), pbkdf2Params);

        // encryptionScheme: aes256-CBC OID + iv
        byte[] encSchemeAlgId = derSequence(derOid(OID_AES256_CBC), derOctetString(iv));

        // PBES2-params: kdf + encryption scheme
        byte[] pbes2Params = derSequence(kdfAlgId, encSchemeAlgId);

        // encryptionAlgorithm: PBES2 OID + params
        byte[] encAlgId = derSequence(derOid(OID_PBES2), pbes2Params);

        // EncryptedPrivateKeyInfo: algorithm + encrypted data
        return derSequence(encAlgId, derOctetString(encryptedData));
    }

    // ========== PKCS#1 DER Encoding ==========

    /**
     * Converts a Java PrivateKey to PKCS#1 RSAPrivateKey DER format.
     *
     * RSAPrivateKey ::= SEQUENCE {
     *     version           INTEGER,  -- 0
     *     modulus           INTEGER,  -- n
     *     publicExponent    INTEGER,  -- e
     *     privateExponent   INTEGER,  -- d
     *     prime1            INTEGER,  -- p
     *     prime2            INTEGER,  -- q
     *     exponent1         INTEGER,  -- d mod (p-1)
     *     exponent2         INTEGER,  -- d mod (q-1)
     *     coefficient       INTEGER   -- (inverse of q) mod p
     * }
     */
    private static byte[] toPkcs1Der(PrivateKey privateKey) {
        RSAPrivateCrtKey rsaKey = (RSAPrivateCrtKey) privateKey;

        return derSequence(
            derInteger(BigInteger.ZERO),
            derInteger(rsaKey.getModulus()),
            derInteger(rsaKey.getPublicExponent()),
            derInteger(rsaKey.getPrivateExponent()),
            derInteger(rsaKey.getPrimeP()),
            derInteger(rsaKey.getPrimeQ()),
            derInteger(rsaKey.getPrimeExponentP()),
            derInteger(rsaKey.getPrimeExponentQ()),
            derInteger(rsaKey.getCrtCoefficient())
        );
    }

    // ========== ASN.1 DER Encoding Helpers ==========

    private static byte[] derInteger(BigInteger value) {
        return derTag(0x02, value.toByteArray());
    }

    private static byte[] derOctetString(byte[] data) {
        return derTag(0x04, data);
    }

    private static byte[] derOid(byte[] oidBytes) {
        return derTag(0x06, oidBytes);
    }

    private static byte[] derNull() {
        return new byte[]{0x05, 0x00};
    }

    private static byte[] derSequence(byte[]... elements) {
        int totalLength = 0;
        for (byte[] element : elements) {
            totalLength += element.length;
        }

        byte[] content = new byte[totalLength];
        int offset = 0;
        for (byte[] element : elements) {
            System.arraycopy(element, 0, content, offset, element.length);
            offset += element.length;
        }

        return derTag(0x30, content);
    }

    private static byte[] derTag(int tag, byte[] content) {
        byte[] lengthBytes = derLength(content.length);
        byte[] result = new byte[1 + lengthBytes.length + content.length];
        result[0] = (byte) tag;
        System.arraycopy(lengthBytes, 0, result, 1, lengthBytes.length);
        System.arraycopy(content, 0, result, 1 + lengthBytes.length, content.length);
        return result;
    }

    private static byte[] derLength(int length) {
        if (length < 128) {
            return new byte[]{(byte) length};
        } else if (length < 256) {
            return new byte[]{(byte) 0x81, (byte) length};
        } else if (length < 65536) {
            return new byte[]{(byte) 0x82, (byte) (length >> 8), (byte) length};
        } else {
            return new byte[]{(byte) 0x83, (byte) (length >> 16), (byte) (length >> 8), (byte) length};
        }
    }

    // ========== Utility Methods ==========

    private static String base64Encode(byte[] data) {
        String encoded = Base64.getEncoder().encodeToString(data);
        StringBuilder wrapped = new StringBuilder();

        for (int i = 0; i < encoded.length(); i += PEM_LINE_LENGTH) {
            int end = Math.min(i + PEM_LINE_LENGTH, encoded.length());
            wrapped.append(encoded, i, end).append("\n");
        }

        return wrapped.toString();
    }

    private static void writeFile(String filename, String content) throws IOException {
        try (OutputStreamWriter writer = new OutputStreamWriter(
                new FileOutputStream(filename), StandardCharsets.UTF_8)) {
            writer.write(content);
        }
    }

    private static void printUsage() {
        System.out.println("Usage: java KeyPairGenerator [options]");
        System.out.println();
        System.out.println("Options:");
        System.out.println("  -p, --passphrase <pass>  Passphrase for private key encryption");
        System.out.println("                           (empty = unencrypted, prompted if not specified)");
        System.out.println("  -f, --format <format>    Output format: PEM (default) or BASE64");
        System.out.println("  -h, --help               Show this help message");
        System.out.println();
        System.out.println("Output files:");
        System.out.println("  private_key.pem  - RSA-4096 private key");
        System.out.println("  public_key.pem   - RSA-4096 public key");
        System.out.println();
        System.out.println("Encryption:");
        System.out.println("  When a passphrase is provided, the private key is encrypted using");
        System.out.println("  PBES2 with PBKDF2-HMAC-SHA256 (100,000 iterations) + AES-256-CBC.");
        System.out.println("  Compatible with .NET RSA.ExportEncryptedPkcs8PrivateKey().");
    }
}
