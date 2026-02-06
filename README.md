# RSA-4096 Key Pair Generator

Generates RSA-4096 key pairs for encrypting large JSON data in the CFA SSO / Mobile Banking integration.

## Key Formats

| File | Format | Header |
|------|--------|--------|
| Private key (encrypted) | PKCS#8 EncryptedPrivateKeyInfo | `BEGIN ENCRYPTED PRIVATE KEY` |
| Private key (unencrypted) | PKCS#1 RSAPrivateKey | `BEGIN RSA PRIVATE KEY` |
| Public key | X.509 SubjectPublicKeyInfo | `BEGIN PUBLIC KEY` |

### Encryption Details (when passphrase is provided)

- **Envelope**: PBES2 (PKCS#5 v2.0)
- **KDF**: PBKDF2 with HMAC-SHA256, 100,000 iterations
- **Cipher**: AES-256-CBC
- **Salt**: 16 bytes (random)
- **IV**: 16 bytes (random)

## Usage

### Java (KeyPairGenerator.java)

```bash
javac KeyPairGenerator.java

# Encrypted (prompted for passphrase)
java KeyPairGenerator

# Encrypted (passphrase via argument)
java KeyPairGenerator -p "your-passphrase"

# Unencrypted (empty passphrase)
java KeyPairGenerator -p ""

# Base64 output format
java KeyPairGenerator -p "your-passphrase" -f BASE64

# Help
java KeyPairGenerator -h
```

### OpenSSL (manual)

```bash
# Generate encrypted private key (PKCS#8, PBES2)
openssl genpkey -algorithm RSA -out private_key.pem -aes256 -pkeyopt rsa_keygen_bits:4096

# Extract public key
openssl pkey -pubout -in private_key.pem -out public_key.pem
```

## Security Notes

- **Never** commit private keys to source control
- Store private keys in environment variables or a secrets vault (e.g., Azure Key Vault)
- Public keys can be stored in a database or shared with external systems
