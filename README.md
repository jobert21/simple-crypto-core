### Description

This library provides a simple builder for encryption. RSA and the stream API use Bouncy Castle `bc-fips` 2.1.1 (CMVP certificate #4943) in approved-only mode.

- PBKDF2-HMAC-SHA512 for password hashing, SHA3-512 as a digest (FIPS 140-3 module)
- RSA-4096 with RSA-OAEP-SHA256 and AES-256-GCM (FIPS 140-3 module)
- The same container through the PGP builder. These files are not OpenPGP and will not decrypt with GPG.

Ciphertext is a versioned `FCR1` container. RSA-OAEP-SHA256 wraps a new AES-256 key, and AES-256-GCM encrypts the data. The header is authenticated as GCM additional data. Private keys are PKCS#8, encrypted with PBKDF2-HMAC-SHA256 (600000 iterations) and AES-256-CBC. The key password must be at least 14 characters, because approved-mode PBKDF2 requires 112 bits. Existing PKCS#1 v1.5 ciphertext, OpenPGP messages, and PBE-SHA1-3DES keys from older releases cannot be decrypted.

Certificate #4943 was tested on Java 8, 11, 17, and 21 on Ubuntu 22.04. Other JREs and operating systems are outside that tested environment.

### RSA
```
	IEncryption rsa = CryptoBuilder
				.rsa()
				.setKeysHomeDirectory(encryptHome)
				.setPassword("12345678901234")
				.build();
	byte[] encrypted = rsa.encrypt("hello".getBytes());//not base64 encoded.
	byte[] decrypted = rsa.decrypt(encrypted);
```
### PGP
```
	IEncryptionIO pgp = CryptoBuilder
				.pgp()
				.setKeyPassphrase("12345678901234")// required if generating keys. At least 14 characters.
				.setKeysHomeDirectory(keysHome)// the directory of the keys
				.setKeyPrefix("hello") // use the prefix to generate the keys. e.g. "hello_public.pub", "hello_private.pub". if not specified, "public.pub", "private.pub"
				.generateKeys() // will generate keys. will be written in keys home directory.
				.build();
	Path clearPath = Paths.get("/path/to/file.txt");
	Path encryptedPath = Paths.get("/path/to/file.txt.encrypted");
	//encrypt
	try (OutputStream out = Files.newOutputStream(encryptedPath)) {
		pgp.encrypt(clearPath, out);
	}
	//decrypt
	Path decryptPath = Paths.get("/path/to/file.decrypted.txt");
	try (OutputStream out = Files.newOutputStream(decryptPath)) {
		pgp.decrypt(encryptedPath, out, "12345678901234");
	}
```
### Password hash and SHA3-512 digest
PBKDF2-HMAC-SHA512 is the password hash. The password must be at least 14 characters. New hashes use at least 310000 iterations; a stored hash is still checked with the iteration count recorded in that string. SHA3-512 is a digest from the same module, not a password verifier.
```
	IPasswordHash sha3 = CryptoBuilder
						.sha3Hash()
						.build();
	IPasswordHash pbkdf2 = CryptoBuilder
							.pbkdf2Hash()
							.build();
	byte[] sha3Digest = sha3.encrypt("hello".getBytes());
	byte[] pbkdf2Hash = pbkdf2.encrypt("12345678901234".getBytes());
	
	boolean digestMatch = sha3.matches("hello", new String(sha3Digest));
	boolean passwordMatch = pbkdf2.matches("12345678901234", new String(pbkdf2Hash));
```