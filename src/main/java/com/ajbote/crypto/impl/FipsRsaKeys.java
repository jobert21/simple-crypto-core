package com.ajbote.crypto.impl;

import java.io.IOException;
import java.io.InputStreamReader;
import java.io.OutputStream;
import java.io.OutputStreamWriter;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.attribute.PosixFilePermission;
import java.security.KeyFactory;
import java.security.KeyPair;
import java.security.KeyPairGenerator;
import java.security.PrivateKey;
import java.security.PublicKey;
import java.security.spec.X509EncodedKeySpec;
import java.util.Arrays;
import java.util.EnumSet;

import org.bouncycastle.asn1.nist.NISTObjectIdentifiers;
import org.bouncycastle.asn1.pkcs.PrivateKeyInfo;
import org.bouncycastle.crypto.util.PBKDF2Config;
import org.bouncycastle.openssl.PEMParser;
import org.bouncycastle.openssl.jcajce.JcaPEMKeyConverter;
import org.bouncycastle.operator.InputDecryptorProvider;
import org.bouncycastle.operator.OutputEncryptor;
import org.bouncycastle.pkcs.PKCS8EncryptedPrivateKeyInfo;
import org.bouncycastle.pkcs.jcajce.JcaPKCS8EncryptedPrivateKeyInfoBuilder;
import org.bouncycastle.pkcs.jcajce.JcePKCSPBEInputDecryptorProviderBuilder;
import org.bouncycastle.pkcs.jcajce.JcePKCSPBEOutputEncryptorBuilder;
import org.bouncycastle.util.io.pem.PemObject;
import org.bouncycastle.util.io.pem.PemReader;
import org.bouncycastle.util.io.pem.PemWriter;

import com.ajbote.crypto.utils.EncryptionUtils;

/**
 * RSA-4096 key pair stored as an X.509 public key and a PKCS#8 private key
 * encrypted with PBKDF2-HMAC-SHA256 and AES-256-CBC.
 * 
 * @author jobert
 */
public final class FipsRsaKeys {
	public static final int KEY_SIZE = 4096;
	public static final int PBKDF2_ITERATIONS = 600000;
	public static final int SALT_BYTES = 16;
	/**
	 * Approved-mode PBKDF2 rejects passwords shorter than 112 bits. The module
	 * counts each character as 8 bits.
	 */
	public static final int MIN_PASSWORD_CHARS = 14;

	private FipsRsaKeys() {
	}

	public static void generate(Path publicKeyPath, Path privateKeyPath, String algorithm, char[] password)
			throws Exception {
		FipsModule.install();
		requirePassword(password);
		char[] secret = Arrays.copyOf(password, password.length);
		try {
			KeyPairGenerator generator = KeyPairGenerator.getInstance(algorithm, EncryptionUtils.DEFAULT_FIPS_PROVIDER);
			generator.initialize(KEY_SIZE, FipsModule.secureRandom());
			KeyPair pair = generator.generateKeyPair();
			Path parent = publicKeyPath.getParent();
			if (parent != null) {
				Files.createDirectories(parent);
			}
			writePublicKey(publicKeyPath, pair.getPublic());
			writePrivateKey(privateKeyPath, pair.getPrivate(), secret);
		} finally {
			Arrays.fill(secret, '\0');
		}
	}

	public static PublicKey loadPublicKey(Path path) throws Exception {
		FipsModule.install();
		if (!Files.exists(path)) {
			throw new IllegalStateException(path.getFileName() + " does not exist. Please generate RSA keys.");
		}
		try (PemReader reader = new PemReader(
				new InputStreamReader(Files.newInputStream(path), StandardCharsets.UTF_8))) {
			PemObject object = reader.readPemObject();
			if (object == null) {
				throw new IllegalArgumentException("Public key PEM is empty.");
			}
			X509EncodedKeySpec spec = new X509EncodedKeySpec(object.getContent());
			KeyFactory factory = KeyFactory.getInstance(EncryptionUtils.DEFAULT_ALGORITHM,
					EncryptionUtils.DEFAULT_FIPS_PROVIDER);
			return factory.generatePublic(spec);
		}
	}

	public static PrivateKey loadPrivateKey(Path path, char[] password) throws Exception {
		FipsModule.install();
		if (!Files.exists(path)) {
			throw new IllegalStateException(path.getFileName() + " does not exist. Please generate RSA keys.");
		}
		requirePassword(password);
		char[] secret = Arrays.copyOf(password, password.length);
		try (PEMParser parser = new PEMParser(
				new InputStreamReader(Files.newInputStream(path), StandardCharsets.UTF_8))) {
			Object object = parser.readObject();
			if (!(object instanceof PKCS8EncryptedPrivateKeyInfo)) {
				throw new IllegalArgumentException("Private key is not an encrypted PKCS#8 key.");
			}
			InputDecryptorProvider decryptor = new JcePKCSPBEInputDecryptorProviderBuilder()
					.setProvider(EncryptionUtils.DEFAULT_FIPS_PROVIDER).build(secret);
			PrivateKeyInfo keyInfo = ((PKCS8EncryptedPrivateKeyInfo) object).decryptPrivateKeyInfo(decryptor);
			return new JcaPEMKeyConverter().setProvider(EncryptionUtils.DEFAULT_FIPS_PROVIDER).getPrivateKey(keyInfo);
		} finally {
			Arrays.fill(secret, '\0');
		}
	}

	private static void writePublicKey(Path path, PublicKey publicKey) throws IOException {
		PemObject pemObject = new PemObject("PUBLIC KEY", publicKey.getEncoded());
		try (OutputStream out = Files.newOutputStream(path);
				PemWriter writer = new PemWriter(new OutputStreamWriter(out, StandardCharsets.UTF_8))) {
			writer.writeObject(pemObject);
		}
	}

	private static void writePrivateKey(Path path, PrivateKey privateKey, char[] password) throws Exception {
		PBKDF2Config pbkdf = new PBKDF2Config.Builder().withIterationCount(PBKDF2_ITERATIONS)
				.withPRF(PBKDF2Config.PRF_SHA256).withSaltLength(SALT_BYTES).build();
		OutputEncryptor encryptor = new JcePKCSPBEOutputEncryptorBuilder(pbkdf, NISTObjectIdentifiers.id_aes256_CBC)
				.setProvider(EncryptionUtils.DEFAULT_FIPS_PROVIDER).setRandom(FipsModule.secureRandom())
				.build(password);
		PKCS8EncryptedPrivateKeyInfo encrypted = new JcaPKCS8EncryptedPrivateKeyInfoBuilder(privateKey)
				.build(encryptor);
		PemObject pemObject = new PemObject("ENCRYPTED PRIVATE KEY", encrypted.getEncoded());
		if (Files.exists(path)) {
			Files.delete(path);
		}
		Files.createFile(path);
		ownerReadWriteOnly(path);
		try (OutputStream out = Files.newOutputStream(path);
				PemWriter writer = new PemWriter(new OutputStreamWriter(out, StandardCharsets.UTF_8))) {
			writer.writeObject(pemObject);
		}
		ownerReadWriteOnly(path);
	}

	private static void requirePassword(char[] password) {
		if (password == null || password.length < MIN_PASSWORD_CHARS) {
			throw new IllegalArgumentException("Key password must be at least " + MIN_PASSWORD_CHARS
					+ " characters (112 bits) for FIPS approved key encryption.");
		}
	}

	private static void ownerReadWriteOnly(Path path) throws IOException {
		try {
			Files.setPosixFilePermissions(path,
					EnumSet.of(PosixFilePermission.OWNER_READ, PosixFilePermission.OWNER_WRITE));
		} catch (UnsupportedOperationException ex) {
			// Non-POSIX file systems have no owner-read/write mode bits.
		}
	}
}
