/**
 * 
 */
package com.ajbote.crypto.impl;

import java.io.IOException;
import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.Paths;
import java.security.PrivateKey;
import java.security.PublicKey;
import java.util.UUID;

import org.slf4j.Logger;
import org.slf4j.LoggerFactory;

import com.ajbote.crypto.IEncryptionKey;

/**
 * Stores the RSA key pair used by {@link PGPEncryption}.
 *
 * @author jobert
 * 
 */
public class PGPEncryptionKey implements IEncryptionKey {
	private static final Logger log = LoggerFactory.getLogger(PGPEncryptionKey.class);
	private Path home;
	private String prefix;
	private String password;

	public PGPEncryptionKey() {
		this(Paths.get(System.getProperty("user.home")));
	}

	public PGPEncryptionKey(Path home) {
		this(home, null);
	}

	public PGPEncryptionKey(Path home, String prefix) {
		this.home = home;
		this.prefix = prefix != null && !prefix.trim().isEmpty() ? (prefix + "_") : "";

		if (!Files.exists(home)) {
			try {
				Files.createDirectories(home);
			} catch (IOException e) {
				throw new IllegalStateException("Unable to create directory " + home, e);
			}
		}
	}

	public Path getPublicKeyPath() {
		return home.resolve(prefix + "public.pub");
	}

	public Path getPrivateKeyPath() {
		return home.resolve(prefix + "private.pub");
	}

	public PublicKey loadPublicKey() throws Exception {
		return FipsRsaKeys.loadPublicKey(getPublicKeyPath());
	}

	public PrivateKey loadPrivateKey(String passphrase) throws Exception {
		if (passphrase == null || passphrase.isEmpty()) {
			throw new IllegalArgumentException("Passphrase is required.");
		}
		return FipsRsaKeys.loadPrivateKey(getPrivateKeyPath(), passphrase.toCharArray());
	}

	@Override
	public Path generateKeys(String algorithm) {
		return generateKeys(algorithm, UUID.randomUUID().toString());
	}

	@Override
	public Path generateKeys(String algorithm, String password) {
		this.password = password;
		Path publicKey = getPublicKeyPath();
		Path privateKey = getPrivateKeyPath();
		if (!Files.exists(publicKey) || !Files.exists(privateKey)) {
			try {
				FipsRsaKeys.generate(publicKey, privateKey, algorithm, password.toCharArray());
			} catch (RuntimeException e) {
				throw e;
			} catch (Exception e) {
				throw new IllegalStateException("Unable to generate RSA keys.", e);
			}
			log.info("Keys generated. {} , {}", publicKey, privateKey);
		}
		return home;
	}

	public String getPassword() {
		return password;
	}
}
