package com.ajbote.crypto.impl;

import static com.ajbote.crypto.utils.EncryptionUtils.DEFAULT_HOME;
import static com.ajbote.crypto.utils.EncryptionUtils.PRIVATE_KEY_NAME;
import static com.ajbote.crypto.utils.EncryptionUtils.PUBLIC_KEY_NAME;

import java.io.IOException;
import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.Paths;
import java.security.PrivateKey;
import java.security.PublicKey;
import java.util.UUID;

import org.slf4j.Logger;
import org.slf4j.LoggerFactory;

import com.ajbote.crypto.IEncryption;
import com.ajbote.crypto.IEncryptionKey;

/**
 * RSA-4096 key transport with AES-256-GCM payload encryption.
 *
 * @author jobert
 *
 */
public class RSAEncryption implements IEncryption, IEncryptionKey {
	private static final Logger log = LoggerFactory.getLogger(RSAEncryption.class);
	private Path encryptHome;
	private String password;

	public RSAEncryption() {
		this(Paths.get(System.getProperty("user.home"), DEFAULT_HOME));
	}

	public RSAEncryption(Path encryptHome) {
		this.encryptHome = encryptHome != null ? encryptHome : Paths.get(System.getProperty("user.home"), DEFAULT_HOME);
		log.debug("Loading RSA keys from {}.", this.encryptHome);
		if (!Files.exists(this.encryptHome)) {
			try {
				Files.createDirectories(this.encryptHome);
			} catch (IOException e) {
				throw new IllegalStateException("Unable to create directory " + this.encryptHome, e);
			}
		}
	}

	@Override
	public Path generateKeys(String algorithm) {
		return generateKeys(algorithm, UUID.randomUUID().toString());
	}

	@Override
	public Path generateKeys(String algorithm, String password) {
		this.password = password;
		Path publicKey = encryptHome.resolve(PUBLIC_KEY_NAME);
		Path privateKey = encryptHome.resolve(PRIVATE_KEY_NAME);
		if (!Files.exists(publicKey) || !Files.exists(privateKey)) {
			log.info("RSA keys do not exist. Create and save to {}.", encryptHome);
			try {
				FipsRsaKeys.generate(publicKey, privateKey, algorithm, password.toCharArray());
			} catch (RuntimeException e) {
				throw e;
			} catch (Exception e) {
				throw new IllegalStateException("Unable to generate RSA keys.", e);
			}
		}
		log.debug("Using RSA keys from {}, {}", publicKey, privateKey);
		return encryptHome;
	}

	@Override
	public byte[] encrypt(byte[] contents) throws Exception {
		try {
			PublicKey publicKey = FipsRsaKeys.loadPublicKey(encryptHome.resolve(PUBLIC_KEY_NAME));
			return FipsHybridCipher.encrypt(publicKey, contents);
		} catch (Exception e) {
			if (log.isDebugEnabled()) {
				log.warn("Unable to encrypt contents.");
			}
			throw new Exception("Unable to encrypt contents.", e);
		}
	}

	@Override
	public byte[] decrypt(byte[] contents) throws Exception {
		try {
			PrivateKey privateKey = FipsRsaKeys.loadPrivateKey(encryptHome.resolve(PRIVATE_KEY_NAME),
					password.toCharArray());
			return FipsHybridCipher.decrypt(privateKey, contents);
		} catch (Exception e) {
			if (log.isDebugEnabled()) {
				log.warn("Unable to decrypt contents.");
			}
			throw new Exception("Unable to decrypt contents.", e);
		}
	}
}
