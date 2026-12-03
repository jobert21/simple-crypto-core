/**
 * 
 */
package com.ajbote.crypto.impl;

import static com.ajbote.crypto.utils.EncryptionUtils.DEFAULT_ALGORITHM;

import java.io.InputStream;
import java.io.OutputStream;
import java.nio.file.Files;
import java.nio.file.Path;
import java.security.PrivateKey;
import java.security.PublicKey;

import org.slf4j.Logger;
import org.slf4j.LoggerFactory;

import com.ajbote.crypto.IEncryptionIO;

/**
 * File and stream encryption using the same FIPS container as RSA.
 * Key files keep the historical names, but they are not OpenPGP keys.
 *
 * @author jobert
 * 
 */
public class PGPEncryption implements IEncryptionIO {
	private static final Logger log = LoggerFactory.getLogger(PGPEncryption.class);
	private PGPEncryptionKey encryptionKey;

	public PGPEncryption(Path home, String keyPrefix, boolean generateKeys, String keyPassphrase) {
		this.encryptionKey = new PGPEncryptionKey(home, keyPrefix);
		if (generateKeys) {
			this.encryptionKey.generateKeys(DEFAULT_ALGORITHM, keyPassphrase);
		}
	}

	@Override
	public void encrypt(Path path, OutputStream out) throws Exception {
		log.debug("Encrypt {}.", path);
		try (InputStream in = Files.newInputStream(path)) {
			encrypt(in, out);
		}
	}

	@Override
	public void encrypt(InputStream in, OutputStream out) throws Exception {
		PublicKey publicKey = encryptionKey.loadPublicKey();
		FipsHybridCipher.encrypt(publicKey, in, out);
	}

	@Override
	public void decrypt(Path path, OutputStream out, String passphrase) throws Exception {
		log.debug("Decrypt {}.", path);
		try (InputStream in = Files.newInputStream(path)) {
			decrypt(in, out, passphrase);
		}
	}

	@Override
	public void decrypt(InputStream encryptedIn, OutputStream out, String passphrase) throws Exception {
		PrivateKey privateKey = encryptionKey.loadPrivateKey(passphrase);
		FipsHybridCipher.decrypt(privateKey, encryptedIn, out);
	}

}
