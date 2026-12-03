/**
 * 
 */
package com.ajbote.crypto.impl;

import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;

import com.ajbote.crypto.IPasswordHash;
import com.ajbote.crypto.utils.EncryptionUtils;

/**
 * SHA3-512 digest. This is not a password-based key derivation function.
 *
 * @author jobert
 * 
 */
public class Sha3PasswordHash implements IPasswordHash {
	private static final String ALGORITHM = "SHA3-512";

	public Sha3PasswordHash() {
	}

	@Override
	public byte[] encrypt(byte[] contents) throws Exception {
		return EncryptionUtils.toHex(digest(contents)).getBytes(StandardCharsets.UTF_8);
	}

	@Override
	public byte[] decrypt(byte[] contents) throws Exception {
		throw new Exception("Decrypt not supported in password hash.");
	}

	@Override
	public boolean matches(String password, String hashedPassword) {
		byte[] hash = EncryptionUtils.fromHex(hashedPassword);
		byte[] digest = digest(password.getBytes(StandardCharsets.UTF_8));
		return EncryptionUtils.slowEquals(hash, digest);
	}

	private byte[] digest(byte[] contents) {
		try {
			FipsModule.install();
			MessageDigest messageDigest = MessageDigest.getInstance(ALGORITHM, EncryptionUtils.DEFAULT_FIPS_PROVIDER);
			return messageDigest.digest(contents);
		} catch (Exception e) {
			throw new IllegalStateException("Unable to compute SHA3-512.", e);
		}
	}

}
