/**
 * 
 */
package com.ajbote.crypto.impl;

import java.nio.charset.StandardCharsets;
import java.security.NoSuchAlgorithmException;
import java.security.NoSuchProviderException;
import java.security.spec.InvalidKeySpecException;

import javax.crypto.SecretKeyFactory;
import javax.crypto.spec.PBEKeySpec;

import com.ajbote.crypto.IPasswordHash;
import com.ajbote.crypto.utils.EncryptionUtils;

/**
 * PBKDF2-HMAC-SHA512 password hash using the FIPS module.
 *
 * @author jobert
 * 
 */
public class PBKDF2PasswordHash implements IPasswordHash {
	public static final int SALT_BYTES = 24;
	public static final int HASH_BYTES = 24;
	public static final int PBKDF2_ITERATIONS = 310000;

	public static final int ITERATION_INDEX = 0;
	public static final int SALT_INDEX = 1;
	public static final int PBKDF2_INDEX = 2;
	private static final String ALGORITHM = "PBKDF2WithHmacSHA512";
	private int iterations;

	public PBKDF2PasswordHash() {
		this(PBKDF2_ITERATIONS);
	}
	
	public PBKDF2PasswordHash(int iterations) {
		this.iterations = iterations;
	}

	@Override
	public byte[] encrypt(byte[] contents) throws Exception {
		char[] password = new String(contents, StandardCharsets.UTF_8).toCharArray();
		if (password.length < FipsRsaKeys.MIN_PASSWORD_CHARS) {
			throw new IllegalArgumentException("Password must be at least " + FipsRsaKeys.MIN_PASSWORD_CHARS
					+ " characters (112 bits) for FIPS approved PBKDF2.");
		}
		byte[] salt = new byte[SALT_BYTES];
		FipsModule.secureRandom().nextBytes(salt);
		byte[] digest = pbkdf2(password, salt, iterations, HASH_BYTES);
		return String.format("%s:%s:%s", iterations, EncryptionUtils.toHex(salt), EncryptionUtils.toHex(digest))
				.getBytes(StandardCharsets.UTF_8);
	}

	@Override
	public byte[] decrypt(byte[] contents) throws Exception {
		throw new Exception("Decrypt not supported in password hash.");
	}

	@Override
	public boolean matches(String password, String hashedPassword) {
		if (password == null || password.length() < FipsRsaKeys.MIN_PASSWORD_CHARS) {
			return false;
		}
		String[] params = hashedPassword.split(":");
		int storedIterations = Integer.parseInt(params[ITERATION_INDEX]);
		byte[] hash = EncryptionUtils.fromHex(params[PBKDF2_INDEX]);
		byte[] salt = EncryptionUtils.fromHex(params[SALT_INDEX]);
		boolean match = false;
		try {
			byte[] digest = pbkdf2(password.toCharArray(), salt, storedIterations, hash.length);
			match = EncryptionUtils.slowEquals(hash, digest);
		} catch (Exception e) {
		}

		return match;
	}

	private byte[] pbkdf2(char[] password, byte[] salt, int iterations, int bytes)
			throws NoSuchAlgorithmException, NoSuchProviderException, InvalidKeySpecException {
		FipsModule.install();
		PBEKeySpec spec = new PBEKeySpec(password, salt, iterations, bytes * 8);
		SecretKeyFactory skf = SecretKeyFactory.getInstance(ALGORITHM, EncryptionUtils.DEFAULT_FIPS_PROVIDER);
		return skf.generateSecret(spec).getEncoded();
	}
}
