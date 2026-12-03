package com.ajbote.crypto.impl;

import java.io.ByteArrayInputStream;
import java.io.ByteArrayOutputStream;
import java.io.EOFException;
import java.io.IOException;
import java.io.InputStream;
import java.io.OutputStream;
import java.nio.ByteBuffer;
import java.security.PrivateKey;
import java.security.PublicKey;
import java.security.spec.MGF1ParameterSpec;
import java.util.Arrays;

import javax.crypto.Cipher;
import javax.crypto.KeyGenerator;
import javax.crypto.SecretKey;
import javax.crypto.spec.GCMParameterSpec;
import javax.crypto.spec.OAEPParameterSpec;
import javax.crypto.spec.PSource;

import com.ajbote.crypto.utils.EncryptionUtils;

/**
 * FCR1 container: RSA-OAEP-SHA256 wraps a one-time AES-256 key, and AES-256-GCM
 * encrypts the payload. The header is bound as GCM additional authenticated
 * data.
 * 
 * @author jobert
 */
public final class FipsHybridCipher {
	static final byte[] MAGIC = new byte[] { 'F', 'C', 'R', '1' };
	static final int VERSION = 1;
	static final int IV_BYTES = 12;
	static final int GCM_TAG_BITS = 128;
	static final int AES_KEY_BITS = 256;

	private static final String AES_GCM = "AES/GCM/NoPadding";
	private static final String RSA_OAEP = "RSA/NONE/OAEPWithSHA256AndMGF1Padding";
	private static final OAEPParameterSpec OAEP = new OAEPParameterSpec("SHA-256", "MGF1", MGF1ParameterSpec.SHA256,
			PSource.PSpecified.DEFAULT);

	private FipsHybridCipher() {
	}

	public static byte[] encrypt(PublicKey publicKey, byte[] plaintext) throws Exception {
		ByteArrayOutputStream out = new ByteArrayOutputStream();
		encrypt(publicKey, new ByteArrayInputStream(plaintext), out);
		return out.toByteArray();
	}

	public static byte[] decrypt(PrivateKey privateKey, byte[] ciphertext) throws Exception {
		ByteArrayOutputStream out = new ByteArrayOutputStream();
		decrypt(privateKey, new ByteArrayInputStream(ciphertext), out);
		return out.toByteArray();
	}

	public static void encrypt(PublicKey publicKey, InputStream in, OutputStream out) throws Exception {
		FipsModule.install();
		KeyGenerator generator = KeyGenerator.getInstance("AES", EncryptionUtils.DEFAULT_FIPS_PROVIDER);
		generator.init(AES_KEY_BITS, FipsModule.secureRandom());
		SecretKey aesKey = generator.generateKey();

		Cipher wrap = Cipher.getInstance(RSA_OAEP, EncryptionUtils.DEFAULT_FIPS_PROVIDER);
		wrap.init(Cipher.WRAP_MODE, publicKey, OAEP);
		byte[] wrappedKey = wrap.wrap(aesKey);

		byte[] iv = new byte[IV_BYTES];
		FipsModule.secureRandom().nextBytes(iv);
		byte[] header = encodeHeader(wrappedKey, iv);

		Cipher cipher = Cipher.getInstance(AES_GCM, EncryptionUtils.DEFAULT_FIPS_PROVIDER);
		cipher.init(Cipher.ENCRYPT_MODE, aesKey, new GCMParameterSpec(GCM_TAG_BITS, iv));
		cipher.updateAAD(header);
		out.write(header);
		transform(cipher, in, out);
	}

	public static void decrypt(PrivateKey privateKey, InputStream in, OutputStream out) throws Exception {
		FipsModule.install();
		Header header = readHeader(in);
		Cipher unwrap = Cipher.getInstance(RSA_OAEP, EncryptionUtils.DEFAULT_FIPS_PROVIDER);
		unwrap.init(Cipher.UNWRAP_MODE, privateKey, OAEP);
		SecretKey aesKey = (SecretKey) unwrap.unwrap(header.wrappedKey, "AES", Cipher.SECRET_KEY);

		Cipher cipher = Cipher.getInstance(AES_GCM, EncryptionUtils.DEFAULT_FIPS_PROVIDER);
		cipher.init(Cipher.DECRYPT_MODE, aesKey, new GCMParameterSpec(GCM_TAG_BITS, header.iv));
		cipher.updateAAD(header.encoded);
		transform(cipher, in, out);
	}

	private static void transform(Cipher cipher, InputStream in, OutputStream out) throws Exception {
		byte[] buffer = new byte[8192];
		int read;
		while ((read = in.read(buffer)) >= 0) {
			byte[] chunk = cipher.update(buffer, 0, read);
			if (chunk != null && chunk.length > 0) {
				out.write(chunk);
			}
		}
		byte[] tail = cipher.doFinal();
		if (tail != null && tail.length > 0) {
			out.write(tail);
		}
	}

	private static byte[] encodeHeader(byte[] wrappedKey, byte[] iv) {
		if (wrappedKey.length > 65535) {
			throw new IllegalArgumentException("Wrapped key is too long.");
		}
		ByteBuffer buffer = ByteBuffer.allocate(MAGIC.length + 1 + 2 + wrappedKey.length + iv.length);
		buffer.put(MAGIC);
		buffer.put((byte) VERSION);
		buffer.putShort((short) wrappedKey.length);
		buffer.put(wrappedKey);
		buffer.put(iv);
		return buffer.array();
	}

	private static Header readHeader(InputStream in) throws IOException {
		byte[] prefix = readFully(in, MAGIC.length + 1 + 2);
		if (!Arrays.equals(prefix, 0, MAGIC.length, MAGIC, 0, MAGIC.length)) {
			throw new IOException("Unrecognized ciphertext.");
		}
		int version = prefix[MAGIC.length] & 0xFF;
		if (version != VERSION) {
			throw new IOException("Unsupported ciphertext version.");
		}
		int wrappedLength = ((prefix[MAGIC.length + 1] & 0xFF) << 8) | (prefix[MAGIC.length + 2] & 0xFF);
		if (wrappedLength <= 0) {
			throw new IOException("Invalid wrapped key length.");
		}
		byte[] wrappedKey = readFully(in, wrappedLength);
		byte[] iv = readFully(in, IV_BYTES);
		ByteBuffer encoded = ByteBuffer.allocate(prefix.length + wrappedKey.length + iv.length);
		encoded.put(prefix);
		encoded.put(wrappedKey);
		encoded.put(iv);
		return new Header(wrappedKey, iv, encoded.array());
	}

	private static byte[] readFully(InputStream in, int length) throws IOException {
		byte[] buffer = new byte[length];
		int offset = 0;
		while (offset < length) {
			int read = in.read(buffer, offset, length - offset);
			if (read < 0) {
				throw new EOFException("Truncated ciphertext.");
			}
			offset += read;
		}
		return buffer;
	}

	private static final class Header {
		private final byte[] wrappedKey;
		private final byte[] iv;
		private final byte[] encoded;

		private Header(byte[] wrappedKey, byte[] iv, byte[] encoded) {
			this.wrappedKey = wrappedKey;
			this.iv = iv;
			this.encoded = encoded;
		}
	}
}
