/**
 * 
 */
package com.ajbote.crypto;

import java.nio.charset.StandardCharsets;

import org.junit.Assert;
import org.junit.BeforeClass;
import org.junit.Test;

import com.ajbote.crypto.impl.PBKDF2PasswordHash;

/**
 * @author jobert
 * 
 */
public class PBKDF2PasswordHashTest {
	static IPasswordHash pbkdf2Hash;

	@BeforeClass
	public static void beforeClass() {
		pbkdf2Hash = CryptoBuilder.pbkdf2Hash().build();
	}

	@Test
	public void testValidatePassword() throws Exception {
		String pwd = "12345678901234";
		String hash = new String(pbkdf2Hash.encrypt(pwd.getBytes(StandardCharsets.UTF_8)), StandardCharsets.UTF_8);
		Assert.assertTrue(hash.startsWith(PBKDF2PasswordHash.PBKDF2_ITERATIONS + ":"));
		Assert.assertTrue(pbkdf2Hash.matches(pwd, hash));
	}

	@Test
	public void testShortPasswordRejected() throws Exception {
		try {
			pbkdf2Hash.encrypt("test01".getBytes(StandardCharsets.UTF_8));
			Assert.fail("A password shorter than 14 characters must be rejected.");
		} catch (IllegalArgumentException expected) {
			Assert.assertTrue(expected.getMessage().contains("14"));
		}
	}

	@Test
	public void testShortPasswordDoesNotMatch() {
		Assert.assertFalse(pbkdf2Hash.matches("test01", "310000:00:00"));
	}

}
