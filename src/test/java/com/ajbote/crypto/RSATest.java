package com.ajbote.crypto;

import java.io.IOException;
import java.nio.file.FileVisitResult;
import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.Paths;
import java.nio.file.SimpleFileVisitor;
import java.nio.file.attribute.BasicFileAttributes;
import java.security.Provider;
import java.security.Security;
import java.util.Arrays;
import java.util.Base64;

import org.junit.AfterClass;
import org.junit.Assert;
import org.junit.BeforeClass;
import org.junit.Test;

public class RSATest {
	static IEncryption rsa;
	static Path encryptHome;
	
	@BeforeClass
	public static void beforeClass() throws Exception {
		encryptHome = Paths.get(System.getProperty("user.home"), "rsa-test");
		if (Files.exists(encryptHome)) {
			clearDir(encryptHome);
		}
		
		rsa = CryptoBuilder
				.rsa()
				.setKeysHomeDirectory(encryptHome)
				.setPassword("12345678901234")
				.build();
		
	}
	
	@AfterClass
	public static void afterClass() throws Exception {
		clearDir(encryptHome);
	}

	private static void clearDir(Path start) throws IOException {
		if (!Files.exists(start)) {
			return;
		}
		Files.walkFileTree(start, new SimpleFileVisitor<Path>() {
			@Override
			public FileVisitResult visitFile(Path file, BasicFileAttributes attrs) throws IOException {
				Files.deleteIfExists(file);
				return FileVisitResult.CONTINUE;
			}
		});
	}
	
	@Test
	public void testEncrypt() throws Exception {
		String contents = "hello world!";
		byte[] encrypted = rsa.encrypt("hello world!".getBytes());
		Assert.assertNotNull(encrypted);
		
		byte[] decrypted = rsa.decrypt(encrypted);
		Assert.assertNotNull(decrypted);
		Assert.assertEquals(contents, new String(decrypted));
	}
	
	@Test 
	public void testEncryptDecryptWithBase64() throws Exception {
		String contents = "hello world!";
		byte[] encrypted = rsa.encrypt("hello world!".getBytes());
		Assert.assertNotNull(encrypted);
		
		byte[] encoded = Base64.getEncoder().encode(encrypted);
		
		byte[] decoded = Base64.getDecoder().decode(encoded);
		Assert.assertArrayEquals(encrypted, decoded);
		
		byte[] decrypted = rsa.decrypt(decoded);
		Assert.assertEquals(contents, new String(decrypted));
	}

	@Test
	public void testEncryptLargerThanModulus() throws Exception {
		byte[] contents = new byte[1024];
		Arrays.fill(contents, (byte) 0x5a);
		byte[] encrypted = rsa.encrypt(contents);
		Assert.assertArrayEquals(contents, rsa.decrypt(encrypted));
	}

	@Test
	public void testCiphertextHeader() throws Exception {
		byte[] plaintext = "hello world!".getBytes();
		byte[] encrypted = rsa.encrypt(plaintext);
		Assert.assertTrue(encrypted.length > 512);
		Assert.assertEquals((byte) 'F', encrypted[0]);
		Assert.assertEquals((byte) 'C', encrypted[1]);
		Assert.assertEquals((byte) 'R', encrypted[2]);
		Assert.assertEquals((byte) '1', encrypted[3]);
	}

	@Test
	public void testFipsProviderVersion() {
		Provider provider = Security.getProvider("BCFIPS");
		Assert.assertNotNull(provider);
		Assert.assertEquals(1, Arrays.asList(Security.getProviders()).indexOf(provider) + 1);
		Assert.assertTrue(provider.getInfo(), provider.getInfo().contains("v2.1.1"));
	}
}
