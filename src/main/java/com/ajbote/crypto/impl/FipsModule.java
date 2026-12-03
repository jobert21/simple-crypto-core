package com.ajbote.crypto.impl;

import java.security.SecureRandom;
import java.security.Security;

import org.bouncycastle.crypto.CryptoServicesRegistrar;
import org.bouncycastle.jcajce.provider.BouncyCastleFipsProvider;

import com.ajbote.crypto.utils.EncryptionUtils;

/**
 * Installs the validated Bouncy Castle FIPS module in approved-only mode.
 * 
 * @author jobert
 */
public final class FipsModule {
	private static final Object LOCK = new Object();
	private static volatile boolean installed;
	private static volatile SecureRandom secureRandom;

	private FipsModule() {
	}

	public static void install() {
		if (installed) {
			return;
		}
		synchronized (LOCK) {
			if (installed) {
				return;
			}
			CryptoServicesRegistrar.setApprovedOnlyMode(true);
			BouncyCastleFipsProvider provider = new BouncyCastleFipsProvider();
			Security.removeProvider(EncryptionUtils.DEFAULT_FIPS_PROVIDER);
			int position = Security.insertProviderAt(provider, 1);
			if (position != 1) {
				throw new IllegalStateException("BCFIPS provider was not installed at position 1.");
			}
			try {
				secureRandom = SecureRandom.getInstance("DEFAULT", EncryptionUtils.DEFAULT_FIPS_PROVIDER);
			} catch (Exception e) {
				throw new IllegalStateException("Unable to create the FIPS DRBG.", e);
			}
			installed = true;
		}
	}

	public static SecureRandom secureRandom() {
		install();
		return secureRandom;
	}
}
