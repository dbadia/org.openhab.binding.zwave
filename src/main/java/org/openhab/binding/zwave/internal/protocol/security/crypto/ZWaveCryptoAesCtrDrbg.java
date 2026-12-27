/*
 * Copyright (c) 2010-2025 Contributors to the openHAB project
 *
 * See the NOTICE file(s) distributed with this work for additional
 * information.
 *
 * This program and the accompanying materials are made available under the
 * terms of the Eclipse Public License 2.0 which is available at
 * http://www.eclipse.org/legal/epl-2.0
 *
 * SPDX-License-Identifier: EPL-2.0
 */

package org.openhab.binding.zwave.internal.protocol.security.crypto;

import java.security.SecureRandom;
import java.security.SecureRandomSpi;
import java.util.Arrays;

import javax.crypto.Cipher;
import javax.crypto.spec.SecretKeySpec;

import org.eclipse.jdt.annotation.Nullable;

/**
 * AES-128 CTR_DRBG with no derivation function and no reseed counter. Used for both the PRNG (CC:009F.01.00.11.016,
 * personalization string of 0x00 repeated 32 times) and the SPAN generator (CC:009F.01.00.11.00F, personalization
 * string derived from the network key). Implemented directly because Bouncy Castle's CTRSP800DRBG unconditionally
 * applies a derivation function and does not support the no-df profile required by Z-Wave S2.
 *
 * @author Dave Badia
 */
public class ZWaveCryptoAesCtrDrbg {
    static final int SEED_LENGTH_BYTES = 32;
    private static final byte[] ZERO_PERSONALIZATION_STRING = new byte[SEED_LENGTH_BYTES];

    public SecureRandom buildAesCounterModeDeterministicRandomNumberGenerator(byte[] entrophyBytes,
            byte[] personalizationString, boolean makePredictionResistant) throws ZWaveCryptoException {
        if (makePredictionResistant) {
            throw new ZWaveCryptoException("Prediction resistance requires an entropy source");
        }
        return build(entrophyBytes, personalizationString, null);
    }

    public SecureRandom buildAesCounterModeDeterministicRandomNumberGenerator(SecureRandom entropyRandom,
            boolean makePredictionResistant) throws ZWaveCryptoException {
        return buildAesCounterModeDeterministicRandomNumberGenerator(entropyRandom, null, makePredictionResistant);
    }

    /**
     * @param hardwareEntropy random bytes from the controller's hardware RNG, XORed into the entropy input from
     *            entropyRandom so the seed is at least as strong as the stronger of the two sources
     */
    public SecureRandom buildAesCounterModeDeterministicRandomNumberGenerator(SecureRandom entropyRandom,
            byte @Nullable [] hardwareEntropy, boolean makePredictionResistant) throws ZWaveCryptoException {
        byte[] entropy = new byte[SEED_LENGTH_BYTES];
        entropyRandom.nextBytes(entropy);
        if (hardwareEntropy != null) {
            for (int i = 0; i < Math.min(entropy.length, hardwareEntropy.length); i++) {
                entropy[i] ^= hardwareEntropy[i];
            }
        }
        return build(entropy, ZERO_PERSONALIZATION_STRING, makePredictionResistant ? entropyRandom : null);
    }

    static SecureRandom build(byte[] entropy, byte[] personalizationString,
            @Nullable SecureRandom predictionResistanceSource) throws ZWaveCryptoException {
        if (entropy.length != SEED_LENGTH_BYTES) {
            throw new ZWaveCryptoException(
                    "CTR_DRBG entropy must be " + SEED_LENGTH_BYTES + " bytes but was " + entropy.length);
        }
        if (personalizationString.length > SEED_LENGTH_BYTES) {
            throw new ZWaveCryptoException("CTR_DRBG personalization string must be at most " + SEED_LENGTH_BYTES
                    + " bytes but was " + personalizationString.length);
        }
        CtrDrbgSpi spi = new CtrDrbgSpi(entropy, personalizationString, predictionResistanceSource);
        return new SecureRandom(spi, null) {
            private static final long serialVersionUID = 1L;

            @Override
            public String getAlgorithm() {
                return "AES-128-CTR_DRBG";
            }
        };
    }

    /**
     * AES-128 CTR_DRBG (NIST SP 800-90A, no derivation function), a port of ctr-drbg.js
     */
    static class CtrDrbgSpi extends SecureRandomSpi {
        private static final long serialVersionUID = 1L;
        private static final int MAX_GENERATE_LENGTH = 65536;
        private static final int KEY_SIZE = 16;
        private static final int BLOCK_SIZE = 16;

        private final byte[] ctr = new byte[BLOCK_SIZE];
        private final byte[] slab = new byte[KEY_SIZE + BLOCK_SIZE];
        private final @Nullable SecureRandom predictionResistanceSource;

        CtrDrbgSpi(byte[] entropy, byte[] personalizationString, @Nullable SecureRandom predictionResistanceSource) {
            this.predictionResistanceSource = predictionResistanceSource;
            byte[] seed = new byte[KEY_SIZE + BLOCK_SIZE];
            System.arraycopy(entropy, 0, seed, 0, entropy.length);
            for (int i = 0; i < personalizationString.length; i++) {
                seed[i] ^= personalizationString[i];
            }
            update(seed);
        }

        @Override
        protected synchronized void engineNextBytes(byte @Nullable [] bytes) {
            if (bytes == null || bytes.length == 0) {
                return;
            }
            SecureRandom source = predictionResistanceSource;
            if (source != null) {
                byte[] reseedEntropy = new byte[SEED_LENGTH_BYTES];
                source.nextBytes(reseedEntropy);
                reseed(reseedEntropy);
            }
            byte[] output = generate(bytes.length);
            System.arraycopy(output, 0, bytes, 0, bytes.length);
        }

        @Override
        protected void engineSetSeed(byte @Nullable [] seed) {
            // Ignored: the DRBG is seeded only from its entropy input
        }

        @Override
        protected byte[] engineGenerateSeed(int numBytes) {
            byte[] seed = new byte[numBytes];
            engineNextBytes(seed);
            return seed;
        }

        void reseed(byte[] entropy) {
            byte[] seed = new byte[KEY_SIZE + BLOCK_SIZE];
            System.arraycopy(entropy, 0, seed, 0, entropy.length);
            update(seed);
        }

        byte[] generate(int len) {
            if (len > MAX_GENERATE_LENGTH) {
                throw new IllegalArgumentException("Requested length too long.");
            }
            byte[] out = new byte[(int) Math.ceil((double) len / BLOCK_SIZE) * BLOCK_SIZE];
            for (int i = 0; i < out.length; i += BLOCK_SIZE) {
                byte[] ciphertext = next();
                System.arraycopy(ciphertext, 0, out, i, BLOCK_SIZE);
            }
            update(null);
            return Arrays.copyOfRange(out, 0, len);
        }

        private byte[] key() {
            return Arrays.copyOfRange(slab, 0, KEY_SIZE);
        }

        private byte[] next() {
            incrementCounter();
            return encryptAES128ECB(ctr, key());
        }

        private void incrementCounter() {
            for (int i = ctr.length - 1; i >= 0; i--) {
                if (++ctr[i] != 0) {
                    break;
                }
            }
        }

        private void update(byte @Nullable [] seed) {
            byte[] newSlab = new byte[slab.length];
            for (int i = 0; i < newSlab.length; i += BLOCK_SIZE) {
                System.arraycopy(next(), 0, newSlab, i, BLOCK_SIZE);
            }
            if (seed != null) {
                for (int i = 0; i < seed.length; i++) {
                    newSlab[i] ^= seed[i];
                }
            }
            System.arraycopy(newSlab, 0, slab, 0, slab.length);
            System.arraycopy(slab, KEY_SIZE, ctr, 0, BLOCK_SIZE);
        }

        private byte[] encryptAES128ECB(byte[] data, byte[] key) {
            try {
                Cipher cipher = Cipher.getInstance("AES/ECB/NoPadding");
                SecretKeySpec keySpec = new SecretKeySpec(key, "AES");
                cipher.init(Cipher.ENCRYPT_MODE, keySpec);
                return cipher.doFinal(data);
            } catch (Exception e) {
                throw new RuntimeException(e);
            }
        }
    }
}
