package org.openhab.binding.zwave.internal.protocol.security.crypto;

import java.security.Provider;
import java.security.SecureRandom;
import java.security.SecureRandomSpi;
import java.util.Arrays;

import javax.crypto.Cipher;
import javax.crypto.spec.SecretKeySpec;

import org.eclipse.jdt.annotation.Nullable;

/**
 * AES-128 CTR_DRBG with no derivation function and no reseed counter. Used for both the PRNG (CC:009F.01.00.11.016,
 * personalization string of 0x00 repeated 32 times) and the SPAN generator (CC:009F.01.00.11.00F, personalization
 * string derived from the network key).
 *
 * @author Dave Badia
 */
public class ZWaveCryptoAesCtrDrbgImpl {
    private static final int AES_128_BITS = 128;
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
        Engine drbg = new Engine(AES_128_BITS, false, entropy, null, personalizationString);
        return new CtrDrbgSecureRandom(new CtrDrbgSpi(drbg, predictionResistanceSource));
    }

    private static class CtrDrbgSecureRandom extends SecureRandom {
        private static final long serialVersionUID = 1L;

        CtrDrbgSecureRandom(SecureRandomSpi spi) {
            super(spi, (Provider) null);
        }

        @Override
        public String getAlgorithm() {
            return "AES-128-CTR_DRBG";
        }
    }

    private static class CtrDrbgSpi extends SecureRandomSpi {
        private static final long serialVersionUID = 1L;
        private final Engine drbg;
        private final @Nullable SecureRandom predictionResistanceSource;

        CtrDrbgSpi(Engine drbg, @Nullable SecureRandom predictionResistanceSource) {
            this.drbg = drbg;
            this.predictionResistanceSource = predictionResistanceSource;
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
                drbg.reseed(reseedEntropy, null);
            }
            byte[] output = drbg.generate(bytes.length, null);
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
    }

    /**
     * AES CTR_DRBG (NIST SP 800-90A), a port of ctr-drbg.js
     */
    static class Engine {
        private static final int MAX_GENERATE_LENGTH = 65536;
        private final byte[] ctr;
        private final int keySize;
        private final int blkSize = 16;
        private final byte[] slab;
        private final boolean derivation;
        private boolean initialized;

        Engine(int bits, boolean derivation, byte @Nullable [] entropy, byte @Nullable [] nonce, byte[] pers) {
            this.ctr = new byte[16];
            this.keySize = bits / 8;
            int entSize = this.keySize + this.blkSize;
            this.slab = new byte[entSize];
            this.derivation = derivation;
            this.initialized = false;

            if (entropy != null) {
                init(entropy, nonce, pers);
            }
        }

        private void init(byte[] entropy, byte @Nullable [] nonceParam, byte[] pers) {
            byte[] nonce = nonNull(nonceParam);
            byte[] seed;
            if (derivation) {
                seed = derive(entropy, nonce, pers);
            } else {
                seed = new byte[keySize + blkSize];
                System.arraycopy(entropy, 0, seed, 0, entropy.length);
                System.arraycopy(nonce, 0, seed, entropy.length, nonce.length);
                for (int i = 0; i < pers.length; i++) {
                    seed[i] ^= pers[i];
                }
            }
            Arrays.fill(slab, (byte) 0);
            System.arraycopy(slab, keySize, ctr, 0, blkSize);
            update(seed);
            initialized = true;
        }

        private static byte[] nonNull(byte @Nullable [] arrayParam) {
            return arrayParam == null ? new byte[0] : arrayParam;
        }

        void reseed(byte[] entropy, byte @Nullable [] additionalParam) {
            if (!initialized) {
                throw new IllegalStateException("DRBG not initialized.");
            }
            byte[] additional = nonNull(additionalParam);
            byte[] seed;
            if (derivation) {
                seed = derive(entropy, additional);
            } else {
                seed = new byte[keySize + blkSize];
                System.arraycopy(entropy, 0, seed, 0, entropy.length);
                for (int i = 0; i < additional.length; i++) {
                    seed[i] ^= additional[i];
                }
            }
            update(seed);
        }

        byte[] generate(int len, byte @Nullable [] additional) {
            if (!initialized) {
                throw new IllegalStateException("DRBG not initialized.");
            }
            if (len > MAX_GENERATE_LENGTH) {
                throw new IllegalArgumentException("Requested length too long.");
            }
            byte @Nullable [] add = additional;
            if (add != null && add.length > 0) {
                if (derivation) {
                    add = derive(add);
                }
                update(add);
            }

            byte[] out = new byte[(int) Math.ceil((double) len / blkSize) * blkSize];
            for (int i = 0; i < out.length; i += blkSize) {
                byte[] ciphertext = next();
                System.arraycopy(ciphertext, 0, out, i, blkSize);
            }
            update(add);
            return Arrays.copyOfRange(out, 0, len);
        }

        private byte[] key() {
            return Arrays.copyOfRange(slab, 0, keySize);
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

        private void update(byte @Nullable [] seedParam) {
            byte[] seed = nonNull(seedParam);
            byte[] newSlab = new byte[slab.length];
            for (int i = 0; i < newSlab.length; i += blkSize) {
                System.arraycopy(next(), 0, newSlab, i, blkSize);
            }
            for (int i = 0; i < seed.length; i++) {
                newSlab[i] ^= seed[i];
            }
            System.arraycopy(newSlab, 0, slab, 0, slab.length);
            System.arraycopy(slab, keySize, ctr, 0, blkSize);
        }

        private byte[] derive(byte[]... inputs) {
            int size = blkSize + 4 + 4;
            for (byte[] input : inputs) {
                size += input.length;
            }
            byte[] S = new byte[size];
            int pos = blkSize;
            S[pos++] = (byte) ((size >>> 24) & 0xFF);
            S[pos++] = (byte) ((size >>> 16) & 0xFF);
            S[pos++] = (byte) ((size >>> 8) & 0xFF);
            S[pos++] = (byte) (size & 0xFF);

            for (byte[] input : inputs) {
                System.arraycopy(input, 0, S, pos, input.length);
                pos += input.length;
            }
            S[pos] = (byte) 0x80;
            return encryptAES128ECB(S, key());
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
