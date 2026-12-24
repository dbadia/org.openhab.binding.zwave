package org.openhab.binding.zwave.internal.protocol.security.crypto.drbg;

import java.security.Provider;
import java.security.SecureRandom;
import java.security.SecureRandomSpi;

import org.eclipse.jdt.annotation.Nullable;
import org.openhab.binding.zwave.internal.protocol.security.crypto.ZWaveCryptoException;
import org.openhab.binding.zwave.internal.protocol.security.crypto.drbg.old.ZwaveCryptoCtrDebugJsPort;
import org.openhab.binding.zwave.internal.protocol.security.crypto.interfaces.ZWaveCryptoAesCtrDrbg;

/**
 * AES-128 CTR_DRBG with no derivation function and no reseed counter. Used for both the PRNG (CC:009F.01.00.11.016,
 * personalization string of 0x00 repeated 32 times) and the SPAN generator (CC:009F.01.00.11.00F, personalization
 * string derived from the network key).
 *
 * @author Dave Badia
 */
public class ZWaveCryptoAesCtrDrbgOurImpl implements ZWaveCryptoAesCtrDrbg {
    private static final int AES_128_BITS = 128;
    static final int SEED_LENGTH_BYTES = 32;
    private static final byte[] ZERO_PERSONALIZATION_STRING = new byte[SEED_LENGTH_BYTES];

    @Override
    public SecureRandom buildAesCounterModeDeterministicRandomNumberGenerator(byte[] entrophyBytes,
            byte[] personalizationString, boolean makePredictionResistant) throws ZWaveCryptoException {
        if (makePredictionResistant) {
            throw new ZWaveCryptoException("Prediction resistance requires an entropy source");
        }
        return build(entrophyBytes, personalizationString, null);
    }

    @Override
    public SecureRandom buildAesCounterModeDeterministicRandomNumberGenerator(SecureRandom entropyRandom,
            boolean makePredictionResistant) throws ZWaveCryptoException {
        byte[] entropy = new byte[SEED_LENGTH_BYTES];
        entropyRandom.nextBytes(entropy);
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
        ZwaveCryptoCtrDebugJsPort drbg = new ZwaveCryptoCtrDebugJsPort(AES_128_BITS, false, entropy, null,
                personalizationString);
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
        private final ZwaveCryptoCtrDebugJsPort drbg;
        private final @Nullable SecureRandom predictionResistanceSource;

        CtrDrbgSpi(ZwaveCryptoCtrDebugJsPort drbg, @Nullable SecureRandom predictionResistanceSource) {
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
}
