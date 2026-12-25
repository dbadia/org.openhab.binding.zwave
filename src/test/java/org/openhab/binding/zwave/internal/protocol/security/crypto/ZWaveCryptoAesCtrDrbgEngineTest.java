package org.openhab.binding.zwave.internal.protocol.security.crypto;

import static org.junit.jupiter.api.Assertions.assertEquals;

import java.util.HexFormat;

import org.junit.jupiter.api.Test;

public class ZWaveCryptoAesCtrDrbgEngineTest {
    private static final HexFormat HEX = HexFormat.of();

    /**
     * SPAN generation from ctr-drbg.js / zwave-js test data: entropy = MEI, personalization string derived from the
     * network key
     */
    @Test
    public void testCtrDrbg() throws Exception {
        byte[] entropy = HEX.parseHex("bacfa8c486ac1b6f74d0f560e647e68972b7d18d256ad7fa5552fa8a5769519d");
        byte[] personalizationString = HEX.parseHex("8bece5005a4cdcfa855d597b2590eeb38b35b2e7a90d55ca8c8a2507d4a182ff");
        ZWaveCryptoAesCtrDrbgEngine ctr = new ZWaveCryptoAesCtrDrbgEngine(128, false, entropy, null,
                personalizationString);
        assertEquals("23af81e2db91cd015abac40954", HEX.formatHex(ctr.generate(13, null)));
        assertEquals("4b2b196800b2913ef749d58972", HEX.formatHex(ctr.generate(13, null)));
    }

    /**
     * NIST CAVP [AES-128 no df] [PredictionResistance = False] [PersonalizationStringLen = 256] COUNT = 0
     */
    @Test
    public void testNistVectorWithPersonalizationString() throws Exception {
        byte[] entropy = HEX.parseHex("34cbc2b217f3d907fa2ad6a0d7a813b0fda1e17fbeed94b0e0a0abfbec947146");
        byte[] personalizationString = HEX.parseHex("e8fa4c5de825791e68180f2ba107e829c48299cb01be939cd0be76da120a91f2");
        byte[] entropyInputReseed = HEX.parseHex("8326f8e9cfbd02eb076bbb9819d96a02386f80bf913c8e4a80361d82cafad52e");
        ZWaveCryptoAesCtrDrbgEngine ctr = new ZWaveCryptoAesCtrDrbgEngine(128, false, entropy, null,
                personalizationString);
        ctr.reseed(entropyInputReseed, null);
        ctr.generate(64, null);
        assertEquals(
                "52f5e718bf48d99e498775c00378e545799bb2059aef0b74be573d8283f02b5293917913bc8f26fc23760a1c86c3f5c844857419868eafeb17c9248227d026b8",
                HEX.formatHex(ctr.generate(64, null)));
    }

    /**
     * NIST CAVP [AES-128 no df] [PredictionResistance = False] [PersonalizationStringLen = 0] COUNT = 14
     */
    @Test
    public void testNistVectorWithoutPersonalizationString() throws Exception {
        byte[] entropy = HEX.parseHex("e3d8fcb8c049e442d2bd07104c46f0602a1f60f87bdc02dbecdcfcf4006b5b0a");
        byte[] entropyInputReseed = HEX.parseHex("e25327867ff27456eff9f4ae4375c7a85788b400dcae03ae8c892472c8a05221");
        ZWaveCryptoAesCtrDrbgEngine ctr = new ZWaveCryptoAesCtrDrbgEngine(128, false, entropy, null, new byte[0]);
        ctr.reseed(entropyInputReseed, null);
        ctr.generate(64, null);
        assertEquals(
                "754063c679269931fdab8f90deaa967969f20b1805d93fe5b1928512cd2fe98984974b0bb1d7494d81f53e073f1a3a9378ea27307a154dc8a1fb1d3e17998f85",
                HEX.formatHex(ctr.generate(64, null)));
    }
}
