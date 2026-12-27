package org.openhab.binding.zwave.internal.protocol.security.enums;

/**
 * Marker interface that lets the S2 command class generically encode and decode the bitmask fields
 * used throughout the S2 KEX (key exchange) protocol
 * 
 * @author Dave Badia
 *
 */
public interface ZWaveS2BitmaskEnumType {
    // Ideally this wouldn't be public, but we have no choice since this is implemented by enum
    public int getBitPosition();
}
