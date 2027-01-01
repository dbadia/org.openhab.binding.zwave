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

package org.openhab.binding.zwave.internal.protocol.security.enums;

/**
 * see 3.1.5.1.1 Table 2, SPAN table::Security key
 *
 */
public enum ZWaveS2SpanKeyType {
    ECDH_TEMPORARY_KEY,
    S2_2,
    S2_1,
    S2_0,
    S0;
}