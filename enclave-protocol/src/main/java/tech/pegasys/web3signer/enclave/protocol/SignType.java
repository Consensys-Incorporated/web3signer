/*
 * Copyright 2026 Consensys Incorporated.
 *
 * Licensed under the Apache License, Version 2.0 (the "License"); you may not use this file except in compliance with
 * the License. You may obtain a copy of the License at
 *
 * http://www.apache.org/licenses/LICENSE-2.0
 *
 * Unless required by applicable law or agreed to in writing, software distributed under the License is distributed on
 * an "AS IS" BASIS, WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied. See the License for the
 * specific language governing permissions and limitations under the License.
 */
package tech.pegasys.web3signer.enclave.protocol;

import java.io.IOException;
import java.nio.ByteBuffer;
import java.util.Arrays;
import java.util.HexFormat;

/**
 * What a {@code SIGN_OBJECT_ROOT} request signs: an object root under a domain the enclave computes
 * from the type. The wire code is a uint8.
 */
public enum SignType {
  AGGREGATION_SLOT(1, 0x05000000, false),
  AGGREGATE_AND_PROOF(2, 0x06000000, false),
  RANDAO_REVEAL(3, 0x02000000, false),
  SYNC_COMMITTEE_MESSAGE(4, 0x07000000, false),
  SYNC_COMMITTEE_SELECTION_PROOF(5, 0x08000000, false),
  SYNC_COMMITTEE_CONTRIBUTION_AND_PROOF(6, 0x09000000, false),
  PAYLOAD_ATTESTATION_MESSAGE(7, 0x0C000000, false),
  VOLUNTARY_EXIT(8, 0x04000000, false),
  DEPOSIT(9, 0x03000000, true),
  BUILDER_REQUEST_AUTH(10, 0x0B000001, true),
  VALIDATOR_REGISTRATION(11, 0x00000001, true),
  PROPOSER_PREFERENCES(12, 0x0D000000, false),
  // an execution payload bid or envelope, which share the domain
  BEACON_BUILDER(13, 0x0B000000, false);

  private final int code;
  private final byte[] domainType;
  private final boolean genesisDomain;

  /**
   * @param domainType as the consensus spec writes it, so {@code 0x0B000001} is the bytes {@code 0B
   *     00 00 01}
   */
  SignType(final int code, final int domainType, final boolean genesisDomain) {
    this.code = code;
    this.domainType = ByteBuffer.allocate(4).putInt(domainType).array();
    this.genesisDomain = genesisDomain;
  }

  int code() {
    return code;
  }

  /** The array itself, not a copy: callers must not change it. */
  byte[] domainType() {
    return domainType;
  }

  /**
   * Whether the domain uses a zero genesis validators root, not the request's. The request's fork
   * version is then a genesis fork version: the network's, or a deposit's own.
   */
  public boolean genesisDomain() {
    return genesisDomain;
  }

  /**
   * The type that signs under {@code domainType}.
   *
   * @throws IllegalArgumentException when no type does
   */
  public static SignType fromDomainType(final byte[] domainType) {
    for (final SignType type : values()) {
      if (Arrays.equals(type.domainType, domainType)) {
        return type;
      }
    }
    throw new IllegalArgumentException(
        "No sign type for domain type 0x" + HexFormat.of().formatHex(domainType));
  }

  static SignType fromCode(final int code) throws IOException {
    for (final SignType type : values()) {
      if (type.code == code) {
        return type;
      }
    }
    throw new UnsupportedSignTypeException(code);
  }
}
