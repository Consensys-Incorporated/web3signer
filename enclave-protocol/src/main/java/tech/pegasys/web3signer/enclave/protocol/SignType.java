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

/**
 * What a {@code SIGN_OBJECT_ROOT} request signs: an object root under a domain the enclave computes
 * from the type. The wire code is a uint8.
 */
public enum SignType {
  AGGREGATION_SLOT(1, type(0x05), false),
  AGGREGATE_AND_PROOF(2, type(0x06), false),
  RANDAO_REVEAL(3, type(0x02), false),
  SYNC_COMMITTEE_MESSAGE(4, type(0x07), false),
  SYNC_COMMITTEE_SELECTION_PROOF(5, type(0x08), false),
  SYNC_COMMITTEE_CONTRIBUTION_AND_PROOF(6, type(0x09), false),
  PAYLOAD_ATTESTATION_MESSAGE(7, type(0x0C), false),
  VOLUNTARY_EXIT(8, type(0x04), false),
  DEPOSIT(9, type(0x03), true),
  BUILDER_REQUEST_AUTH(10, ByteVector.of(new byte[] {0x0B, 0, 0, 1}), true),
  VALIDATOR_REGISTRATION(11, ByteVector.of(new byte[] {0, 0, 0, 1}), true),
  PROPOSER_PREFERENCES(12, ByteVector.of(new byte[] {0x0D, 0, 0, 0}), false),
  // an execution payload bid or envelope, which share the domain
  BEACON_BUILDER(13, type(0x0B), false);

  private final int code;
  private final ByteVector domainType;
  private final boolean genesisDomain;

  SignType(final int code, final ByteVector domainType, final boolean genesisDomain) {
    this.code = code;
    this.domainType = domainType;
    this.genesisDomain = genesisDomain;
  }

  private static ByteVector type(final int firstByte) {
    return ByteVector.of(new byte[] {(byte) firstByte, 0, 0, 0});
  }

  public int code() {
    return code;
  }

  public ByteVector domainType() {
    return domainType;
  }

  /**
   * Whether the domain uses a zero genesis validators root, not the request's. The request's fork
   * version must then be the genesis one.
   */
  public boolean genesisDomain() {
    return genesisDomain;
  }

  public static SignType fromCode(final int code) throws IOException {
    for (final SignType type : values()) {
      if (type.code == code) {
        return type;
      }
    }
    throw new IOException("Unknown sign type " + code);
  }
}
