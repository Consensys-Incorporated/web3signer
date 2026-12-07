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
 * What a {@code SIGN} request signs: an object root under a domain the enclave computes from the
 * type. The wire code is a uint8.
 */
public enum SignType {
  AGGREGATION_SLOT(1, type(0x05), false, 0),
  AGGREGATE_AND_PROOF(2, type(0x06), false, 0),
  RANDAO_REVEAL(3, type(0x02), false, 0),
  SYNC_COMMITTEE_MESSAGE(4, type(0x07), false, 0),
  SYNC_COMMITTEE_SELECTION_PROOF(5, type(0x08), false, 0),
  SYNC_COMMITTEE_CONTRIBUTION_AND_PROOF(6, type(0x09), false, 0),
  PAYLOAD_ATTESTATION_MESSAGE(7, type(0x0C), false, 0),
  VOLUNTARY_EXIT(8, type(0x04), false, KeySettings.ALLOW_VOLUNTARY_EXITS),
  DEPOSIT(9, type(0x03), true, KeySettings.ALLOW_DEPOSITS),
  BUILDER_REQUEST_AUTH(10, ByteVector.of(new byte[] {0x0B, 0, 0, 1}), true, 0),
  VALIDATOR_REGISTRATION(11, ByteVector.of(new byte[] {0, 0, 0, 1}), true, 0),
  PROPOSER_PREFERENCES(12, ByteVector.of(new byte[] {0x0D, 0, 0, 0}), false, 0);

  private final int code;
  private final ByteVector domainType;
  private final boolean genesisDomain;
  private final int requiredFlag;

  SignType(
      final int code,
      final ByteVector domainType,
      final boolean genesisDomain,
      final int requiredFlag) {
    this.code = code;
    this.domainType = domainType;
    this.genesisDomain = genesisDomain;
    this.requiredFlag = requiredFlag;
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

  /** Whether the domain uses the key's genesis fork version and a zero root, not the request's. */
  public boolean genesisDomain() {
    return genesisDomain;
  }

  /** The {@link KeySettings} flag the key needs for this type, or 0 for none. */
  public int requiredFlag() {
    return requiredFlag;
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
