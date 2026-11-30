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

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

import tech.pegasys.web3signer.enclave.protocol.Messages.Evidence;
import tech.pegasys.web3signer.enclave.protocol.Messages.KeyLoadCounts;
import tech.pegasys.web3signer.enclave.protocol.Messages.PublicKeysRequest;
import tech.pegasys.web3signer.enclave.protocol.Messages.SealedKey;
import tech.pegasys.web3signer.enclave.protocol.Messages.UnwrapDekRequest;

import java.io.IOException;
import java.nio.ByteBuffer;
import java.nio.ByteOrder;
import java.util.Arrays;
import java.util.List;

import org.junit.jupiter.api.Test;

class MessagesTest {
  private static final byte[] BOOT_ID = new byte[16];

  private static void putUint32(final byte[] body, final int at, final long value) {
    ByteBuffer.wrap(body).order(ByteOrder.LITTLE_ENDIAN).putInt(at, (int) value);
  }

  private static SealedKey sealedKey() {
    return new SealedKey(new byte[48], new byte[12], new byte[48]);
  }

  // ------------------------------------------------------------------ SSZ offsets

  /** A valid two-field body: Evidence{type, release_key, evidence}; offsets at 1 and 5. */
  private static byte[] evidence() {
    return Messages.encodeEvidence(new Evidence(1, new byte[] {1, 2}, new byte[] {3, 4, 5}));
  }

  @Test
  void firstOffsetMustBeTheSizeOfTheFixedPart() {
    // below the fixed part, not a whole number of offsets, past the end
    for (final long offset : new long[] {4, 10, 0xFFFF_FFFDL}) {
      final byte[] body = evidence();
      putUint32(body, 1, offset);
      assertThatThrownBy(() -> Messages.decodeEvidence(body))
          .isInstanceOf(IOException.class)
          .hasMessageContaining("first offset");
    }
  }

  @Test
  void offsetsMustNotDecreaseOrPointPastTheEnd() {
    for (final long offset : new long[] {8, evidence().length + 1L, 0xFFFF_FFFFL}) {
      final byte[] body = evidence();
      putUint32(body, 5, offset);
      assertThatThrownBy(() -> Messages.decodeEvidence(body))
          .hasMessageContaining("offsets decrease or point past the end");
    }
  }

  @Test
  void bodyShorterThanTheFixedPartIsMalformed() {
    assertThatThrownBy(() -> Messages.decodeEvidence(new byte[4]))
        .hasMessageContaining("shorter than its fixed part");
    assertThatThrownBy(() -> Messages.decodeStatus(new byte[] {1, 0, 0, 0, 0, 0, 0}))
        .hasMessageContaining("shorter than its fixed part");
  }

  @Test
  void keyLoadCountsMustAccountForEveryEntry() throws IOException {
    final byte[] result = Messages.encodeKeyLoadCounts(new KeyLoadCounts(1, 2, 3));
    assertThat(Messages.decodeKeyLoadCounts(result, 6)).isEqualTo(new KeyLoadCounts(1, 2, 3));
    assertThatThrownBy(() -> Messages.decodeKeyLoadCounts(result, 7))
        .isInstanceOf(IOException.class)
        .hasMessage("Malformed LOAD_KEYS response: counts add up to 6, expected 7");
    assertThatThrownBy(() -> Messages.decodeKeyLoadCounts(result, 5))
        .hasMessageContaining("counts add up to 6, expected 5");
    // summed as unsigned: in int arithmetic 0xFFFF_FFFF + 2 would wrap to 1
    final byte[] wrapping = Messages.encodeKeyLoadCounts(new KeyLoadCounts(0xFFFF_FFFFL, 2, 0));
    assertThatThrownBy(() -> Messages.decodeKeyLoadCounts(wrapping, 1))
        .isInstanceOf(IOException.class)
        .hasMessage("Malformed LOAD_KEYS response: counts add up to 4294967297, expected 1");
  }

  @Test
  void fixedSizeBodiesMustHaveExactlyTheirSize() throws IOException {
    final byte[] result = Messages.encodeKeyLoadCounts(new KeyLoadCounts(1, 2, 3));
    assertThatThrownBy(() -> Messages.decodeKeyLoadCounts(Arrays.copyOf(result, 13), 6))
        .hasMessageContaining("trailing bytes");
    assertThatThrownBy(() -> Messages.decodeKeyLoadCounts(Arrays.copyOf(result, 11), 6))
        .isInstanceOf(IOException.class);
    assertThatThrownBy(() -> Messages.decodeSignature(new byte[95]))
        .isInstanceOf(IOException.class);
    assertThatThrownBy(() -> Messages.decodeSignature(new byte[97]))
        .isInstanceOf(IOException.class);
    final byte[] page = Messages.encodePublicKeysRequest(new PublicKeysRequest(0, 1));
    assertThatThrownBy(() -> Messages.decodePublicKeysRequest(Arrays.copyOf(page, 9)))
        .hasMessageContaining("trailing bytes");
    assertThatThrownBy(() -> Messages.decodeStatusRequest(new byte[1]))
        .hasMessageContaining("not empty");
  }

  @Test
  void writerRejectsValuesOutsideTheirType() {
    assertThatThrownBy(
            () -> Messages.encodeUnwrapDekRequest(new UnwrapDekRequest(256, new byte[1])))
        .isInstanceOf(IllegalArgumentException.class)
        .hasMessageContaining("uint8 out of range");
    assertThatThrownBy(() -> Messages.encodeUnwrapDekRequest(new UnwrapDekRequest(-1, new byte[1])))
        .isInstanceOf(IllegalArgumentException.class);
    assertThatThrownBy(() -> Messages.encodeKeyLoadCounts(new KeyLoadCounts(-1, 0, 0)))
        .isInstanceOf(IllegalArgumentException.class)
        .hasMessageContaining("uint32 out of range");
    assertThatThrownBy(() -> Messages.encodeKeyLoadCounts(new KeyLoadCounts(1L << 32, 0, 0)))
        .isInstanceOf(IllegalArgumentException.class)
        .hasMessageContaining("uint32 out of range");
    assertThatThrownBy(() -> Messages.encodeSignature(new byte[95]))
        .isInstanceOf(IllegalArgumentException.class);
  }

  @Test
  void fixedFieldsMustComeBeforeVariableOnes() {
    assertThatThrownBy(
            () -> Ssz.writeContainer().byteList(new byte[1], 10).vector(new byte[4], 4).toBytes())
        .isInstanceOf(IllegalStateException.class);
  }

  @Test
  void aBodyWithMoreOrFewerVariableFieldsThanTheMessageIsMalformed() {
    // UNWRAP_DEK has one byte list: two offsets claim two
    final byte[] two =
        Ssz.writeContainer().uint8(1).byteList(new byte[1], 10).byteList(new byte[1], 10).toBytes();
    assertThatThrownBy(() -> Messages.decodeUnwrapDekRequest(two))
        .hasMessageContaining("has 2 byte lists, expected 1");
    final byte[] one = Ssz.writeContainer().uint8(1).byteList(new byte[1], 10).toBytes();
    assertThatThrownBy(() -> Messages.decodeEvidence(one))
        .hasMessageContaining("has 1 byte lists, expected at least 2");
  }

  // ------------------------------------------------------------------ message limits

  @Test
  void publicKeysWhoseBytesAreNotWholeKeysAreMalformed() {
    final byte[] body = Messages.encodePublicKeys(List.of(new byte[48], new byte[48]));
    assertThatThrownBy(() -> Messages.decodePublicKeys(Arrays.copyOf(body, body.length - 1)))
        .hasMessageContaining("shorter than its fixed part");
  }

  @Test
  void pageRequestLimitMustBeInRange() {
    // 0x8000_0000 would pass as a negative int
    for (final long limit : new long[] {0, Protocol.MAX_PUBLIC_KEYS_PAGE + 1L, 0x8000_0000L}) {
      final byte[] body = new byte[8];
      putUint32(body, 4, limit);
      assertThatThrownBy(() -> Messages.decodePublicKeysRequest(body))
          .isInstanceOf(IOException.class)
          .hasMessageContaining("limit out of range");
    }
    assertThatThrownBy(() -> Messages.encodePublicKeysRequest(new PublicKeysRequest(0, 0)))
        .isInstanceOf(IllegalArgumentException.class);
    assertThatThrownBy(() -> Messages.encodePublicKeysRequest(new PublicKeysRequest(1L << 32, 1)))
        .isInstanceOf(IllegalArgumentException.class);
  }

  @Test
  void sealedKeyRejectsWrongFieldSizes() {
    assertThatThrownBy(() -> new SealedKey(new byte[47], new byte[12], new byte[48]))
        .isInstanceOf(IllegalArgumentException.class)
        .hasMessage("Sealed key has wrong field sizes");
    assertThatThrownBy(() -> new SealedKey(new byte[48], new byte[13], new byte[48]))
        .isInstanceOf(IllegalArgumentException.class)
        .hasMessage("Sealed key has wrong field sizes");
    assertThatThrownBy(() -> new SealedKey(new byte[48], new byte[12], new byte[49]))
        .isInstanceOf(IllegalArgumentException.class)
        .hasMessage("Sealed key has wrong field sizes");
  }

  @Test
  void loadKeysTakesOneToMaxEntries() {
    assertThatThrownBy(() -> Messages.encodeSealedKeys(List.of()))
        .isInstanceOf(IllegalArgumentException.class);
    assertThatThrownBy(() -> Messages.decodeSealedKeys(new byte[0]))
        .hasMessageContaining("no entries");

    final byte[] two = Messages.encodeSealedKeys(List.of(sealedKey(), sealedKey()));
    final byte[] partial = Arrays.copyOf(two, two.length - 1);
    assertThatThrownBy(() -> Messages.decodeSealedKeys(partial))
        .hasMessageContaining("shorter than its fixed part");
  }

  @Test
  void versionIsTruncatedToItsLimit() throws IOException {
    final byte[] status = Messages.encodeStatus(0, 1, 0, BOOT_ID, "v".repeat(300));
    assertThat(Messages.decodeStatus(status).version()).hasSize(Protocol.MAX_VERSION_SIZE);
  }

  @Test
  void errorMessageIsTruncatedToItsLimit() {
    assertThat(Messages.encodeErrorMessage("x".repeat(300))).hasSize(256);
  }

  // ------------------------------------------------------------------ text and versions

  @Test
  void textFromThePeerIsPrintableAscii() throws IOException {
    final byte[] status = Messages.encodeStatus(0, 1, 0, BOOT_ID, "v1\nfake-log-line\u00e9");
    assertThat(Messages.decodeStatus(status).version()).isEqualTo("v1?fake-log-line?");

    final byte[] raw = Messages.encodeStatus(0, 1, 0, BOOT_ID, "ab");
    raw[raw.length - 1] = (byte) 0xC3;
    assertThat(Messages.decodeStatus(raw).version()).isEqualTo("a?");

    assertThat(Messages.decodeErrorMessage(new byte[] {'o', 'k', 0x1b, '['})).isEqualTo("ok?[");
  }

  @Test
  void anotherProtocolVersionIsReportedBeforeTheRestOfTheStatusIsRead() {
    // a v2 STATUS may have another layout: only the version must be readable
    final byte[] body = new byte[] {2};
    assertThatThrownBy(() -> Messages.decodeStatus(body))
        .isInstanceOfSatisfying(
            UnsupportedProtocolVersionException.class, e -> assertThat(e.version()).isEqualTo(2));
  }
}
