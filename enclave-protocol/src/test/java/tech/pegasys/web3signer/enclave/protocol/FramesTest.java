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

import tech.pegasys.web3signer.enclave.protocol.Frames.Frame;
import tech.pegasys.web3signer.enclave.protocol.Messages.PublicKeysRequest;
import tech.pegasys.web3signer.enclave.protocol.Messages.SealedKey;
import tech.pegasys.web3signer.enclave.protocol.Messages.UnwrapDekRequest;
import tech.pegasys.web3signer.enclave.transport.Connection;

import java.io.ByteArrayOutputStream;
import java.io.EOFException;
import java.io.IOException;
import java.nio.ByteBuffer;
import java.nio.ByteOrder;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.Collections;
import java.util.HexFormat;
import java.util.List;

import org.junit.jupiter.api.Test;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.ValueSource;

class FramesTest {
  private static final int[] OPCODES = {
    Protocol.STATUS,
    Protocol.GET_PUBLIC_KEYS,
    Protocol.SIGN,
    Protocol.GET_EVIDENCE,
    Protocol.UNWRAP_DEK,
    Protocol.LOAD_KEYS
  };

  private static void putUint32(final byte[] body, final int at, final long value) {
    ByteBuffer.wrap(body).order(ByteOrder.LITTLE_ENDIAN).putInt(at, (int) value);
  }

  /** A connection that serves fixed bytes and records what is written to it. */
  private static final class BytesConnection implements Connection {
    private final byte[] data;
    private final ByteArrayOutputStream written = new ByteArrayOutputStream();
    private int position;

    BytesConnection(final byte[] data) {
      this.data = data;
    }

    @Override
    public int read(final byte[] buffer, final int offset, final int length) {
      if (position == data.length) {
        return -1;
      }
      final int n = Math.min(length, data.length - position);
      System.arraycopy(data, position, buffer, offset, n);
      position += n;
      return n;
    }

    @Override
    public void write(final byte[] buffer, final int offset, final int length) {
      written.write(buffer, offset, length);
    }

    @Override
    public void close() {}
  }

  private static byte[] frame(final int requestId, final int kind, final byte[] body)
      throws IOException {
    final BytesConnection connection = new BytesConnection(new byte[0]);
    Frames.write(connection, new Frame(requestId, kind, body));
    return connection.written.toByteArray();
  }

  private static Frame read(final byte[] bytes) throws IOException {
    return Frames.readResponse(new BytesConnection(bytes));
  }

  private static SealedKey sealedKey() {
    return new SealedKey(new byte[48], new byte[12], new byte[48]);
  }

  @Test
  void frameHeaderIsLittleEndianLengthRequestIdAndKind() throws IOException {
    final byte[] frame = frame(0x01020304, Protocol.SIGN, new byte[] {9, 8});
    assertThat(HexFormat.of().formatHex(frame)).isEqualTo("02000000" + "04030201" + "03" + "0908");
    final Frame read = read(frame);
    assertThat(read.requestId()).isEqualTo(0x01020304);
    assertThat(read.kind()).isEqualTo(Protocol.SIGN);
    assertThat(read.body()).containsExactly(9, 8);
  }

  @Test
  void aBodyOfExactlyTheLimitIsWrittenAndRead() throws IOException {
    final byte[] body = new byte[Protocol.MAX_BODY_SIZE];
    body[body.length - 1] = 7;
    assertThat(read(frame(1, Protocol.OK, body)).body()).isEqualTo(body);
  }

  @Test
  void aFrameIsWrittenAsItsHeaderThenItsBodyUncopied() throws IOException {
    final byte[] body = new byte[80];
    final List<byte[]> writes = new ArrayList<>();
    final Connection recording =
        new Connection() {
          @Override
          public int read(final byte[] buffer, final int offset, final int length) {
            return -1;
          }

          @Override
          public void write(final byte[] buffer, final int offset, final int length) {
            writes.add(buffer);
          }

          @Override
          public void close() {}
        };
    Frames.write(recording, new Frame(7, Protocol.OK, body));
    assertThat(writes).hasSize(2);
    assertThat(writes.get(0)).hasSize(Frames.HEADER_SIZE);
    assertThat(writes.get(1)).isSameAs(body);
  }

  @Test
  void aBodyAboveTheLimitIsRejectedBeforeItIsRead() {
    final byte[] header = new byte[Frames.HEADER_SIZE];
    putUint32(header, 0, Protocol.MAX_BODY_SIZE + 1L);
    assertThatThrownBy(() -> read(header))
        .isInstanceOf(IOException.class)
        .hasMessageContaining("out of range");
    putUint32(header, 0, 0xFFFF_FFFFL);
    assertThatThrownBy(() -> read(header)).isInstanceOf(IOException.class);
    assertThatThrownBy(() -> frame(1, Protocol.SIGN, new byte[Protocol.MAX_BODY_SIZE + 1]))
        .isInstanceOf(IllegalArgumentException.class);
  }

  @Test
  void requestLimitsAreTheLargestEncodedRequests() {
    assertThat(Messages.encodeStatusRequest())
        .hasSize(Protocol.maxRequestBodySize(Protocol.STATUS));
    assertThat(Messages.encodePublicKeysRequest(new PublicKeysRequest(0, 1)))
        .hasSize(Protocol.maxRequestBodySize(Protocol.GET_PUBLIC_KEYS));
    assertThat(
            Messages.encodeSignRequest(
                new Messages.SignRequest(
                    new byte[Protocol.PUBLIC_KEY_SIZE], new byte[Protocol.SIGNING_ROOT_SIZE])))
        .hasSize(Protocol.maxRequestBodySize(Protocol.SIGN));
    assertThat(Messages.encodeNonce(new byte[Protocol.MAX_NONCE_SIZE]))
        .hasSize(Protocol.maxRequestBodySize(Protocol.GET_EVIDENCE));
    assertThat(
            Messages.encodeUnwrapDekRequest(
                new UnwrapDekRequest(Protocol.BLOB_FORMAT_CMS, new byte[Protocol.MAX_BLOB_SIZE])))
        .hasSize(Protocol.maxRequestBodySize(Protocol.UNWRAP_DEK));
    assertThat(Messages.encodeSealedKeys(Collections.nCopies(Protocol.MAX_LOAD_KEYS, sealedKey())))
        .hasSize(Protocol.maxRequestBodySize(Protocol.LOAD_KEYS));
  }

  @Test
  void aRequestAtItsLimitIsReadAndOneByteOverIsRefusedBeforeItsBody() throws IOException {
    for (final int opcode : OPCODES) {
      final int max = Protocol.maxRequestBodySize(opcode);
      final byte[] body = new byte[max];
      assertThat(Frames.readRequest(new BytesConnection(frame(1, opcode, body))).body())
          .isEqualTo(body);

      final byte[] header = Arrays.copyOf(frame(1, opcode, new byte[0]), Frames.HEADER_SIZE);
      putUint32(header, 0, max + 1L);
      assertThatThrownBy(() -> Frames.readRequest(new BytesConnection(header)))
          .isInstanceOf(IOException.class)
          .hasMessageContaining("out of range for " + Protocol.opcodeName(opcode));
    }
  }

  /** Lengths around the 4 KB pieces that discard reads, so a last partial piece is covered. */
  @ParameterizedTest
  @ValueSource(ints = {0, 4096, 4097, Protocol.MAX_BODY_SIZE})
  void anUnknownOpcodesBodyIsDiscardedAndTheNextRequestIsRead(final int length) throws IOException {
    final byte[] body = new byte[length];
    Arrays.fill(body, (byte) 0x5a);
    final byte[] unknown = frame(1, 0x7f, body);
    final byte[] status = frame(2, Protocol.STATUS, new byte[0]);
    final byte[] stream = Arrays.copyOf(unknown, unknown.length + status.length);
    System.arraycopy(status, 0, stream, unknown.length, status.length);
    final BytesConnection connection = new BytesConnection(stream);

    final Frame first = Frames.readRequest(connection);
    assertThat(first.requestId()).isEqualTo(1);
    assertThat(first.kind()).isEqualTo(0x7f);
    assertThat(first.body()).isEmpty();
    final Frame second = Frames.readRequest(connection);
    assertThat(second.requestId()).isEqualTo(2);
    assertThat(second.kind()).isEqualTo(Protocol.STATUS);
    assertThat(second.body()).isEmpty();
  }

  @Test
  void anUnknownResultCodeHasAGenericName() {
    assertThat(Protocol.resultName(200)).isEqualTo("RESULT_200");
  }

  @Test
  void aKindThatDoesNotFitAByteIsNotSent() {
    assertThatThrownBy(() -> frame(1, 256, new byte[0]))
        .isInstanceOf(IllegalArgumentException.class)
        .hasMessageContaining("kind out of range");
    assertThatThrownBy(() -> frame(1, -1, new byte[0]))
        .isInstanceOf(IllegalArgumentException.class);
  }

  @Test
  void aStreamThatEndsInsideAFrameIsAnError() throws IOException {
    final byte[] frame = frame(1, Protocol.OK, new byte[10]);
    assertThatThrownBy(() -> read(Arrays.copyOf(frame, Frames.HEADER_SIZE - 1)))
        .isInstanceOf(EOFException.class);
    assertThatThrownBy(() -> read(Arrays.copyOf(frame, frame.length - 1)))
        .isInstanceOf(EOFException.class);
  }

  @Test
  void aStreamThatEndsInsideAnUnknownOpcodesDiscardedBodyIsAnError() throws IOException {
    final byte[] frame = frame(1, 0x7f, new byte[10]);
    final byte[] truncated = Arrays.copyOf(frame, Frames.HEADER_SIZE + 5);
    assertThatThrownBy(() -> Frames.readRequest(new BytesConnection(truncated)))
        .isInstanceOf(EOFException.class);
  }
}
