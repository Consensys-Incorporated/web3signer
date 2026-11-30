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
package tech.pegasys.web3signer.enclave.signer;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;
import static org.junit.jupiter.api.Assertions.assertTimeoutPreemptively;

import tech.pegasys.teku.bls.BLS;
import tech.pegasys.teku.bls.BLSKeyPair;
import tech.pegasys.web3signer.enclave.client.EnclaveClient;
import tech.pegasys.web3signer.enclave.client.EnclaveException;
import tech.pegasys.web3signer.enclave.protocol.Frames;
import tech.pegasys.web3signer.enclave.protocol.Frames.Frame;
import tech.pegasys.web3signer.enclave.protocol.Messages;
import tech.pegasys.web3signer.enclave.protocol.Messages.PublicKeysRequest;
import tech.pegasys.web3signer.enclave.protocol.Messages.SignRequest;
import tech.pegasys.web3signer.enclave.protocol.Messages.Status;
import tech.pegasys.web3signer.enclave.protocol.Protocol;
import tech.pegasys.web3signer.enclave.signer.dev.DevEvidenceProvider;
import tech.pegasys.web3signer.enclave.transport.Connection;
import tech.pegasys.web3signer.enclave.transport.EnclaveAddress;
import tech.pegasys.web3signer.enclave.transport.Listener;

import java.io.IOException;
import java.lang.foreign.Arena;
import java.lang.foreign.MemorySegment;
import java.nio.ByteBuffer;
import java.nio.ByteOrder;
import java.time.Duration;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.List;
import java.util.Map;
import java.util.Random;
import java.util.concurrent.atomic.AtomicInteger;

import org.apache.tuweni.bytes.Bytes;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.Test;

class SignerServerTest {
  private final List<AutoCloseable> resources = new ArrayList<>();
  private InProcessEnclaveSigner signer;
  private SignerContext context;
  private final Random random = new Random(1);

  @AfterEach
  void tearDown() throws Exception {
    for (final AutoCloseable resource : resources.reversed()) {
      resource.close();
    }
  }

  private void startServer() {
    signer = new InProcessEnclaveSigner();
    resources.add(signer);
    context = signer.context();
  }

  private EnclaveClient client() {
    final EnclaveClient client =
        EnclaveClient.create(signer.address(), new EnclaveClient.Options(1, Duration.ofSeconds(5)));
    resources.add(client);
    return client;
  }

  /** Puts keys into the key table and initializes the signer, as a LOAD_KEYS answered OK would. */
  private void preload(final List<BLSKeyPair> keys) {
    TestKeys.load(context.keys(), context.blst(), keys);
    context.initialized().set(true);
  }

  private Connection connect() throws IOException {
    final Connection connection = signer.address().connect(5000, 5000);
    resources.add(connection);
    return connection;
  }

  private static void send(final Connection connection, final byte[] bytes) throws IOException {
    connection.write(bytes, 0, bytes.length);
  }

  /** Sends one request frame and reads the response. */
  private static Frame exchange(
      final Connection connection, final int requestId, final int opcode, final byte[] body)
      throws IOException {
    Frames.write(connection, new Frame(requestId, opcode, body));
    final Frame response = Frames.readResponse(connection);
    assertThat(response.requestId()).isEqualTo(requestId);
    return response;
  }

  private static byte[] publicKey(final BLSKeyPair key) {
    return key.getPublicKey().toBytesCompressed().toArrayUnsafe();
  }

  @Test
  void statusReportsThePlatformAndKeyCount() throws IOException {
    startServer();
    preload(TestKeys.random(2));
    final Status status = client().status();
    assertThat(status.protocolVersion()).isEqualTo(Protocol.VERSION);
    assertThat(status.platformName()).isEqualTo("dev");
    assertThat(status.keyCount()).isEqualTo(2);
    assertThat(status.version()).isEqualTo(EnclaveSignerApp.implementationVersion());
    assertThat(status.cpus()).isEqualTo(Runtime.getRuntime().availableProcessors());
    assertThat(status.bootId()).hasSize(32);
  }

  @Test
  void unknownKeyIsRefused() throws IOException {
    startServer();
    preload(TestKeys.random(1));
    final byte[] other = publicKey(TestKeys.random(1).get(0));
    assertThatThrownBy(() -> client().sign(other, new byte[32]))
        .isInstanceOfSatisfying(
            EnclaveException.class,
            e -> {
              assertThat(e.result()).isEqualTo(Protocol.RESOURCE_UNAVAILABLE);
              assertThat(e.detail()).isEqualTo("the enclave does not hold this key");
            });
  }

  @Test
  void signAndListKeysAreRefusedBeforeAnyLoadAnswerOk() throws IOException {
    startServer();
    final Connection connection = connect();
    final byte[] signRequest =
        Messages.encodeSignRequest(new SignRequest(new byte[48], new byte[32]));
    assertThat(exchange(connection, 1, Protocol.SIGN, signRequest).kind())
        .isEqualTo(Protocol.NOT_INITIALIZED);
    // checked before the body is decoded: a body of the wrong layout gets the same answer
    assertThat(exchange(connection, 2, Protocol.SIGN, new byte[79]).kind())
        .isEqualTo(Protocol.NOT_INITIALIZED);
    final byte[] listRequest = Messages.encodePublicKeysRequest(new PublicKeysRequest(0, 10));
    assertThat(exchange(connection, 3, Protocol.GET_PUBLIC_KEYS, listRequest).kind())
        .isEqualTo(Protocol.NOT_INITIALIZED);
    assertThat(exchange(connection, 4, Protocol.GET_PUBLIC_KEYS, new byte[8]).kind())
        .isEqualTo(Protocol.NOT_INITIALIZED);
    assertThat(exchange(connection, 5, Protocol.STATUS, Messages.encodeStatusRequest()).kind())
        .isEqualTo(Protocol.OK);
  }

  @Test
  void publicKeyPagesAreCompleteAndOrdered() throws IOException {
    startServer();
    final int count = 20_000;
    final byte[] keys = new byte[count * 48];
    random.nextBytes(keys);
    try (Arena arena = Arena.ofConfined()) {
      final MemorySegment scalars = arena.allocate(count * 32L, 8);
      assertThat(context.keys().addAll(keys, scalars, count)).isEqualTo(count);
    }
    context.initialized().set(true);
    final List<byte[]> listed = client().publicKeys();
    assertThat(listed).hasSize(count);
    for (int i = 0; i < count; i++) {
      assertThat(listed.get(i)).isEqualTo(Arrays.copyOfRange(keys, i * 48, i * 48 + 48));
    }

    final Connection connection = connect();
    final Frame tail =
        exchange(
            connection,
            1,
            Protocol.GET_PUBLIC_KEYS,
            Messages.encodePublicKeysRequest(new PublicKeysRequest(19_998, 5)));
    assertThat(tail.kind()).isEqualTo(Protocol.OK);
    assertThat(Messages.decodePublicKeys(tail.body())).hasSize(2);
  }

  @Test
  void connectionAboveTheMaximumIsRefusedUntilOneEnds() throws Exception {
    startServer();
    final List<Connection> connections = new ArrayList<>();
    for (int i = 0; i < SignerServer.MAX_CONNECTIONS; i++) {
      final Connection connection = connect();
      connections.add(connection);
      assertThat(exchange(connection, i, Protocol.STATUS, Messages.encodeStatusRequest()).kind())
          .isEqualTo(Protocol.OK);
    }
    final Connection extra = connect();
    Frames.write(extra, new Frame(65, Protocol.STATUS, Messages.encodeStatusRequest()));
    assertThat(readOrEnd(extra)).isEqualTo(-1);

    // the slot of a connection that ends is free again once the server sees the end
    connections.get(0).close();
    for (int attempt = 1; ; attempt++) {
      try (Connection next = signer.address().connect(5000, 5000)) {
        assertThat(exchange(next, 66, Protocol.STATUS, Messages.encodeStatusRequest()).kind())
            .isEqualTo(Protocol.OK);
        return;
      } catch (final IOException refused) {
        if (attempt == 100) {
          throw refused;
        }
        Thread.sleep(50); // the server frees the slot when its connection thread ends
      }
    }
  }

  @Test
  void closeEndsTheActiveConnectionsAndTheAcceptLoop() throws IOException {
    final SignerServer server =
        EnclaveSignerApp.start(
            BlstTestLibrary.blst(),
            new DevEvidenceProvider(),
            Protocol.PLATFORM_DEV,
            EnclaveAddress.parseListen("tcp:127.0.0.1:0"));
    resources.add(server);
    final List<Connection> connections = new ArrayList<>();
    for (int i = 0; i < 2; i++) {
      final Connection connection = server.address().connect(5000, 10_000);
      resources.add(connection);
      connections.add(connection);
      assertThat(exchange(connection, i, Protocol.STATUS, Messages.encodeStatusRequest()).kind())
          .isEqualTo(Protocol.OK);
    }
    server.close();
    for (final Connection connection : connections) {
      // end of stream, not a read timeout
      assertThat(connection.read(new byte[1], 0, 1)).isEqualTo(-1);
    }
    assertTimeoutPreemptively(Duration.ofSeconds(10), server::awaitTermination);
  }

  @Test
  void anAcceptFailureDoesNotStopTheServer() throws IOException {
    final Listener tcp = EnclaveAddress.parseListen("tcp:127.0.0.1:0").listen();
    final AtomicInteger accepts = new AtomicInteger();
    final Listener failsOnce =
        new Listener() {
          @Override
          public Connection accept() throws IOException {
            if (accepts.getAndIncrement() == 0) {
              throw new IOException("Too many open files");
            }
            return tcp.accept();
          }

          @Override
          public EnclaveAddress address() {
            return tcp.address();
          }

          @Override
          public void close() {
            tcp.close();
          }
        };
    final SignerServer server =
        new SignerServer(
            failsOnce,
            SignerContext.create(
                BlstTestLibrary.blst(),
                new DevEvidenceProvider(),
                Map.of(),
                Protocol.PLATFORM_DEV,
                "test"));
    resources.add(server);
    server.start();
    final Connection connection = server.address().connect(5000, 10_000);
    resources.add(connection);
    assertThat(exchange(connection, 1, Protocol.STATUS, Messages.encodeStatusRequest()).kind())
        .isEqualTo(Protocol.OK);
    assertThat(accepts.get()).isGreaterThanOrEqualTo(2);
  }

  /** Reads one byte; -1 when the peer closed or reset the connection. */
  private static int readOrEnd(final Connection connection) {
    try {
      return connection.read(new byte[1], 0, 1);
    } catch (final IOException e) {
      return -1;
    }
  }

  @Test
  void pipelinedRequestsAreAnsweredInOrder() throws IOException {
    startServer();
    final List<BLSKeyPair> keys = TestKeys.random(8);
    preload(keys);
    final Bytes root = Bytes.random(32);
    final Connection connection = connect();
    for (int i = 0; i < 8; i++) {
      final byte[] body =
          Messages.encodeSignRequest(new SignRequest(publicKey(keys.get(i)), root.toArrayUnsafe()));
      Frames.write(connection, new Frame(100 + i, Protocol.SIGN, body));
    }
    for (int i = 0; i < 8; i++) {
      final Frame response = Frames.readResponse(connection);
      assertThat(response.requestId()).isEqualTo(100 + i);
      assertThat(response.kind()).isEqualTo(Protocol.OK);
      assertThat(Bytes.wrap(Messages.decodeSignature(response.body())))
          .isEqualTo(BLS.sign(keys.get(i).getSecretKey(), root).toBytesCompressed());
    }
  }

  @Test
  void malformedRequestsAreBadRequestsAndKeepTheConnection() throws IOException {
    startServer();
    context.initialized().set(true); // otherwise SIGN and GET_PUBLIC_KEYS answer NOT_INITIALIZED
    final Connection connection = connect();
    // SIGN takes a 48-byte public key and a 32-byte signing root, nothing else
    assertThat(exchange(connection, 1, Protocol.SIGN, new byte[79]).kind())
        .isEqualTo(Protocol.BAD_REQUEST);
    // the body of an unknown opcode is discarded unread and the connection stays in step
    final Frame unknown = exchange(connection, 3, 0x7f, new byte[100]);
    assertThat(unknown.kind()).isEqualTo(Protocol.UNSUPPORTED);
    assertThat(Messages.decodeErrorMessage(unknown.body())).isEqualTo("unknown opcode 0x7f");
    // offset 0, limit 0
    final Frame badLimit = exchange(connection, 4, Protocol.GET_PUBLIC_KEYS, new byte[8]);
    assertThat(badLimit.kind()).isEqualTo(Protocol.BAD_REQUEST);
    assertThat(Messages.decodeErrorMessage(badLimit.body())).contains("limit");
    assertThat(exchange(connection, 6, Protocol.STATUS, Messages.encodeStatusRequest()).kind())
        .isEqualTo(Protocol.OK);
  }

  @Test
  void anOversizedRequestClosesTheConnectionWithoutAReply() throws IOException {
    startServer();
    final Connection connection = connect();
    final byte[] header =
        ByteBuffer.allocate(Frames.HEADER_SIZE)
            .order(ByteOrder.LITTLE_ENDIAN)
            .putInt(0, Protocol.maxRequestBodySize(Protocol.SIGN) + 1)
            .put(8, (byte) Protocol.SIGN)
            .array();
    send(connection, header);
    assertThat(readOrEnd(connection)).isEqualTo(-1);
  }
}
