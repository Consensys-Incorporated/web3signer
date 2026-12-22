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
import tech.pegasys.teku.bls.BLSSignature;
import tech.pegasys.web3signer.enclave.client.EnclaveClient;
import tech.pegasys.web3signer.enclave.client.EnclaveException;
import tech.pegasys.web3signer.enclave.protocol.Containers.AttestationData;
import tech.pegasys.web3signer.enclave.protocol.Containers.BeaconBlockHeader;
import tech.pegasys.web3signer.enclave.protocol.Containers.Checkpoint;
import tech.pegasys.web3signer.enclave.protocol.Frames;
import tech.pegasys.web3signer.enclave.protocol.Frames.Frame;
import tech.pegasys.web3signer.enclave.protocol.Messages;
import tech.pegasys.web3signer.enclave.protocol.Messages.PublicKeysRequest;
import tech.pegasys.web3signer.enclave.protocol.Messages.Status;
import tech.pegasys.web3signer.enclave.protocol.Protocol;
import tech.pegasys.web3signer.enclave.protocol.SignRequests;
import tech.pegasys.web3signer.enclave.protocol.SignRequests.ObjectRoot;
import tech.pegasys.web3signer.enclave.protocol.SignRequests.SignPayload;
import tech.pegasys.web3signer.enclave.protocol.SignRequests.SignRequest;
import tech.pegasys.web3signer.enclave.protocol.SignType;
import tech.pegasys.web3signer.enclave.protocol.TestSignRequests;
import tech.pegasys.web3signer.enclave.signer.channel.TrustCertificate.TrustRejectedException;
import tech.pegasys.web3signer.enclave.signer.dev.DevEvidenceProvider;
import tech.pegasys.web3signer.enclave.transport.Connection;
import tech.pegasys.web3signer.enclave.transport.EnclaveAddress;
import tech.pegasys.web3signer.enclave.transport.Listener;
import tech.pegasys.web3signer.enclave.transport.TestChannelPki;
import tech.pegasys.web3signer.enclave.transport.TestChannelPki.Identity;
import tech.pegasys.web3signer.enclave.transport.Tls;
import tech.pegasys.web3signer.enclave.transport.TlsConnection;

import java.io.EOFException;
import java.io.IOException;
import java.net.ConnectException;
import java.net.SocketTimeoutException;
import java.nio.ByteBuffer;
import java.nio.ByteOrder;
import java.security.cert.X509Certificate;
import java.time.Duration;
import java.time.Instant;
import java.util.ArrayList;
import java.util.List;
import java.util.Map;
import java.util.concurrent.atomic.AtomicInteger;
import javax.net.ssl.SSLContext;
import javax.net.ssl.SSLException;

import org.apache.tuweni.bytes.Bytes;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.Test;

class SignerServerTest {
  private static final TestChannelPki PKI = TestChannelPki.shared();

  private final List<AutoCloseable> resources = new ArrayList<>();
  private InProcessEnclaveSigner signer;
  private SignerContext context;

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
        EnclaveClient.create(
            signer.address(),
            PKI.clientContext(PKI.client()),
            new EnclaveClient.Options(1, Duration.ofSeconds(5)));
    resources.add(client);
    return client;
  }

  /**
   * Installs {@link TestChannelPki#ca()} as the trust certificate, as a LOAD_TRUST would: the
   * connections opened afterwards are trusted.
   */
  private void installTrust() {
    final byte[] dek = TestEnvelopes.randomBytes(32);
    try {
      context
          .trust()
          .load(
              TestEnvelopes.sealTrust(dek, PKI.ca()),
              dek,
              new X509Certificate[] {PKI.client().certificate()});
    } catch (final TrustRejectedException e) {
      throw new IllegalStateException(e);
    }
  }

  /**
   * Installs the trust certificate, puts keys into the key table and initializes the signer, as a
   * provisioning would.
   */
  private void preload(final List<BLSKeyPair> keys) {
    installTrust();
    TestKeys.load(context.keys(), context.blst(), keys);
    context.initialized().set(true);
  }

  private Connection connect() throws IOException {
    final Connection connection = connect(signer.address(), 5000);
    resources.add(connection);
    return connection;
  }

  /** A TLS connection that presents {@link TestChannelPki#client()}. */
  private static Connection connect(final EnclaveAddress address, final int ioTimeoutMillis)
      throws IOException {
    return connect(address, ioTimeoutMillis, PKI.clientContext(PKI.client()));
  }

  private static Connection connect(
      final EnclaveAddress address, final int ioTimeoutMillis, final SSLContext tls)
      throws IOException {
    return TlsConnection.handshake(address.connect(5000, ioTimeoutMillis), Tls.clientEngine(tls));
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
    assertThat(status.trustInstalled()).isTrue();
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
    assertThatThrownBy(() -> client().sign(TestSignRequests.any(other)))
        .isInstanceOfSatisfying(
            EnclaveException.class,
            e -> {
              assertThat(e.result()).isEqualTo(Protocol.RESOURCE_UNAVAILABLE);
              assertThat(e.detail()).isEqualTo("the enclave does not hold this key");
            });
  }

  @Test
  void typedRequestForAnUnknownKeyIsRefusedBeforeTheRootIsChecked() {
    startServer();
    preload(TestKeys.random(1));
    final byte[] other = publicKey(TestKeys.random(1).get(0));
    final EnclaveClient client = client();
    for (final SignRequest right : oneRequestPerOpcode(other)) {
      final SignRequest wrongRoot =
          new SignRequest(
              right.pubKey(),
              right.forkVersion(),
              right.genesisValidatorsRoot(),
              right.payload(),
              new byte[32]);
      for (final SignRequest request : List.of(right, wrongRoot)) {
        assertThatThrownBy(() -> client.sign(request))
            .as(Protocol.opcodeName(request.opcode()))
            .isInstanceOfSatisfying(
                EnclaveException.class,
                e -> {
                  assertThat(e.result()).isEqualTo(Protocol.RESOURCE_UNAVAILABLE);
                  assertThat(e.detail()).isEqualTo("the enclave does not hold this key");
                });
      }
    }
  }

  private static List<SignRequest> oneRequestPerOpcode(final byte[] pubKey) {
    return List.of(
        TestSignRequests.block(pubKey),
        TestSignRequests.attestation(pubKey),
        TestSignRequests.any(pubKey));
  }

  @Test
  void signAndListKeysAreRefusedBeforeAnyLoadAnswerOk() throws IOException {
    startServer();
    installTrust();
    final Connection connection = connect();
    final byte[] signRequest = SignRequests.encode(TestSignRequests.any(new byte[48]));
    assertThat(exchange(connection, 1, Protocol.SIGN_OBJECT_ROOT, signRequest).kind())
        .isEqualTo(Protocol.NOT_INITIALIZED);
    // checked before the body is decoded: a body of the wrong layout gets the same answer
    assertThat(exchange(connection, 2, Protocol.SIGN_OBJECT_ROOT, new byte[79]).kind())
        .isEqualTo(Protocol.NOT_INITIALIZED);
    final byte[] listRequest = Messages.encodePublicKeysRequest(new PublicKeysRequest(0, 10));
    assertThat(exchange(connection, 3, Protocol.GET_PUBLIC_KEYS, listRequest).kind())
        .isEqualTo(Protocol.NOT_INITIALIZED);
    assertThat(exchange(connection, 4, Protocol.GET_PUBLIC_KEYS, new byte[8]).kind())
        .isEqualTo(Protocol.NOT_INITIALIZED);
    for (final SignRequest request : oneRequestPerOpcode(new byte[48])) {
      final int opcode = request.opcode();
      assertThat(exchange(connection, 10 + opcode, opcode, SignRequests.encode(request)).kind())
          .as(Protocol.opcodeName(opcode))
          .isEqualTo(Protocol.NOT_INITIALIZED);
      final byte[] malformed = new byte[Protocol.maxRequestBodySize(opcode) - 1];
      assertThat(exchange(connection, 20 + opcode, opcode, malformed).kind())
          .as(Protocol.opcodeName(opcode))
          .isEqualTo(Protocol.NOT_INITIALIZED);
    }
    assertThat(exchange(connection, 5, Protocol.STATUS, Messages.encodeStatusRequest()).kind())
        .isEqualTo(Protocol.OK);
  }

  @Test
  void publicKeyPagesAreCompleteAndOrdered() throws IOException {
    startServer();
    final int count = 20_000;
    installTrust();
    final List<byte[]> keys = TestKeys.addRandom(context.keys(), count);
    context.initialized().set(true);
    final List<byte[]> listed = client().publicKeys();
    assertThat(listed).hasSize(count);
    for (int i = 0; i < count; i++) {
      assertThat(listed.get(i)).isEqualTo(keys.get(i));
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
    for (int i = 0; i < Protocol.MAX_CONNECTIONS; i++) {
      final Connection connection = connect();
      connections.add(connection);
      assertThat(exchange(connection, i, Protocol.STATUS, Messages.encodeStatusRequest()).kind())
          .isEqualTo(Protocol.OK);
    }
    // the server closes the extra connection before its handshake: worth trying again later
    assertThatThrownBy(this::connect).isInstanceOf(ConnectException.class);

    // the slot of a connection that ends is free again once the server sees the end
    connections.get(0).close();
    for (int attempt = 1; ; attempt++) {
      try (Connection next = connect(signer.address(), 5000)) {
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
        new SignerServer(
            EnclaveAddress.parseListen("tcp:127.0.0.1:0").listen(),
            EnclaveSignerApp.createContext(
                BlstTestLibrary.blst(), new DevEvidenceProvider(), Protocol.PLATFORM_DEV),
            Watchdog.halting());
    resources.add(server);
    server.start();
    final List<Connection> connections = new ArrayList<>();
    for (int i = 0; i < 2; i++) {
      final Connection connection = connect(server.address(), 10_000);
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
                "test"),
            Watchdog.halting());
    resources.add(server);
    server.start();
    final Connection connection = connect(server.address(), 10_000);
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

  /** Every message type, each with the signing root the enclave computes. */
  private static List<SignRequest> everyRequestType(final byte[] pubKey) {
    final List<SignRequest> requests = new ArrayList<>();
    requests.add(TestSignRequests.block(pubKey));
    requests.add(TestSignRequests.attestation(pubKey));
    for (final SignType type : SignType.values()) {
      requests.add(TestSignRequests.objectRoot(pubKey, type));
    }
    return requests;
  }

  private static boolean verifies(
      final BLSKeyPair key, final byte[] signingRoot, final byte[] signature) {
    return BLS.verify(
        key.getPublicKey(),
        Bytes.wrap(signingRoot),
        BLSSignature.fromBytesCompressed(Bytes.wrap(signature)));
  }

  @Test
  void everyRequestTypeSignsItsSigningRoot() {
    startServer();
    final BLSKeyPair key = TestKeys.random(1).get(0);
    preload(List.of(key));
    final EnclaveClient client = client();
    for (final SignRequest request : everyRequestType(publicKey(key))) {
      final byte[] signature = client.sign(request);
      assertThat(verifies(key, request.signingRoot(), signature))
          .as(Protocol.opcodeName(request.opcode()))
          .isTrue();
    }
  }

  @Test
  void rootMismatchIsRefused() {
    startServer();
    final BLSKeyPair key = TestKeys.random(1).get(0);
    preload(List.of(key));
    final EnclaveClient client = client();
    for (final SignRequest right : oneRequestPerOpcode(publicKey(key))) {
      final SignRequest wrong =
          new SignRequest(
              right.pubKey(),
              right.forkVersion(),
              right.genesisValidatorsRoot(),
              right.payload(),
              TestEnvelopes.randomBytes(32));
      assertRootMismatch(client, wrong);
    }
  }

  @Test
  void changedMessageWithItsOldRootIsRefused() {
    startServer();
    final BLSKeyPair key = TestKeys.random(1).get(0);
    preload(List.of(key));
    final EnclaveClient client = client();
    final SignRequest block = TestSignRequests.block(publicKey(key));
    final BeaconBlockHeader header = (BeaconBlockHeader) block.payload();
    assertRootMismatch(
        client,
        withPayload(
            block,
            new BeaconBlockHeader(
                header.slot() + 1,
                header.proposerIndex(),
                header.parentRoot(),
                header.stateRoot(),
                header.bodyRoot())));
    final SignRequest attestation = TestSignRequests.attestation(publicKey(key));
    final AttestationData data = (AttestationData) attestation.payload();
    assertRootMismatch(
        client,
        withPayload(
            attestation,
            new AttestationData(
                data.slot(),
                data.index(),
                data.beaconBlockRoot(),
                data.source(),
                new Checkpoint(data.target().epoch() + 1, data.target().root()))));
    final SignRequest randao = TestSignRequests.any(publicKey(key));
    final ObjectRoot objectRoot = (ObjectRoot) randao.payload();
    assertRootMismatch(
        client, withPayload(randao, new ObjectRoot(SignType.VOLUNTARY_EXIT, objectRoot.root())));
  }

  private SignRequest withPayload(final SignRequest request, final SignPayload payload) {
    return new SignRequest(
        request.pubKey(),
        request.forkVersion(),
        request.genesisValidatorsRoot(),
        payload,
        request.signingRoot());
  }

  private void assertRootMismatch(final EnclaveClient client, final SignRequest request) {
    assertThatThrownBy(() -> client.sign(request))
        .as(Protocol.opcodeName(request.opcode()))
        .isInstanceOfSatisfying(
            EnclaveException.class,
            e -> {
              assertThat(e.result()).isEqualTo(Protocol.SIGNING_ROOT_MISMATCH);
              assertThat(e.detail())
                  .isEqualTo("the signing root differs from the one the enclave computed");
            });
  }

  @Test
  void blockThroughObjectRootIsImpossible() {
    startServer();
    final BLSKeyPair key = TestKeys.random(1).get(0);
    preload(List.of(key));
    final EnclaveClient client = client();
    final SignRequest block = TestSignRequests.block(publicKey(key));
    for (final SignType type : SignType.values()) {
      final SignRequest viaSign =
          TestSignRequests.objectRoot(publicKey(key), type, block.payload().hashTreeRoot());
      final byte[] signature = client.sign(viaSign);
      assertThat(verifies(key, viaSign.signingRoot(), signature)).as(type.name()).isTrue();
      assertThat(verifies(key, block.signingRoot(), signature)).as(type.name()).isFalse();
      // asking for the block's signing root outright is a mismatch
      final SignRequest claimingTheBlock =
          new SignRequest(
              viaSign.pubKey(),
              viaSign.forkVersion(),
              viaSign.genesisValidatorsRoot(),
              viaSign.payload(),
              block.signingRoot());
      assertThatThrownBy(() -> client.sign(claimingTheBlock))
          .isInstanceOfSatisfying(
              EnclaveException.class,
              e -> assertThat(e.result()).isEqualTo(Protocol.SIGNING_ROOT_MISMATCH));
    }
  }

  @Test
  void unknownTypeIsUnsupported() throws IOException {
    startServer();
    final BLSKeyPair key = TestKeys.random(1).get(0);
    preload(List.of(key));
    final Connection connection = connect();
    final byte[] body = SignRequests.encode(TestSignRequests.any(publicKey(key)));
    int requestId = 1;
    for (final int code : new int[] {0, 14, 255}) {
      // the sign type follows the public key and the fork fields
      body[Protocol.PUBLIC_KEY_SIZE + Protocol.FORK_VERSION_SIZE + Protocol.ROOT_SIZE] =
          (byte) code;
      final Frame response = exchange(connection, requestId++, Protocol.SIGN_OBJECT_ROOT, body);
      assertThat(response.kind()).isEqualTo(Protocol.UNSUPPORTED);
      assertThat(Messages.decodeErrorMessage(response.body()))
          .isEqualTo("unsupported sign type " + code);
    }
  }

  @Test
  void pipelinedRequestsAreAnsweredInOrder() throws IOException {
    startServer();
    final List<BLSKeyPair> keys = TestKeys.random(8);
    preload(keys);
    final List<SignRequest> requests = new ArrayList<>();
    final Connection connection = connect();
    for (int i = 0; i < 8; i++) {
      final SignRequest request = TestSignRequests.any(publicKey(keys.get(i)));
      requests.add(request);
      Frames.write(
          connection, new Frame(100 + i, Protocol.SIGN_OBJECT_ROOT, SignRequests.encode(request)));
    }
    for (int i = 0; i < 8; i++) {
      final Frame response = Frames.readResponse(connection);
      assertThat(response.requestId()).isEqualTo(100 + i);
      assertThat(response.kind()).isEqualTo(Protocol.OK);
      assertThat(Bytes.wrap(Messages.decodeSignature(response.body())))
          .isEqualTo(
              BLS.sign(keys.get(i).getSecretKey(), Bytes.wrap(requests.get(i).signingRoot()))
                  .toBytesCompressed());
    }
  }

  @Test
  void malformedRequestsAreBadRequestsAndKeepTheConnection() throws IOException {
    startServer();
    installTrust();
    context.initialized().set(true); // otherwise signing and GET_PUBLIC_KEYS answer NOT_INITIALIZED
    final Connection connection = connect();
    // every signing opcode takes a body of exactly its size
    for (final int opcode :
        new int[] {Protocol.SIGN_OBJECT_ROOT, Protocol.SIGN_BLOCK, Protocol.SIGN_ATTESTATION}) {
      final int size = Protocol.maxRequestBodySize(opcode);
      assertThat(exchange(connection, 1, opcode, new byte[size - 1]).kind())
          .isEqualTo(Protocol.BAD_REQUEST);
    }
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
  void theRetiredSignOpcodeIsUnsupported() throws IOException {
    startServer();
    context.initialized().set(true);
    final Connection connection = connect();
    // the retired SIGN body: a public key and a signing root
    final Frame retired = exchange(connection, 1, 0x03, new byte[48 + 32]);
    assertThat(retired.kind()).isEqualTo(Protocol.UNSUPPORTED);
    assertThat(exchange(connection, 2, Protocol.STATUS, Messages.encodeStatusRequest()).kind())
        .isEqualTo(Protocol.OK);
  }

  @Test
  void anOversizedRequestClosesTheConnectionWithoutAReply() throws IOException {
    startServer();
    final Connection connection = connect();
    final byte[] header =
        ByteBuffer.allocate(Frames.HEADER_SIZE)
            .order(ByteOrder.LITTLE_ENDIAN)
            .putInt(0, Protocol.maxRequestBodySize(Protocol.SIGN_OBJECT_ROOT) + 1)
            .put(8, (byte) Protocol.SIGN_OBJECT_ROOT)
            .array();
    send(connection, header);
    assertThat(readOrEnd(connection)).isEqualTo(-1);
  }

  @Test
  void aPlaintextRequestGetsNoAnswer() throws IOException {
    startServer();
    final Connection plaintext = signer.address().connect(5000, 5000);
    resources.add(plaintext);
    Frames.write(plaintext, new Frame(7, Protocol.STATUS, Messages.encodeStatusRequest()));
    // the signer's TLS alert is shorter than a frame header: an older Web3Signer reads no answer
    assertThatThrownBy(() -> Frames.readResponse(plaintext))
        .isInstanceOf(EOFException.class)
        .hasMessage("Connection closed by peer");
  }

  @Test
  void everyConnectionPresentsTheChannelKey() throws IOException {
    startServer();
    final Connection connection = connect();
    final X509Certificate certificate =
        Tls.peerCertificate(connection.tlsSession().orElseThrow()).orElseThrow();
    assertThat(certificate.getPublicKey().getEncoded())
        .isEqualTo(context.channel().publicKeySpki());
    // TLS 1.3 implementations such as rustls refuse older versions
    assertThat(certificate.getVersion()).isEqualTo(3);
    assertThat(connection.tlsSession().orElseThrow().getProtocol()).isEqualTo(Tls.PROTOCOL);
    assertThat(connection.tlsSession().orElseThrow().getCipherSuite()).isEqualTo(Tls.CIPHER_SUITE);
  }

  /** Asserts that the signer refuses {@code tls} at the handshake: no request gets an answer. */
  private void assertHandshakeRefused(final SSLContext tls) {
    assertThatThrownBy(
            () -> {
              try (Connection connection = connect(signer.address(), 5000, tls)) {
                // TLS 1.3: the client may finish its side before the server's alert arrives
                exchange(connection, 1, Protocol.STATUS, Messages.encodeStatusRequest());
              }
            })
        .isInstanceOf(SSLException.class);
  }

  @Test
  void aHandshakeWithoutAClientCertificateFailsBeforeAndAfterTheInstall() throws IOException {
    startServer();
    assertHandshakeRefused(PKI.anonymousContext());
    installTrust();
    assertHandshakeRefused(PKI.anonymousContext());
    // a connection with an accepted certificate is served
    assertThat(exchange(connect(), 1, Protocol.STATUS, Messages.encodeStatusRequest()).kind())
        .isEqualTo(Protocol.OK);
  }

  @Test
  void beforeTheInstallAnyClientCertificateIsAcceptedAfterItOnlyTheTrustedOnes()
      throws IOException {
    startServer();
    final Instant now = Instant.now();
    final Identity expired =
        PKI.issue(
            "expired",
            Tls.CLIENT_AUTH,
            now.minus(Duration.ofDays(2)),
            now.minus(Duration.ofDays(1)));
    final Identity otherCa = TestChannelPki.create().client();
    for (final Identity identity : List.of(expired, otherCa)) {
      try (Connection connection = connect(signer.address(), 5000, PKI.clientContext(identity))) {
        assertThat(exchange(connection, 1, Protocol.STATUS, Messages.encodeStatusRequest()).kind())
            .isEqualTo(Protocol.OK);
      }
    }
    installTrust();
    for (final Identity identity : List.of(expired, otherCa)) {
      assertHandshakeRefused(PKI.clientContext(identity));
    }
  }

  @Test
  void anUntrustedConnectionMayOnlyProvision() throws IOException {
    startServer();
    // even with keys in the table, as a provisioning running on another connection loads them
    final BLSKeyPair key = TestKeys.random(1).get(0);
    TestKeys.load(context.keys(), context.blst(), List.of(key));
    context.initialized().set(true);
    final Connection connection = connect();
    int requestId = 1;

    final Frame status =
        exchange(connection, requestId++, Protocol.STATUS, Messages.encodeStatusRequest());
    assertThat(status.kind()).isEqualTo(Protocol.OK);
    assertThat(Messages.decodeStatus(status.body()).trustInstalled()).isFalse();
    final Frame evidence =
        exchange(connection, requestId++, Protocol.GET_EVIDENCE, Messages.encodeNonce(new byte[0]));
    assertThat(evidence.kind()).isEqualTo(Protocol.OK);
    final byte[] releaseKey = Messages.decodeEvidence(evidence.body()).releaseKey();
    final byte[] blob =
        TestEnvelopes.envelope(
            TestEnvelopes.rsaPublicKey(releaseKey), TestEnvelopes.randomBytes(32), true);
    assertThat(
            exchange(
                    connection,
                    requestId++,
                    Protocol.UNWRAP_DEK,
                    Messages.encodeUnwrapDekRequest(
                        new Messages.UnwrapDekRequest(Protocol.BLOB_FORMAT_CMS, blob)))
                .kind())
        .isEqualTo(Protocol.OK);

    // a data key is pending on this connection: key calls are still refused
    final List<Frame> keyCalls = new ArrayList<>();
    keyCalls.add(
        new Frame(
            0,
            Protocol.GET_PUBLIC_KEYS,
            Messages.encodePublicKeysRequest(new PublicKeysRequest(0, 10))));
    for (final SignRequest request : oneRequestPerOpcode(publicKey(key))) {
      keyCalls.add(new Frame(0, request.opcode(), SignRequests.encode(request)));
    }
    for (final Frame call : keyCalls) {
      final Frame refused = exchange(connection, requestId++, call.kind(), call.body());
      assertThat(refused.kind())
          .as(Protocol.opcodeName(call.kind()))
          .isEqualTo(Protocol.NOT_INITIALIZED);
      assertThat(Messages.decodeErrorMessage(refused.body()))
          .isEqualTo("provision the enclave first");
    }
    final Frame loadKeys =
        exchange(
            connection,
            requestId++,
            Protocol.LOAD_KEYS,
            Messages.encodeSealedKeys(
                List.of(TestEnvelopes.seal(new byte[32], publicKey(key), new byte[32]))));
    assertThat(loadKeys.kind()).isEqualTo(Protocol.INVALID_STATE);
    assertThat(Messages.decodeErrorMessage(loadKeys.body()))
        .isEqualTo(
            "LOAD_KEYS needs a trusted connection: the one that installed the trust certificate,"
                + " or one opened after");
    assertThat(exchange(connection, requestId, 0x7f, new byte[0]).kind())
        .isEqualTo(Protocol.UNSUPPORTED);
  }

  @Test
  void theFirstInstallClosesOnlyTheConnectionsAcceptedBeforeIt() throws IOException {
    context =
        EnclaveSignerApp.createContext(
            BlstTestLibrary.blst(), new DevEvidenceProvider(), Protocol.PLATFORM_DEV);
    final SignerServer server =
        EnclaveSignerApp.start(
            context, EnclaveAddress.parseListen("tcp:127.0.0.1:0"), Watchdog.halting());
    resources.add(server);
    final Connection before = connect(server.address(), 10_000);
    resources.add(before);
    assertThat(exchange(before, 1, Protocol.STATUS, Messages.encodeStatusRequest()).kind())
        .isEqualTo(Protocol.OK);
    installTrust();
    // a connection opened right after the install, as a second provisioner's
    final Connection after = connect(server.address(), 10_000);
    resources.add(after);
    assertThat(exchange(after, 2, Protocol.STATUS, Messages.encodeStatusRequest()).kind())
        .isEqualTo(Protocol.OK);

    // as an installer that is not one of the active connections
    server.closeUntrustedConnections(null);
    try {
      assertThat(before.read(new byte[1], 0, 1)).isEqualTo(-1);
    } catch (final SocketTimeoutException e) {
      throw new AssertionError("the connection accepted before the install is still open", e);
    } catch (final IOException reset) {
      // closed: a reset
    }
    assertThat(exchange(after, 3, Protocol.STATUS, Messages.encodeStatusRequest()).kind())
        .isEqualTo(Protocol.OK);
  }
}
