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
package tech.pegasys.web3signer.enclave.transport;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

import tech.pegasys.web3signer.enclave.protocol.Frames;
import tech.pegasys.web3signer.enclave.protocol.Frames.Frame;
import tech.pegasys.web3signer.enclave.protocol.Protocol;

import java.io.IOException;
import java.net.ConnectException;
import java.net.SocketException;
import java.net.SocketTimeoutException;
import java.security.cert.CertificateException;
import java.security.cert.X509Certificate;
import java.util.Arrays;
import java.util.List;
import java.util.Optional;
import java.util.Random;
import java.util.concurrent.CompletableFuture;
import java.util.concurrent.CompletionException;
import java.util.concurrent.CountDownLatch;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.atomic.AtomicInteger;
import javax.net.ssl.SSLContext;
import javax.net.ssl.SSLEngine;
import javax.net.ssl.SSLException;
import javax.net.ssl.SSLHandshakeException;
import javax.net.ssl.SSLParameters;

import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.ValueSource;

class TlsConnectionTest {
  private static final int TIMEOUT_MILLIS = 10_000;
  private static final TestChannelPki PKI = TestChannelPki.shared();

  private Listener listener;

  @BeforeEach
  void listen() throws IOException {
    listener = EnclaveAddress.tcp("127.0.0.1", 0).listen();
  }

  @AfterEach
  void closeListener() {
    listener.close();
  }

  private record Pair(TlsConnection client, TlsConnection server) implements AutoCloseable {
    @Override
    public void close() {
      client.close();
      server.close();
    }
  }

  private CompletableFuture<TlsConnection> acceptTls() {
    return acceptTls(PKI.enclaveContext());
  }

  private CompletableFuture<TlsConnection> acceptTls(final SSLContext serverContext) {
    return CompletableFuture.supplyAsync(
        () -> {
          try {
            return TlsConnection.handshake(listener.accept(), Tls.serverEngine(serverContext));
          } catch (final IOException e) {
            throw new CompletionException(e);
          }
        });
  }

  private Connection connectRaw() throws IOException {
    return listener.address().connect(TIMEOUT_MILLIS, TIMEOUT_MILLIS);
  }

  private Pair connect(final SSLContext clientContext, final Connection raw) throws Exception {
    return connect(clientContext, raw, PKI.enclaveContext());
  }

  private Pair connect(
      final SSLContext clientContext, final Connection raw, final SSLContext serverContext)
      throws Exception {
    final CompletableFuture<TlsConnection> server = acceptTls(serverContext);
    final TlsConnection client = TlsConnection.handshake(raw, Tls.clientEngine(clientContext));
    return new Pair(client, server.get(TIMEOUT_MILLIS, TimeUnit.MILLISECONDS));
  }

  @ParameterizedTest
  @ValueSource(ints = {0, 80, 20_000, Protocol.MAX_BODY_SIZE})
  void framesRoundTrip(final int size) throws Exception {
    final byte[] body = new byte[size];
    new Random(size).nextBytes(body);
    try (Pair pair = connect(PKI.clientContext(), connectRaw())) {
      final CompletableFuture<Frame> echoed =
          CompletableFuture.supplyAsync(
              () -> {
                try {
                  final Frame frame = Frames.readResponse(pair.server());
                  Frames.write(pair.server(), frame);
                  return frame;
                } catch (final IOException e) {
                  throw new CompletionException(e);
                }
              });
      Frames.write(pair.client(), new Frame(7, Protocol.SIGN_OBJECT_ROOT, body));
      final Frame back = Frames.readResponse(pair.client());
      assertThat(echoed.get(TIMEOUT_MILLIS, TimeUnit.MILLISECONDS).body()).isEqualTo(body);
      assertThat(back.requestId()).isEqualTo(7);
      assertThat(back.kind()).isEqualTo(Protocol.SIGN_OBJECT_ROOT);
      assertThat(back.body()).isEqualTo(body);
    }
  }

  @Test
  void aSignSizedFrameReachesTheRawConnectionInOneWrite() throws Exception {
    final ObservedConnection raw = new ObservedConnection(connectRaw());
    try (Pair pair = connect(PKI.clientContext(), raw)) {
      raw.writes.set(0);
      final byte[] body = new byte[Protocol.maxRequestBodySize(Protocol.SIGN_OBJECT_ROOT)];
      Frames.write(pair.client(), new Frame(1, Protocol.SIGN_OBJECT_ROOT, body));
      assertThat(raw.writes.get()).isEqualTo(1);
      assertThat(Frames.readResponse(pair.server()).body()).isEqualTo(body);
    }
  }

  @Test
  void aServerThatClosesDuringTheHandshakeGivesConnectException() throws Exception {
    final CompletableFuture<Void> closer =
        CompletableFuture.runAsync(
            () -> {
              try {
                listener.accept().close();
              } catch (final IOException e) {
                throw new CompletionException(e);
              }
            });
    final ObservedConnection raw = new ObservedConnection(connectRaw());
    assertThatThrownBy(() -> TlsConnection.handshake(raw, Tls.clientEngine(PKI.clientContext())))
        .isInstanceOf(ConnectException.class)
        .hasMessage("Peer closed the connection during the TLS handshake");
    closer.get(TIMEOUT_MILLIS, TimeUnit.MILLISECONDS);
    // the caller never got the connection, so handshake must close it
    assertThat(raw.closed).isTrue();
  }

  @Test
  void aResetDuringTheHandshakeGivesConnectException() throws Exception {
    final ObservedConnection raw = new ObservedConnection(connectRaw());
    final SocketException reset = new SocketException("Connection reset");
    raw.readFailure = reset;
    assertThatThrownBy(() -> TlsConnection.handshake(raw, Tls.clientEngine(PKI.clientContext())))
        .isInstanceOf(ConnectException.class)
        .hasMessage("Peer closed the connection during the TLS handshake")
        .cause()
        .isSameAs(reset);
    assertThat(raw.closed).isTrue();
  }

  @Test
  void aReadAfterThePeerClosedGivesTheEndOfTheStream() throws Exception {
    try (Pair pair = connect(PKI.clientContext(), connectRaw())) {
      pair.server().close();
      assertThat(pair.client().read(new byte[1], 0, 1)).isEqualTo(-1);
    }
  }

  @Test
  void aWriteSendsOnlyTheGivenRange() throws Exception {
    final byte[] bytes = {0, 1, 2, 3, 4, 5, 6, 7, 8, 9};
    try (Pair pair = connect(PKI.clientContext(), connectRaw())) {
      pair.client().write(bytes, 3, 4);
      pair.client().write(bytes, 9, 1);
      final byte[] received = new byte[5];
      pair.server().readFully(received, 0, received.length);
      assertThat(received).containsExactly(3, 4, 5, 6, 9);
    }
  }

  @Test
  void aRecordThatDoesNotOpenGetsTheAlertAndFailsLaterReads() throws Exception {
    final ObservedConnection raw = new ObservedConnection(connectRaw());
    try (Pair pair = connect(PKI.clientContext(), raw)) {
      raw.corruptNextWrite = true;
      Frames.write(
          pair.client(),
          new Frame(
              1,
              Protocol.SIGN_OBJECT_ROOT,
              new byte[Protocol.maxRequestBodySize(Protocol.SIGN_OBJECT_ROOT)]));
      assertThatThrownBy(() -> Frames.readResponse(pair.server())).isInstanceOf(SSLException.class);
      // not the clean end of the stream that the closed engine would give
      assertThatThrownBy(() -> pair.server().read(new byte[1], 0, 1))
          .isInstanceOf(SSLException.class)
          .hasMessage("The TLS connection failed earlier");
      // the client learns why, rather than seeing the connection drop
      assertThatThrownBy(() -> pair.client().read(new byte[1], 0, 1))
          .isInstanceOf(SSLException.class)
          .hasMessageContaining("bad_record_mac");
    }
  }

  @Test
  void everyConnectionFromOneClientContextChecksTheEnclaveCertificate() throws Exception {
    // accepts the test enclave's key only, as Web3Signer pins the enclave's, and counts the checks,
    // which a resumed session would skip
    final byte[] enclaveKey = PKI.enclave().certificate().getPublicKey().getEncoded();
    final AtomicInteger serverChecks = new AtomicInteger();
    final SSLContext context =
        Tls.context(
            TestChannelPki.keyManagers(PKI.client()),
            Tls.serverTrust(
                chain -> {
                  serverChecks.incrementAndGet();
                  if (chain.length == 0
                      || !Arrays.equals(enclaveKey, chain[0].getPublicKey().getEncoded())) {
                    throw new CertificateException("not the test enclave key");
                  }
                }),
            null);
    // one server context, as in the enclave: only its own session tickets can resume a session
    final SSLContext serverContext = PKI.enclaveContext();
    for (int i = 0; i < 2; i++) {
      try (Pair pair = connect(context, connectRaw(), serverContext)) {
        // the client takes in the server's session ticket with the first answer: a client that
        // resumed sessions would skip the check on the next connection
        Frames.write(pair.server(), new Frame(1, Protocol.OK, new byte[0]));
        Frames.readResponse(pair.client());
      }
    }
    assertThat(serverChecks).hasValue(2);
  }

  @Test
  void closeFromAnotherThreadWakesABlockedRead() throws Exception {
    final ObservedConnection raw = new ObservedConnection(connectRaw());
    try (Pair pair = connect(PKI.clientContext(), raw)) {
      final CountDownLatch reading = raw.signalNextRead();
      final CompletableFuture<Integer> read =
          CompletableFuture.supplyAsync(
              () -> {
                try {
                  return pair.client().read(new byte[1], 0, 1);
                } catch (final IOException e) {
                  throw new CompletionException(e);
                }
              });
      assertThat(reading.await(TIMEOUT_MILLIS, TimeUnit.MILLISECONDS)).isTrue();
      assertThat(read).isNotDone();
      pair.client().close();
      // ends with an exception or the end of the stream, whichever the transport reports
      assertThat(read.handle((n, e) -> e != null || n < 0).get(5, TimeUnit.SECONDS)).isTrue();
    }
  }

  @Test
  void theServerSessionCarriesTheClientCertificate() throws Exception {
    try (Pair pair = connect(PKI.clientContext(), connectRaw())) {
      final Optional<X509Certificate> peer =
          Tls.peerCertificate(pair.server().tlsSession().orElseThrow());
      assertThat(peer).contains(PKI.client().certificate());
      assertThat(Tls.peerCertificate(pair.client().tlsSession().orElseThrow()))
          .contains(PKI.enclave().certificate());
    }
  }

  @Test
  void aServerRefusesAClientWithoutACertificate() throws Exception {
    final CompletableFuture<TlsConnection> server = acceptTls();
    // in TLS 1.3 the client learns of the refusal with its first read
    try (TlsConnection client =
        TlsConnection.handshake(connectRaw(), Tls.clientEngine(PKI.anonymousContext()))) {
      assertThatThrownBy(() -> client.read(new byte[1], 0, 1))
          .isInstanceOf(CertificateRefusedException.class)
          .hasMessageContaining("certificate_required");
    }
    assertThatThrownBy(server::join).cause().isInstanceOf(SSLHandshakeException.class);
  }

  @Test
  void anAnonymousClientGivesNoPeerCertificateToAServerThatOnlyWantsOne() throws Exception {
    final CompletableFuture<TlsConnection> accepted =
        CompletableFuture.supplyAsync(
            () -> {
              try {
                final SSLEngine engine = Tls.serverEngine(PKI.enclaveContext());
                engine.setWantClientAuth(true);
                return TlsConnection.handshake(listener.accept(), engine);
              } catch (final IOException e) {
                throw new CompletionException(e);
              }
            });
    try (TlsConnection client =
            TlsConnection.handshake(connectRaw(), Tls.clientEngine(PKI.anonymousContext()));
        TlsConnection server = accepted.get(TIMEOUT_MILLIS, TimeUnit.MILLISECONDS)) {
      assertThat(Tls.peerCertificate(server.tlsSession().orElseThrow())).isEmpty();
      assertThat(client.tlsSession()).isPresent();
    }
  }

  @Test
  void aClientThatPinsAnotherKeyFailsTheHandshake() throws Exception {
    final CompletableFuture<TlsConnection> server = acceptTls();
    final ObservedConnection raw = new ObservedConnection(connectRaw());
    final SSLContext pinnedElsewhere = TestChannelPki.create().clientContext();
    // this end refused the peer's certificate, not the other way round
    assertThatThrownBy(() -> TlsConnection.handshake(raw, Tls.clientEngine(pinnedElsewhere)))
        .isInstanceOf(SSLHandshakeException.class)
        .isNotInstanceOf(CertificateRefusedException.class);
    // the server's certificate is the one refused
    assertThatThrownBy(server::join).cause().isInstanceOf(CertificateRefusedException.class);
    assertThat(raw.closed).isTrue();
  }

  @Test
  void aServerThatRefusesTheClientCertificateFailsTheClientsFirstRead() throws Exception {
    final CompletableFuture<TlsConnection> server = acceptTls(refusingServerContext());
    // in TLS 1.3 the client's handshake is over before the server checks the client's certificate
    try (TlsConnection client =
        TlsConnection.handshake(connectRaw(), Tls.clientEngine(PKI.clientContext()))) {
      assertThatThrownBy(() -> client.read(new byte[1], 0, 1))
          .isInstanceOf(CertificateRefusedException.class)
          .hasMessageContaining("certificate_unknown");
      assertThatThrownBy(() -> client.read(new byte[1], 0, 1))
          .isInstanceOf(CertificateRefusedException.class)
          .hasMessage("The TLS connection failed earlier");
      assertThatThrownBy(() -> client.write(new byte[1], 0, 1))
          .isInstanceOf(CertificateRefusedException.class);
    }
    // the server refused the certificate itself
    assertThatThrownBy(server::join)
        .cause()
        .isInstanceOf(SSLHandshakeException.class)
        .isNotInstanceOf(CertificateRefusedException.class);
  }

  @Test
  void aClientWithoutACommonCipherSuiteGetsTheServersAlert() throws Exception {
    final CompletableFuture<TlsConnection> server = acceptTls();
    final SSLEngine engine = PKI.clientContext().createSSLEngine();
    engine.setUseClientMode(true);
    final SSLParameters parameters = new SSLParameters();
    parameters.setProtocols(new String[] {Tls.PROTOCOL});
    parameters.setCipherSuites(new String[] {"TLS_AES_128_GCM_SHA256"});
    parameters.setNamedGroups(new String[] {Tls.NAMED_GROUP});
    engine.setSSLParameters(parameters);
    final ObservedConnection raw = new ObservedConnection(connectRaw());
    // not a closed connection, which the client would take as transient and retry
    assertThatThrownBy(() -> TlsConnection.handshake(raw, engine))
        .isInstanceOf(SSLHandshakeException.class)
        .hasMessageContaining("handshake_failure");
    assertThat(server).failsWithin(TIMEOUT_MILLIS, TimeUnit.MILLISECONDS);
    assertThat(raw.closed).isTrue();
  }

  @Test
  void aWriteThatThePeerCutShortReportsTheAlertItSentBeforeClosing() throws Exception {
    final CompletableFuture<TlsConnection> server = acceptTls(refusingServerContext());
    final ObservedConnection raw = new ObservedConnection(connectRaw());
    try (TlsConnection client =
        TlsConnection.handshake(raw, Tls.clientEngine(PKI.clientContext()))) {
      // the server has sent its alert and closed; over vsock the next write fails at once
      assertThatThrownBy(server::join).isInstanceOf(CompletionException.class);
      final SocketException brokenPipe = new SocketException("Broken pipe");
      raw.writeFailure = brokenPipe;
      assertThatThrownBy(() -> client.write(new byte[1], 0, 1))
          .isInstanceOf(CertificateRefusedException.class)
          .hasMessageContaining("certificate_unknown")
          .satisfies(e -> assertThat(e.getSuppressed()).contains(brokenPipe));
      assertThatThrownBy(() -> client.read(new byte[1], 0, 1))
          .isInstanceOf(CertificateRefusedException.class);
    }
  }

  @Test
  void aWriteThatThePeerCutShortWithoutAnAlertKeepsItsFailure() throws Exception {
    final ObservedConnection raw = new ObservedConnection(connectRaw());
    try (Pair pair = connect(PKI.clientContext(), raw)) {
      pair.server().close();
      final SocketException brokenPipe = new SocketException("Broken pipe");
      raw.writeFailure = brokenPipe;
      assertThatThrownBy(() -> pair.client().write(new byte[1], 0, 1)).isSameAs(brokenPipe);
    }
  }

  @Test
  void aWriteThatThePeerCutShortIgnoresTheDataItSentBeforeClosing() throws Exception {
    final ObservedConnection raw = new ObservedConnection(connectRaw());
    try (Pair pair = connect(PKI.clientContext(), raw)) {
      // more than the application buffer holds: three full records
      pair.server().write(new byte[3 * 16_384], 0, 3 * 16_384);
      pair.server().close();
      final SocketException brokenPipe = new SocketException("Broken pipe");
      raw.writeFailure = brokenPipe;
      assertThatThrownBy(() -> pair.client().write(new byte[1], 0, 1)).isSameAs(brokenPipe);
    }
  }

  @Test
  void aWriteFailureThatDoesNotSayThePeerClosedReadsNothing() throws Exception {
    for (final IOException failure :
        List.of(
            new SocketTimeoutException("Write timed out"),
            new IOException("write failed: ENOBUFS (no buffer space available), errno 105"))) {
      final ObservedConnection raw = new ObservedConnection(connectRaw());
      try (Pair pair = connect(PKI.clientContext(), raw)) {
        raw.writeFailure = failure;
        final CountDownLatch reading = raw.signalNextRead();
        // the peer is still there and sends nothing: a read would wait for the read timeout
        assertThatThrownBy(() -> pair.client().write(new byte[1], 0, 1)).isSameAs(failure);
        assertThat(reading.getCount()).isOne();
      }
    }
  }

  private static SSLContext refusingServerContext() {
    return Tls.context(
        TestChannelPki.keyManagers(PKI.enclave()),
        Tls.clientTrust(
            chain -> {
              throw new CertificateException("not this client");
            }),
        null);
  }

  /**
   * A raw connection that counts the writes reaching it, signals the next read once asked to,
   * records its close, and can fail reads and writes or corrupt the next write.
   */
  private static final class ObservedConnection implements Connection {
    private final Connection delegate;
    private final AtomicInteger writes = new AtomicInteger();
    private volatile CountDownLatch nextRead;
    private volatile IOException readFailure;
    private volatile IOException writeFailure;
    private volatile boolean corruptNextWrite;
    private volatile boolean closed;

    ObservedConnection(final Connection delegate) {
      this.delegate = delegate;
    }

    CountDownLatch signalNextRead() {
      final CountDownLatch latch = new CountDownLatch(1);
      nextRead = latch;
      return latch;
    }

    @Override
    public int read(final byte[] buffer, final int offset, final int length) throws IOException {
      final CountDownLatch latch = nextRead;
      if (latch != null) {
        latch.countDown();
      }
      final IOException failure = readFailure;
      if (failure != null) {
        throw failure;
      }
      return delegate.read(buffer, offset, length);
    }

    @Override
    public void write(final byte[] buffer, final int offset, final int length) throws IOException {
      writes.incrementAndGet();
      final IOException failure = writeFailure;
      if (failure != null) {
        throw failure;
      }
      if (corruptNextWrite) {
        corruptNextWrite = false;
        // the last byte of a record is part of its authentication tag
        final byte[] corrupted = Arrays.copyOfRange(buffer, offset, offset + length);
        corrupted[corrupted.length - 1] ^= 1;
        delegate.write(corrupted, 0, corrupted.length);
        return;
      }
      delegate.write(buffer, offset, length);
    }

    @Override
    public void close() {
      closed = true;
      delegate.close();
    }
  }
}
