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
import java.security.cert.X509Certificate;
import java.util.Optional;
import java.util.Random;
import java.util.concurrent.CompletableFuture;
import java.util.concurrent.CompletionException;
import java.util.concurrent.CountDownLatch;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.atomic.AtomicInteger;
import javax.net.ssl.SSLContext;
import javax.net.ssl.SSLEngine;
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
    return CompletableFuture.supplyAsync(
        () -> {
          try {
            return TlsConnection.handshake(
                listener.accept(), Tls.serverEngine(PKI.enclaveContext()));
          } catch (final IOException e) {
            throw new CompletionException(e);
          }
        });
  }

  private Connection connectRaw() throws IOException {
    return listener.address().connect(TIMEOUT_MILLIS, TIMEOUT_MILLIS);
  }

  private Pair connect(final SSLContext clientContext, final Connection raw) throws Exception {
    final CompletableFuture<TlsConnection> server = acceptTls();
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
      Frames.write(pair.client(), new Frame(7, Protocol.SIGN, body));
      final Frame back = Frames.readResponse(pair.client());
      assertThat(echoed.get(TIMEOUT_MILLIS, TimeUnit.MILLISECONDS).body()).isEqualTo(body);
      assertThat(back.requestId()).isEqualTo(7);
      assertThat(back.kind()).isEqualTo(Protocol.SIGN);
      assertThat(back.body()).isEqualTo(body);
    }
  }

  @Test
  void aSignSizedFrameReachesTheRawConnectionInOneWrite() throws Exception {
    final CountingConnection raw = new CountingConnection(connectRaw());
    try (Pair pair = connect(PKI.clientContext(), raw)) {
      raw.writes.set(0);
      final byte[] body = new byte[Protocol.PUBLIC_KEY_SIZE + Protocol.SIGNING_ROOT_SIZE];
      Frames.write(pair.client(), new Frame(1, Protocol.SIGN, body));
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
    final Connection raw = connectRaw();
    assertThatThrownBy(() -> TlsConnection.handshake(raw, Tls.clientEngine(PKI.clientContext())))
        .isInstanceOf(ConnectException.class)
        .hasMessage("Peer closed the connection during the TLS handshake");
    closer.get(TIMEOUT_MILLIS, TimeUnit.MILLISECONDS);
  }

  @Test
  void closeFromAnotherThreadWakesABlockedRead() throws Exception {
    final ReadSignallingConnection raw = new ReadSignallingConnection(connectRaw());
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
  void anAnonymousClientGivesNoPeerCertificate() throws Exception {
    try (Pair pair = connect(PKI.anonymousContext(), connectRaw())) {
      assertThat(Tls.peerCertificate(pair.server().tlsSession().orElseThrow())).isEmpty();
    }
  }

  @Test
  void aClientThatPinsAnotherKeyFailsTheHandshake() throws Exception {
    final CompletableFuture<TlsConnection> server = acceptTls();
    final Connection raw = connectRaw();
    final SSLContext pinnedElsewhere = TestChannelPki.create().clientContext();
    assertThatThrownBy(() -> TlsConnection.handshake(raw, Tls.clientEngine(pinnedElsewhere)))
        .isInstanceOf(SSLHandshakeException.class);
    assertThat(server).failsWithin(TIMEOUT_MILLIS, TimeUnit.MILLISECONDS);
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
    final Connection raw = connectRaw();
    // not a closed connection, which the client would take as transient and retry
    assertThatThrownBy(() -> TlsConnection.handshake(raw, engine))
        .isInstanceOf(SSLHandshakeException.class)
        .hasMessageContaining("handshake_failure");
    assertThat(server).failsWithin(TIMEOUT_MILLIS, TimeUnit.MILLISECONDS);
  }

  /** Counts the writes that reach the raw connection. */
  private static final class CountingConnection implements Connection {
    private final Connection delegate;
    private final AtomicInteger writes = new AtomicInteger();

    CountingConnection(final Connection delegate) {
      this.delegate = delegate;
    }

    @Override
    public int read(final byte[] buffer, final int offset, final int length) throws IOException {
      return delegate.read(buffer, offset, length);
    }

    @Override
    public void write(final byte[] buffer, final int offset, final int length) throws IOException {
      writes.incrementAndGet();
      delegate.write(buffer, offset, length);
    }

    @Override
    public void close() {
      delegate.close();
    }
  }

  /** Counts down a latch when a read reaches the raw connection, once asked to. */
  private static final class ReadSignallingConnection implements Connection {
    private final Connection delegate;
    private volatile CountDownLatch nextRead;

    ReadSignallingConnection(final Connection delegate) {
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
      return delegate.read(buffer, offset, length);
    }

    @Override
    public void write(final byte[] buffer, final int offset, final int length) throws IOException {
      delegate.write(buffer, offset, length);
    }

    @Override
    public void close() {
      delegate.close();
    }
  }
}
