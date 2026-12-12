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
package tech.pegasys.web3signer.enclave.signer.channel;

import tech.pegasys.web3signer.enclave.transport.Tls;

import java.net.Socket;
import java.nio.ByteBuffer;
import java.security.SecureRandom;
import java.security.cert.CertificateException;
import java.security.cert.X509Certificate;
import java.util.concurrent.atomic.AtomicInteger;
import javax.net.ssl.SSLContext;
import javax.net.ssl.SSLEngine;
import javax.net.ssl.SSLEngineResult.HandshakeStatus;
import javax.net.ssl.SSLException;
import javax.net.ssl.SSLParameters;
import javax.net.ssl.X509ExtendedTrustManager;

/**
 * Keeps TLS session resumption off in the enclave signer. A resumed TLS 1.3 session skips the
 * client certificate check, so a client admitted while no trust certificate was installed could
 * come back after the install as a trusted one. Without session tickets there is nothing to resume.
 *
 * <p>The JDK reads {@value #PROPERTY} once, at the first TLS use of the JVM, and ignores it
 * afterwards. So the signer sets it before its own first TLS use, and then checks that a client
 * which offers its session again still gets a full handshake.
 */
final class SessionTickets {
  static final String PROPERTY = "jdk.tls.server.newSessionTicketCount";

  /** JSSE caches a client session, and offers it again, only for an engine with a host and port. */
  private static final String CHECK_HOST = "session-ticket-check";

  private static final int CHECK_PORT = 1;
  private static final int MAX_ROUNDS = 64;
  private static final ByteBuffer NOTHING = ByteBuffer.allocate(0);

  private SessionTickets() {}

  /** Asks the JDK for no session tickets. Takes effect only before the first TLS use of the JVM. */
  static void turnOff() {
    System.setProperty(PROPERTY, "0");
  }

  /**
   * Fails unless no session of {@code server} can be resumed: a client that caches its session
   * connects twice, and must check the server's certificate both times.
   *
   * @throws IllegalStateException when the second connection resumed the first one's session
   */
  static void requireOff(final SSLContext server, final SecureRandom random) {
    final CountingTrustManager clientTrust = new CountingTrustManager();
    final SSLContext client = Tls.context(null, clientTrust, random);
    try {
      for (int i = 0; i < 2; i++) {
        handshake(cachingClientEngine(client), Tls.serverEngine(server));
      }
    } catch (final SSLException e) {
      throw new IllegalStateException("The TLS session self-check failed", e);
    }
    if (clientTrust.checks.get() != 2) {
      throw new IllegalStateException(
          "TLS sessions can be resumed in this JVM, and a resumed session skips the client"
              + " certificate check: start the JVM with -D"
              + PROPERTY
              + "=0, or create the enclave signer before anything else uses TLS");
    }
  }

  private static SSLEngine cachingClientEngine(final SSLContext client) {
    final SSLEngine engine = client.createSSLEngine(CHECK_HOST, CHECK_PORT);
    engine.setUseClientMode(true);
    final SSLParameters parameters = engine.getSSLParameters();
    parameters.setProtocols(new String[] {Tls.PROTOCOL});
    parameters.setCipherSuites(new String[] {Tls.CIPHER_SUITE});
    parameters.setNamedGroups(new String[] {Tls.NAMED_GROUP});
    engine.setSSLParameters(parameters);
    return engine;
  }

  /**
   * Runs a handshake between two engines in memory, and passes on what follows it, such as a
   * session ticket, until neither has anything more to send.
   */
  private static void handshake(final SSLEngine client, final SSLEngine server)
      throws SSLException {
    final ByteBuffer toServer = ByteBuffer.allocate(client.getSession().getPacketBufferSize());
    final ByteBuffer toClient = ByteBuffer.allocate(server.getSession().getPacketBufferSize());
    final ByteBuffer discard =
        ByteBuffer.allocate(
            Math.max(
                client.getSession().getApplicationBufferSize(),
                server.getSession().getApplicationBufferSize()));
    client.beginHandshake();
    server.beginHandshake();
    for (int round = 0; round < MAX_ROUNDS; round++) {
      final int moved =
          wrap(client, toServer)
              + wrap(server, toClient)
              + unwrap(server, toServer, discard)
              + unwrap(client, toClient, discard);
      if (moved == 0 && isDone(client) && isDone(server)) {
        return;
      }
    }
    throw new SSLException("The TLS session self-check did not finish its handshake");
  }

  /** Wraps whatever {@code engine} has to send into {@code out}; the bytes it added. */
  private static int wrap(final SSLEngine engine, final ByteBuffer out) throws SSLException {
    final int produced = engine.wrap(NOTHING, out).bytesProduced();
    runTasks(engine);
    return produced;
  }

  /** Unwraps every complete record in {@code in}; the bytes it took. */
  private static int unwrap(final SSLEngine engine, final ByteBuffer in, final ByteBuffer discard)
      throws SSLException {
    in.flip();
    int consumed = 0;
    try {
      while (in.hasRemaining()) {
        final int taken = engine.unwrap(in, discard).bytesConsumed();
        discard.clear();
        runTasks(engine);
        if (taken == 0) {
          break;
        }
        consumed += taken;
      }
    } finally {
      in.compact();
    }
    return consumed;
  }

  private static void runTasks(final SSLEngine engine) {
    Runnable task;
    while ((task = engine.getDelegatedTask()) != null) {
      task.run();
    }
  }

  private static boolean isDone(final SSLEngine engine) {
    final HandshakeStatus status = engine.getHandshakeStatus();
    return status == HandshakeStatus.NOT_HANDSHAKING || status == HandshakeStatus.FINISHED;
  }

  /** Accepts any server, and counts the checks, which a resumed session skips. */
  private static final class CountingTrustManager extends X509ExtendedTrustManager {
    private final AtomicInteger checks = new AtomicInteger();

    @Override
    public void checkServerTrusted(final X509Certificate[] chain, final String authType) {
      checks.incrementAndGet();
    }

    @Override
    public void checkServerTrusted(
        final X509Certificate[] chain, final String authType, final Socket socket) {
      checks.incrementAndGet();
    }

    @Override
    public void checkServerTrusted(
        final X509Certificate[] chain, final String authType, final SSLEngine engine) {
      checks.incrementAndGet();
    }

    @Override
    public void checkClientTrusted(final X509Certificate[] chain, final String authType)
        throws CertificateException {
      throw new CertificateException("not a server");
    }

    @Override
    public void checkClientTrusted(
        final X509Certificate[] chain, final String authType, final Socket socket)
        throws CertificateException {
      throw new CertificateException("not a server");
    }

    @Override
    public void checkClientTrusted(
        final X509Certificate[] chain, final String authType, final SSLEngine engine)
        throws CertificateException {
      throw new CertificateException("not a server");
    }

    @Override
    public X509Certificate[] getAcceptedIssuers() {
      return new X509Certificate[0];
    }
  }
}
