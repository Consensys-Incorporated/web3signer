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

import java.net.Socket;
import java.security.GeneralSecurityException;
import java.security.SecureRandom;
import java.security.cert.Certificate;
import java.security.cert.CertificateException;
import java.security.cert.X509Certificate;
import java.util.Optional;
import javax.net.ssl.KeyManager;
import javax.net.ssl.SSLContext;
import javax.net.ssl.SSLEngine;
import javax.net.ssl.SSLParameters;
import javax.net.ssl.SSLPeerUnverifiedException;
import javax.net.ssl.SSLSession;
import javax.net.ssl.TrustManager;
import javax.net.ssl.X509ExtendedTrustManager;

/**
 * TLS parameters of the link between Web3Signer and the enclave signer, the same on both ends: TLS
 * 1.3 only, {@value #CIPHER_SUITE} and {@value #NAMED_GROUP}.
 *
 * <p>Signature schemes are left alone: restricting them also restricts the signature algorithms of
 * certificates.
 */
public final class Tls {
  public static final String PROTOCOL = "TLSv1.3";
  public static final String CIPHER_SUITE = "TLS_AES_256_GCM_SHA384";
  public static final String NAMED_GROUP = "x25519";

  /** Extended key usage of TLS client certificates. */
  public static final String CLIENT_AUTH = "1.3.6.1.5.5.7.3.2";

  private Tls() {}

  /**
   * A TLS 1.3 context whose session caches hold at most one session.
   *
   * @param keyManagers the certificate this end presents; null presents none
   * @param trustManager decides which peer certificates this end accepts
   * @param random null for the default
   */
  public static SSLContext context(
      final KeyManager[] keyManagers, final TrustManager trustManager, final SecureRandom random) {
    try {
      final SSLContext context = SSLContext.getInstance(PROTOCOL);
      context.init(keyManagers, new TrustManager[] {trustManager}, random);
      context.getClientSessionContext().setSessionCacheSize(1);
      context.getServerSessionContext().setSessionCacheSize(1);
      return context;
    } catch (final GeneralSecurityException e) {
      throw new IllegalStateException("Cannot create a " + PROTOCOL + " context", e);
    }
  }

  /** A check of a peer's certificate chain, the peer's own certificate first. */
  @FunctionalInterface
  public interface ChainCheck {
    void check(X509Certificate[] chain) throws CertificateException;
  }

  /**
   * A trust manager for a server: {@code clients} checks the client chains, and a server chain is
   * refused. It names no accepted issuers, so that a client sends its certificate whoever issued
   * it.
   */
  public static X509ExtendedTrustManager clientTrust(final ChainCheck clients) {
    return new OneWayTrustManager(clients, null);
  }

  /**
   * A trust manager for a client: {@code servers} checks the server chains, and a client chain is
   * refused.
   */
  public static X509ExtendedTrustManager serverTrust(final ChainCheck servers) {
    return new OneWayTrustManager(null, servers);
  }

  /** A client engine of {@code context}. */
  public static SSLEngine clientEngine(final SSLContext context) {
    final SSLEngine engine = context.createSSLEngine();
    engine.setUseClientMode(true);
    engine.setSSLParameters(parameters(false));
    return engine;
  }

  /**
   * A server engine of {@code context}: it requires a client certificate, so that a client without
   * one never gets past the handshake unchecked. A server that also admits anonymous clients calls
   * {@link SSLEngine#setWantClientAuth} on it, which replaces the requirement.
   */
  public static SSLEngine serverEngine(final SSLContext context) {
    final SSLEngine engine = context.createSSLEngine();
    engine.setUseClientMode(false);
    engine.setSSLParameters(parameters(true));
    return engine;
  }

  /**
   * The chain the peer of {@code session} presented, its own certificate first; empty when it
   * presented none, or one that is not all X.509.
   */
  public static X509Certificate[] peerChain(final SSLSession session) {
    try {
      final Certificate[] chain = session.getPeerCertificates();
      final X509Certificate[] x509 = new X509Certificate[chain.length];
      for (int i = 0; i < chain.length; i++) {
        if (!(chain[i] instanceof X509Certificate certificate)) {
          return new X509Certificate[0];
        }
        x509[i] = certificate;
      }
      return x509;
    } catch (final SSLPeerUnverifiedException e) {
      return new X509Certificate[0];
    }
  }

  /** The certificate the peer of {@code session} presented, or empty when it presented none. */
  public static Optional<X509Certificate> peerCertificate(final SSLSession session) {
    final X509Certificate[] chain = peerChain(session);
    return chain.length == 0 ? Optional.empty() : Optional.of(chain[0]);
  }

  private static SSLParameters parameters(final boolean server) {
    final SSLParameters parameters = new SSLParameters();
    parameters.setProtocols(new String[] {PROTOCOL});
    parameters.setCipherSuites(new String[] {CIPHER_SUITE});
    parameters.setNamedGroups(new String[] {NAMED_GROUP});
    if (server) {
      parameters.setNeedClientAuth(true);
    }
    return parameters;
  }

  /** Checks one direction, whichever of the three ways JSSE asks, and refuses the other. */
  private static final class OneWayTrustManager extends X509ExtendedTrustManager {
    private final ChainCheck clients;
    private final ChainCheck servers;

    OneWayTrustManager(final ChainCheck clients, final ChainCheck servers) {
      this.clients = clients;
      this.servers = servers;
    }

    private void checkClient(final X509Certificate[] chain) throws CertificateException {
      if (clients == null) {
        throw new CertificateException("not a server");
      }
      clients.check(chain);
    }

    private void checkServer(final X509Certificate[] chain) throws CertificateException {
      if (servers == null) {
        throw new CertificateException("not a client");
      }
      servers.check(chain);
    }

    @Override
    public void checkClientTrusted(final X509Certificate[] chain, final String authType)
        throws CertificateException {
      checkClient(chain);
    }

    @Override
    public void checkClientTrusted(
        final X509Certificate[] chain, final String authType, final Socket socket)
        throws CertificateException {
      checkClient(chain);
    }

    @Override
    public void checkClientTrusted(
        final X509Certificate[] chain, final String authType, final SSLEngine engine)
        throws CertificateException {
      checkClient(chain);
    }

    @Override
    public void checkServerTrusted(final X509Certificate[] chain, final String authType)
        throws CertificateException {
      checkServer(chain);
    }

    @Override
    public void checkServerTrusted(
        final X509Certificate[] chain, final String authType, final Socket socket)
        throws CertificateException {
      checkServer(chain);
    }

    @Override
    public void checkServerTrusted(
        final X509Certificate[] chain, final String authType, final SSLEngine engine)
        throws CertificateException {
      checkServer(chain);
    }

    @Override
    public X509Certificate[] getAcceptedIssuers() {
      return new X509Certificate[0];
    }
  }
}
