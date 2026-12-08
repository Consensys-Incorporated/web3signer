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

import java.security.GeneralSecurityException;
import java.security.SecureRandom;
import java.security.cert.Certificate;
import java.security.cert.X509Certificate;
import java.util.Optional;
import javax.net.ssl.KeyManager;
import javax.net.ssl.SSLContext;
import javax.net.ssl.SSLEngine;
import javax.net.ssl.SSLParameters;
import javax.net.ssl.SSLPeerUnverifiedException;
import javax.net.ssl.SSLSession;
import javax.net.ssl.TrustManager;

/**
 * TLS parameters of the link between Web3Signer and the enclave signer, the same on both ends: TLS
 * 1.3 only, {@value #CIPHER_SUITE} and {@value #NAMED_GROUP}.
 *
 * <p>Signature schemes are left alone: restricting them also restricts the signature algorithms of
 * certificates. Engines are created without host and port, so that JSSE never resumes a session,
 * which would skip the certificate checks.
 */
public final class Tls {
  public static final String PROTOCOL = "TLSv1.3";
  public static final String CIPHER_SUITE = "TLS_AES_256_GCM_SHA384";
  public static final String NAMED_GROUP = "x25519";

  /** Extended key usage of TLS client certificates. */
  public static final String CLIENT_AUTH = "1.3.6.1.5.5.7.3.2";

  private Tls() {}

  /**
   * A TLS 1.3 context whose session caches hold one session, since sessions are never resumed.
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

  /** A client engine of {@code context}. */
  public static SSLEngine clientEngine(final SSLContext context) {
    final SSLEngine engine = context.createSSLEngine();
    engine.setUseClientMode(true);
    engine.setSSLParameters(parameters(false));
    return engine;
  }

  /** A server engine of {@code context}: it asks for a client certificate but needs none. */
  public static SSLEngine serverEngine(final SSLContext context) {
    final SSLEngine engine = context.createSSLEngine();
    engine.setUseClientMode(false);
    engine.setSSLParameters(parameters(true));
    return engine;
  }

  /** The certificate the peer of {@code session} presented, or empty when it presented none. */
  public static Optional<X509Certificate> peerCertificate(final SSLSession session) {
    try {
      final Certificate[] chain = session.getPeerCertificates();
      if (chain.length > 0 && chain[0] instanceof X509Certificate certificate) {
        return Optional.of(certificate);
      }
      return Optional.empty();
    } catch (final SSLPeerUnverifiedException e) {
      return Optional.empty();
    }
  }

  private static SSLParameters parameters(final boolean server) {
    final SSLParameters parameters = new SSLParameters();
    parameters.setProtocols(new String[] {PROTOCOL});
    parameters.setCipherSuites(new String[] {CIPHER_SUITE});
    parameters.setNamedGroups(new String[] {NAMED_GROUP});
    if (server) {
      parameters.setWantClientAuth(true);
    }
    return parameters;
  }
}
