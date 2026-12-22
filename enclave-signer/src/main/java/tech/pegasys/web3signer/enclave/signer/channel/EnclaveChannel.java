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

import tech.pegasys.web3signer.enclave.signer.Log;
import tech.pegasys.web3signer.enclave.transport.Tls;

import java.net.Socket;
import java.security.GeneralSecurityException;
import java.security.KeyPair;
import java.security.KeyPairGenerator;
import java.security.Principal;
import java.security.PrivateKey;
import java.security.SecureRandom;
import java.security.cert.CertificateException;
import java.security.cert.X509Certificate;
import java.security.spec.ECGenParameterSpec;
import javax.net.ssl.KeyManager;
import javax.net.ssl.SSLContext;
import javax.net.ssl.SSLEngine;
import javax.net.ssl.X509ExtendedKeyManager;

/**
 * The enclave's TLS channel key: EC P-256, generated at every start, with a self-signed certificate
 * {@code CN=web3signer enclave signer}. The host learns the key from the attestation document of
 * {@code GET_EVIDENCE}, which carries it in {@code user_data}.
 *
 * <p>The server requires a client certificate on every connection. While no trust certificate is
 * installed it accepts any client chain; afterwards only one whose certificate the {@link
 * TrustCertificate} accepts, checked at the handshake. Either way JSSE verifies the client's
 * CertificateVerify, so the certificate belongs to the peer.
 *
 * <p>A resumed session skips that check. The signer turns TLS session tickets off before its first
 * TLS use ({@link #turnOffSessionTickets}) and refuses to start where a session can still be
 * resumed ({@link #requireNoResumedSessions}); the {@code ConnectionHandler} checks the client
 * certificate again in any case.
 */
public final class EnclaveChannel {
  private static final String ALIAS = "channel";
  private static final String COMMON_NAME = "web3signer enclave signer";

  private final KeyPair keyPair;
  private final X509Certificate certificate;
  private final SSLContext context;
  private final SecureRandom random;

  /**
   * @param trust decides which client certificates the handshake accepts once it is installed
   */
  public EnclaveChannel(final SecureRandom random, final TrustCertificate trust) {
    this.random = random;
    try {
      final KeyPairGenerator generator = KeyPairGenerator.getInstance("EC");
      generator.initialize(new ECGenParameterSpec("secp256r1"), random);
      this.keyPair = generator.generateKeyPair();
    } catch (final GeneralSecurityException e) {
      throw new IllegalStateException("EC P-256 is not available", e);
    }
    this.certificate = SelfSignedCertificate.create(keyPair, random, COMMON_NAME);
    this.context =
        Tls.context(
            new KeyManager[] {new ChannelKeyManager(keyPair.getPrivate(), certificate)},
            Tls.clientTrust(chain -> checkClient(trust, chain)),
            random);
  }

  /**
   * Asks the JDK for no TLS session tickets in this JVM. Takes effect only before the JVM's first
   * TLS use: the signer calls it first thing.
   */
  public static void turnOffSessionTickets() {
    SessionTickets.turnOff();
  }

  /**
   * Fails unless no session of this channel can be resumed.
   *
   * @throws IllegalStateException when a client that offers its session again resumes it: this JVM
   *     used TLS before {@link #turnOffSessionTickets}
   */
  public void requireNoResumedSessions() {
    SessionTickets.requireOff(context, random);
  }

  /** A server engine for one connection, which needs a client certificate. */
  public SSLEngine newServerEngine() {
    return Tls.serverEngine(context);
  }

  /** The DER SubjectPublicKeyInfo of the channel key. */
  public byte[] publicKeySpki() {
    return keyPair.getPublic().getEncoded().clone();
  }

  /** Presents the channel certificate for EC server keys, and nothing as a client. */
  private static final class ChannelKeyManager extends X509ExtendedKeyManager {
    private final PrivateKey privateKey;
    private final X509Certificate certificate;

    ChannelKeyManager(final PrivateKey privateKey, final X509Certificate certificate) {
      this.privateKey = privateKey;
      this.certificate = certificate;
    }

    private static String alias(final String keyType) {
      return "EC".equals(keyType) ? ALIAS : null;
    }

    @Override
    public String chooseEngineServerAlias(
        final String keyType, final Principal[] issuers, final SSLEngine engine) {
      return alias(keyType);
    }

    @Override
    public String chooseServerAlias(
        final String keyType, final Principal[] issuers, final Socket socket) {
      return alias(keyType);
    }

    @Override
    public String[] getServerAliases(final String keyType, final Principal[] issuers) {
      return "EC".equals(keyType) ? new String[] {ALIAS} : null;
    }

    @Override
    public X509Certificate[] getCertificateChain(final String alias) {
      return ALIAS.equals(alias) ? new X509Certificate[] {certificate} : null;
    }

    @Override
    public PrivateKey getPrivateKey(final String alias) {
      return ALIAS.equals(alias) ? privateKey : null;
    }

    @Override
    public String chooseEngineClientAlias(
        final String[] keyType, final Principal[] issuers, final SSLEngine engine) {
      return null;
    }

    @Override
    public String chooseClientAlias(
        final String[] keyType, final Principal[] issuers, final Socket socket) {
      return null;
    }

    @Override
    public String[] getClientAliases(final String keyType, final Principal[] issuers) {
      return null;
    }
  }

  /**
   * Accepts any client chain while no trust certificate is installed, afterwards a chain that the
   * trust certificate accepts.
   */
  private static void checkClient(final TrustCertificate trust, final X509Certificate[] chain)
      throws CertificateException {
    if (chain == null || chain.length == 0) {
      throw new CertificateException("no client certificate");
    }
    final String rejection = trust.rejection(chain);
    if (rejection != null) {
      Log.warn("client certificate refused: " + rejection);
      throw new CertificateException(rejection);
    }
  }
}
