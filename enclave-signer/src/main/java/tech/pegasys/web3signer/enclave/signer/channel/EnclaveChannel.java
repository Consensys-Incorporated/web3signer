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
import javax.net.ssl.X509ExtendedTrustManager;

/**
 * The enclave's TLS channel key: EC P-256, generated at every start, with a self-signed certificate
 * {@code CN=web3signer enclave signer}. The host learns the key from the attestation document of
 * {@code GET_EVIDENCE}, which carries it in {@code user_data}.
 *
 * <p>The server asks every client for a certificate but does not require one, and accepts any
 * client chain: JSSE still verifies the client's CertificateVerify, so a presented certificate
 * belongs to the peer. Whether it may use the keys is decided per request, by the trust
 * certificate.
 */
public final class EnclaveChannel {
  private static final String ALIAS = "channel";
  private static final String COMMON_NAME = "web3signer enclave signer";

  private final KeyPair keyPair;
  private final X509Certificate certificate;
  private final SSLContext context;

  public EnclaveChannel(final SecureRandom random) {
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
            new AnyClientTrustManager(),
            random);
  }

  /** A server engine for one connection. */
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
   * Accepts any client chain; the trust certificate decides per request. Names no issuers, so that
   * clients send their certificate whoever issued it.
   */
  private static final class AnyClientTrustManager extends X509ExtendedTrustManager {

    @Override
    public void checkClientTrusted(final X509Certificate[] chain, final String authType) {}

    @Override
    public void checkClientTrusted(
        final X509Certificate[] chain, final String authType, final Socket socket) {}

    @Override
    public void checkClientTrusted(
        final X509Certificate[] chain, final String authType, final SSLEngine engine) {}

    @Override
    public void checkServerTrusted(final X509Certificate[] chain, final String authType)
        throws CertificateException {
      throw new CertificateException("not a client");
    }

    @Override
    public void checkServerTrusted(
        final X509Certificate[] chain, final String authType, final Socket socket)
        throws CertificateException {
      throw new CertificateException("not a client");
    }

    @Override
    public void checkServerTrusted(
        final X509Certificate[] chain, final String authType, final SSLEngine engine)
        throws CertificateException {
      throw new CertificateException("not a client");
    }

    @Override
    public X509Certificate[] getAcceptedIssuers() {
      return new X509Certificate[0];
    }
  }
}
