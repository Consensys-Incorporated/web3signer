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
package tech.pegasys.web3signer.signing.config;

import tech.pegasys.web3signer.enclave.transport.Tls;
import tech.pegasys.web3signer.signing.secp256k1.common.PasswordFileUtil;

import java.io.IOException;
import java.net.Socket;
import java.nio.file.Path;
import java.security.GeneralSecurityException;
import java.security.KeyStore;
import java.security.KeyStoreException;
import java.security.NoSuchAlgorithmException;
import java.security.UnrecoverableEntryException;
import java.security.cert.Certificate;
import java.security.cert.CertificateException;
import java.security.cert.X509Certificate;
import java.util.Arrays;
import java.util.Collections;
import java.util.Optional;
import javax.net.ssl.KeyManager;
import javax.net.ssl.KeyManagerFactory;
import javax.net.ssl.SSLContext;
import javax.net.ssl.SSLEngine;
import javax.net.ssl.X509ExtendedTrustManager;

/**
 * TLS contexts of the host's connections to the enclave signer.
 *
 * <ul>
 *   <li>{@link #webSigner}: Web3Signer's signing connections present its client certificate and
 *       accept only the enclave key that Web3Signer pinned when it last provisioned the enclave,
 *       looked up at every handshake, so that a provisioning after an enclave restart needs no new
 *       context.
 *   <li>{@link #provisioner}: Web3Signer's provisioning and monitoring connections, and {@code
 *       web3signer enclave provision}, present the client certificate and accept any enclave key.
 *       Provisioning then checks the key against the attestation document; monitoring only asks for
 *       {@code STATUS} and never signs; {@code web3signer enclave status} does the same.
 * </ul>
 */
public final class EnclaveTlsContexts {

  private EnclaveTlsContexts() {}

  /**
   * Presents the client certificate of the keystore and accepts the enclave key that {@code pinned}
   * holds at the time of each handshake; none while it holds no key.
   *
   * @throws IllegalArgumentException when the keystore does not load or holds no private key with
   *     an X.509 certificate chain
   */
  public static SSLContext webSigner(
      final Path keyStoreFile, final Path keyStorePasswordFile, final PinnedEnclaveKey pinned) {
    return Tls.context(
        keyManagers(keyStoreFile, keyStorePasswordFile),
        new PinnedEnclaveTrustManager(pinned),
        null);
  }

  /**
   * Presents the client certificate of the keystore and accepts any enclave key.
   *
   * @throws IllegalArgumentException when the keystore does not load or holds no private key with
   *     an X.509 certificate chain
   */
  public static SSLContext provisioner(final Path keyStoreFile, final Path keyStorePasswordFile) {
    return Tls.context(
        keyManagers(keyStoreFile, keyStorePasswordFile), new AnyEnclaveTrustManager(), null);
  }

  /** PKCS#12 or JKS, detected from the file. */
  private static KeyManager[] keyManagers(final Path file, final Path passwordFile) {
    final KeyStore keyStore;
    final char[] password;
    try {
      password = PasswordFileUtil.readPasswordFromFile(passwordFile).toCharArray();
      // reports a missing file with an IllegalArgumentException
      keyStore = KeyStore.getInstance(file.toFile(), password);
    } catch (final IOException | GeneralSecurityException | IllegalArgumentException e) {
      throw cannotLoad(file, e);
    }
    try {
      if (!hasClientIdentity(keyStore, password)) {
        throw new IllegalArgumentException(
            "TLS keystore "
                + file
                + " holds no private key with an X.509 certificate chain that its password"
                + " opens");
      }
      final KeyManagerFactory factory = KeyManagerFactory.getInstance("PKIX");
      factory.init(keyStore, password);
      return factory.getKeyManagers();
    } catch (final GeneralSecurityException e) {
      throw cannotLoad(file, e);
    }
  }

  /**
   * Whether an entry can serve as the client identity: a private key that the keystore password
   * opens, with an X.509 certificate chain. A secret key entry, a private key without a chain or
   * one under another password would leave the key manager without a certificate to present.
   */
  private static boolean hasClientIdentity(final KeyStore keyStore, final char[] password)
      throws KeyStoreException {
    final KeyStore.PasswordProtection protection = new KeyStore.PasswordProtection(password);
    for (final String alias : Collections.list(keyStore.aliases())) {
      if (!keyStore.entryInstanceOf(alias, KeyStore.PrivateKeyEntry.class)) {
        continue;
      }
      final KeyStore.Entry entry;
      try {
        entry = keyStore.getEntry(alias, protection);
      } catch (final UnrecoverableEntryException | NoSuchAlgorithmException e) {
        continue;
      }
      if (entry instanceof KeyStore.PrivateKeyEntry privateKeyEntry
          && isX509Chain(privateKeyEntry.getCertificateChain())) {
        return true;
      }
    }
    return false;
  }

  private static boolean isX509Chain(final Certificate[] chain) {
    return chain != null
        && chain.length > 0
        && Arrays.stream(chain).allMatch(X509Certificate.class::isInstance);
  }

  private static IllegalArgumentException cannotLoad(final Path file, final Exception e) {
    final String reason = e.getMessage() != null ? e.getMessage() : e.getClass().getSimpleName();
    return new IllegalArgumentException("Cannot load TLS keystore " + file + ": " + reason, e);
  }

  /** Client checks belong to the enclave, never to the host. */
  private abstract static class ServerTrustManager extends X509ExtendedTrustManager {

    abstract void checkEnclave(X509Certificate[] chain) throws CertificateException;

    @Override
    public void checkServerTrusted(final X509Certificate[] chain, final String authType)
        throws CertificateException {
      checkEnclave(chain);
    }

    @Override
    public void checkServerTrusted(
        final X509Certificate[] chain, final String authType, final Socket socket)
        throws CertificateException {
      checkEnclave(chain);
    }

    @Override
    public void checkServerTrusted(
        final X509Certificate[] chain, final String authType, final SSLEngine engine)
        throws CertificateException {
      checkEnclave(chain);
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

  /** Accepts the key that the pin holds at the time of the handshake. */
  private static final class PinnedEnclaveTrustManager extends ServerTrustManager {
    private final PinnedEnclaveKey pinned;

    PinnedEnclaveTrustManager(final PinnedEnclaveKey pinned) {
      this.pinned = pinned;
    }

    @Override
    void checkEnclave(final X509Certificate[] chain) throws CertificateException {
      final Optional<byte[]> key = pinned.get();
      if (key.isEmpty()) {
        // no cause: the loader and the health check log the root cause's message
        throw new CertificateException(
            "no enclave signer TLS key is pinned yet: provision the enclave first");
      }
      if (chain == null
          || chain.length == 0
          || !Arrays.equals(key.get(), chain[0].getPublicKey().getEncoded())) {
        throw new CertificateException(
            "the enclave signer's TLS key differs from the key pinned when Web3Signer last"
                + " provisioned it: the enclave restarted and is not provisioned again yet, or"
                + " something else answered");
      }
    }
  }

  /** Accepts any enclave key; the caller checks it otherwise, or needs no secret from it. */
  private static final class AnyEnclaveTrustManager extends ServerTrustManager {
    @Override
    void checkEnclave(final X509Certificate[] chain) throws CertificateException {
      if (chain == null || chain.length == 0) {
        throw new CertificateException("the enclave signer presented no certificate");
      }
    }
  }
}
