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
import java.nio.file.NoSuchFileException;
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
import javax.net.ssl.KeyManager;
import javax.net.ssl.KeyManagerFactory;
import javax.net.ssl.SSLContext;
import javax.net.ssl.SSLEngine;
import javax.net.ssl.X509ExtendedTrustManager;

/**
 * TLS contexts of the host's connections to the enclave signer.
 *
 * <ul>
 *   <li>{@link #webSigner}: Web3Signer presents its client certificate and accepts only the enclave
 *       key in the public key file, read again at every handshake, so that provisioning after an
 *       enclave restart needs no Web3Signer restart.
 *   <li>{@link #provisioner}: {@code web3signer enclave provision} presents its client certificate
 *       and accepts any enclave key, which it then checks against the attestation document. {@code
 *       web3signer enclave status} does the same, and only asks for {@code STATUS}.
 * </ul>
 */
public final class EnclaveTlsContexts {

  private EnclaveTlsContexts() {}

  /**
   * Presents the client certificate of the keystore and accepts the enclave key in {@code
   * enclavePublicKeyFile}, which need not exist yet.
   *
   * @throws IllegalArgumentException when the keystore does not load or holds no private key with
   *     an X.509 certificate chain
   */
  public static SSLContext webSigner(
      final Path keyStoreFile, final Path keyStorePasswordFile, final Path enclavePublicKeyFile) {
    return Tls.context(
        keyManagers(keyStoreFile, keyStorePasswordFile),
        new PinnedEnclaveTrustManager(enclavePublicKeyFile),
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

  /** Accepts the enclave key in the public key file, read again for every handshake. */
  private static final class PinnedEnclaveTrustManager extends ServerTrustManager {
    private final Path enclavePublicKeyFile;

    PinnedEnclaveTrustManager(final Path enclavePublicKeyFile) {
      this.enclavePublicKeyFile = enclavePublicKeyFile;
    }

    @Override
    void checkEnclave(final X509Certificate[] chain) throws CertificateException {
      final byte[] pinned;
      try {
        pinned = EnclavePublicKeyFile.read(enclavePublicKeyFile);
      } catch (final NoSuchFileException e) {
        // no cause: the log shows the root cause's message, and this one is the actionable text
        throw new CertificateException(
            "no enclave signer public key in "
                + enclavePublicKeyFile
                + ": provision the enclave first");
      } catch (final IOException e) {
        throw new CertificateException(
            "no enclave signer public key in "
                + enclavePublicKeyFile
                + ": provision the enclave first",
            e);
      }
      if (chain == null
          || chain.length == 0
          || !Arrays.equals(pinned, chain[0].getPublicKey().getEncoded())) {
        throw new CertificateException(
            "the enclave signer's TLS key differs from "
                + enclavePublicKeyFile
                + ": the enclave restarted and was not provisioned again, or something else"
                + " answered");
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
